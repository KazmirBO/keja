//! Powitanie procesu RDP: proces bez zgodnej wersji protokołu (np. stara kopia binarki obok
//! aplikacji) ma dać czytelny błąd, a nie sesję, która po cichu pomija nowsze polecenia.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use rdp::{ConnectParams, Event, FromWorker, LinkProfile, Pointer, RdpClient};
use tokio::sync::mpsc::channel;

/// Atrapa procesu razem z katalogiem tymczasowym, który znika po teście (także po panice).
struct Worker {
    dir: PathBuf,
    script: PathBuf,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Atrapa procesu: skrypt, który wypisuje przygotowaną ramkę i czeka.
fn fake_worker(name: &str, first: &FromWorker) -> Worker {
    let mut frame = Vec::new();
    rdp_proto::write_json(&mut frame, first).unwrap();
    fake_worker_bytes(name, &frame)
}

/// Atrapa procesu wypisująca dokładnie podane bajty (także uszkodzone ramki).
fn fake_worker_bytes(name: &str, bytes: &[u8]) -> Worker {
    let dir = std::env::temp_dir().join(format!("mrm-hello-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ramka"), bytes).unwrap();
    let script = dir.join("rdp-worker");
    std::fs::write(
        &script,
        "#!/bin/sh\ncat \"$(dirname \"$0\")/ramka\"\nsleep 5\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    Worker { dir, script }
}

fn params() -> ConnectParams {
    ConnectParams {
        host: "127.0.0.1".into(),
        port: 3389,
        username: "u".into(),
        domain: None,
        password: "p".into(),
        kerberos: false,
        kdc: None,
        width: 800,
        height: 600,
        profile: LinkProfile::Fast,
        webauthn: false,
        smartcard: rdp::CardRedirect::Off,
    }
}

async fn first_event(worker: &Worker) -> Event {
    events(worker, 1).await.remove(0)
}

/// Pierwsze `n` zdarzeń z atrapy procesu.
async fn events(worker: &Worker, n: usize) -> Vec<Event> {
    let (tx, mut rx) = channel(rdp::EVENT_QUEUE);
    // Świeżo zapisany skrypt bywa chwilowo "zajęty" (ETXTBSY), gdy inny test równolegle forkuje
    // proces z jeszcze otwartym deskryptorem zapisu; wtedy ponawiamy.
    let mut attempts = 0;
    let client = loop {
        match RdpClient::spawn(&worker.script, params(), tx.clone()) {
            Ok(c) => break c,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("nie udało się uruchomić atrapy: {e}"),
        }
    };
    drop(tx);
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let ev = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("brak zdarzenia")
            .expect("kanał zamknięty");
        out.push(ev);
    }
    client.close();
    out
}

#[tokio::test]
async fn worker_without_greeting_is_rejected_with_a_clear_error() {
    // Tak zaczynał stary proces: od certyfikatu, bez powitania.
    let worker = fake_worker(
        "stary",
        &FromWorker::Cert {
            fingerprint: "aa".into(),
            subject: String::new(),
        },
    );
    let Event::Worker(FromWorker::Error { message }) = first_event(&worker).await else {
        panic!("oczekiwano błędu wersji")
    };
    assert!(message.contains("innej wersji"), "{message}");
    assert!(
        message.contains(&worker.script.display().to_string()),
        "{message}"
    );
}

#[tokio::test]
async fn worker_with_other_protocol_version_is_rejected() {
    let worker = fake_worker(
        "inna-wersja",
        &FromWorker::Hello {
            protocol: rdp_proto::PROTOCOL + 1,
        },
    );
    let Event::Worker(FromWorker::Error { message }) = first_event(&worker).await else {
        panic!("oczekiwano błędu wersji")
    };
    assert!(message.contains("innej wersji"), "{message}");
}

/// Poprawne powitanie jako bajty ramki.
fn hello_frame() -> Vec<u8> {
    let mut frame = Vec::new();
    rdp_proto::write_json(
        &mut frame,
        &FromWorker::Hello {
            protocol: rdp_proto::PROTOCOL,
        },
    )
    .unwrap();
    frame
}

/// Surowa ramka: `u32 długość | rodzaj | treść` (długość obejmuje bajt rodzaju).
fn raw_frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut f = u32::try_from(body.len() + 1)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    f.push(kind);
    f.extend_from_slice(body);
    f
}

/// Po uszkodzonej ramce sesja kończy się czytelnym błędem (a nie zawieszeniem ani paniką wątku
/// czytającego). Atrapa żyje dalej (`sleep`), więc klient musi sam zabić proces po krótkiej zwłoce.
async fn assert_corrupt_frame_ends_session(name: &str, corrupt: &[u8]) {
    let mut bytes = hello_frame();
    bytes.extend_from_slice(corrupt);
    let Event::Worker(FromWorker::Error { message }) =
        first_event(&fake_worker_bytes(name, &bytes)).await
    else {
        panic!("oczekiwano błędu po uszkodzonej ramce")
    };
    assert!(
        message.contains("zakończył się nieoczekiwanie"),
        "{message}"
    );
}

#[tokio::test]
async fn unknown_frame_kind_after_greeting_ends_the_session_with_an_error() {
    assert_corrupt_frame_ends_session("rodzaj", &raw_frame(99, b"cokolwiek")).await;
}

#[tokio::test]
async fn invalid_frame_length_after_greeting_ends_the_session_with_an_error() {
    // Długość zero jest niepoprawna.
    assert_corrupt_frame_ends_session("dlugosc0", &0u32.to_le_bytes()).await;
}

#[tokio::test]
async fn truncated_image_frame_after_greeting_ends_the_session_with_an_error() {
    // Rodzaj obrazu (2) z nagłówkiem krótszym niż 8 bajtów.
    assert_corrupt_frame_ends_session("obraz", &raw_frame(2, &[1, 2, 3])).await;
}

#[tokio::test]
async fn unknown_control_message_is_skipped_and_the_session_goes_on() {
    // Nieznany wariant JSON po powitaniu nie kończy sesji (nowszy proces mógłby go wysyłać), ale
    // zostawia ślad w dzienniku diagnostycznym, bez treści ramki.
    // Ramka, która w ogóle nie jest JSON-em, też. Po obu sesja trwa i kolejna wiadomość dociera.
    let mut bytes = hello_frame();
    bytes.extend(raw_frame(1, br#"{"t":"wariant_z_przyszlosci","x":1}"#));
    bytes.extend(raw_frame(1, b"to nie jest json"));
    rdp_proto::write_json(
        &mut bytes,
        &FromWorker::Notice {
            message: "dalej".into(),
        },
    )
    .unwrap();
    let got = events(&fake_worker_bytes("nieznany", &bytes), 3).await;
    for ev in &got[..2] {
        let Event::Worker(FromWorker::Log { message }) = ev else {
            panic!("oczekiwano wpisu do dziennika, jest {ev:?}")
        };
        assert!(!message.contains("wariant_z_przyszlosci"), "{message}");
        assert!(!message.contains("to nie jest json"), "{message}");
    }
    let Event::Worker(FromWorker::Notice { message }) = &got[2] else {
        panic!(
            "oczekiwano wiadomości po pominiętych ramkach, jest {:?}",
            got[2]
        )
    };
    assert_eq!(message, "dalej");
}

#[tokio::test]
async fn repeated_hello_is_skipped() {
    let mut bytes = hello_frame();
    bytes.extend(hello_frame());
    rdp_proto::write_json(
        &mut bytes,
        &FromWorker::Notice {
            message: "dalej".into(),
        },
    )
    .unwrap();
    let Event::Worker(FromWorker::Notice { message }) =
        first_event(&fake_worker_bytes("hello2", &bytes)).await
    else {
        panic!("oczekiwano wiadomości po powtórnym powitaniu")
    };
    assert_eq!(message, "dalej");
}

#[tokio::test]
async fn pointer_frame_arrives_as_pointer_event() {
    let pointer = Pointer {
        width: 2,
        height: 3,
        hot_x: 1,
        hot_y: 2,
        rgba: (0..2 * 3 * 4).collect(),
    };
    let mut bytes = hello_frame();
    rdp_proto::write_pointer(&mut bytes, &pointer).unwrap();
    let Event::Pointer(got) = first_event(&fake_worker_bytes("wskaznik", &bytes)).await else {
        panic!("oczekiwano wskaźnika")
    };
    assert_eq!(got, pointer);
}

#[tokio::test]
async fn pointer_default_and_hidden_arrive_in_order() {
    let mut bytes = hello_frame();
    rdp_proto::write_json(&mut bytes, &FromWorker::PointerHidden).unwrap();
    let Event::Worker(FromWorker::PointerHidden) =
        first_event(&fake_worker_bytes("ukryty", &bytes)).await
    else {
        panic!("oczekiwano ukrytego wskaźnika")
    };
    let mut bytes = hello_frame();
    rdp_proto::write_json(&mut bytes, &FromWorker::PointerDefault).unwrap();
    let Event::Worker(FromWorker::PointerDefault) =
        first_event(&fake_worker_bytes("domyslny", &bytes)).await
    else {
        panic!("oczekiwano wskaźnika domyślnego")
    };
}

/// Ramka wskaźnika (rodzaj 4) o podanych wymiarach i długości danych.
fn pointer_frame_raw(w: u16, h: u16, data_len: usize) -> Vec<u8> {
    let mut body = Vec::new();
    for v in [w, h, 0, 0] {
        body.extend_from_slice(&v.to_le_bytes());
    }
    body.resize(8 + data_len, 0);
    raw_frame(4, &body)
}

#[tokio::test]
async fn pointer_frame_with_bad_dimensions_ends_the_session_with_an_error() {
    // Bok zero, bok ponad limit (dane zgodne z wymiarami) i długość danych niezgodna z wymiarami.
    assert_corrupt_frame_ends_session("wsk-zero", &pointer_frame_raw(0, 4, 0)).await;
    assert_corrupt_frame_ends_session("wsk-duzy", &pointer_frame_raw(385, 1, 385 * 4)).await;
    assert_corrupt_frame_ends_session("wsk-dlugosc", &pointer_frame_raw(4, 4, 63)).await;
}
