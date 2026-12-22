//! Greeting of the RDP process: a process without a matching protocol version (e.g. an old copy of
//! the binary next to the application) is to give a clear error, not a session that silently skips
//! newer commands.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use rdp::{ConnectParams, Event, FromWorker, LinkProfile, Pointer, RdpClient};
use tokio::sync::mpsc::channel;

/// Stand-in process together with a temporary directory that disappears after the test (also after
/// a panic).
struct Worker {
    dir: PathBuf,
    script: PathBuf,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Stand-in process: a script that prints a prepared frame and waits.
fn fake_worker(name: &str, first: &FromWorker) -> Worker {
    let mut frame = Vec::new();
    rdp_proto::write_json(&mut frame, first).unwrap();
    fake_worker_bytes(name, &frame)
}

/// Stand-in process that prints exactly the given bytes (damaged frames too).
fn fake_worker_bytes(name: &str, bytes: &[u8]) -> Worker {
    let dir = std::env::temp_dir().join(format!("mrm-hello-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("frame"), bytes).unwrap();
    let script = dir.join("rdp-worker");
    std::fs::write(
        &script,
        "#!/bin/sh\ncat \"$(dirname \"$0\")/frame\"\nsleep 5\n",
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
        hardware_decoding: true,
        tunnel_port: None,
        audio: false,
        scale: 100,
        window: None,
        modern_tls: false,
    }
}

async fn first_event(worker: &Worker) -> Event {
    events(worker, 1).await.remove(0)
}

/// The first `n` events from the stand-in process.
async fn events(worker: &Worker, n: usize) -> Vec<Event> {
    let (tx, mut rx) = channel(rdp::EVENT_QUEUE);
    // A freshly written script is sometimes "busy" for a moment (ETXTBSY) when another test forks a
    // process in parallel with the write descriptor still open; we retry then.
    let mut attempts = 0;
    let client = loop {
        match RdpClient::spawn(&worker.script, params(), tx.clone()) {
            Ok(c) => break c,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("could not start the stand-in: {e}"),
        }
    };
    drop(tx);
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let ev = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("no event")
            .expect("channel closed");
        out.push(ev);
    }
    client.close();
    out
}

#[tokio::test]
async fn worker_without_greeting_is_rejected_with_a_clear_error() {
    // This is how the old process started: with the certificate, without a greeting.
    let worker = fake_worker(
        "old",
        &FromWorker::Cert {
            fingerprint: "aa".into(),
            subject: String::new(),
        },
    );
    let Event::Worker(FromWorker::Error { message }) = first_event(&worker).await else {
        panic!("expected a version error")
    };
    assert!(message.contains("a different version"), "{message}");
    assert!(
        message.contains(&worker.script.display().to_string()),
        "{message}"
    );
}

#[tokio::test]
async fn worker_with_other_protocol_version_is_rejected() {
    let worker = fake_worker(
        "other-version",
        &FromWorker::Hello {
            protocol: rdp_proto::PROTOCOL + 1,
        },
    );
    let Event::Worker(FromWorker::Error { message }) = first_event(&worker).await else {
        panic!("expected a version error")
    };
    assert!(message.contains("a different version"), "{message}");
}

/// A correct greeting as the bytes of a frame.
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

/// Raw frame: `u32 length | kind | content` (the length includes the kind byte).
fn raw_frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut f = u32::try_from(body.len() + 1)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    f.push(kind);
    f.extend_from_slice(body);
    f
}

/// After a damaged frame the session ends with a clear error (not with a hang or a panic of the
/// reading thread). The stand-in lives on (`sleep`), so the client must kill the process itself
/// after a short delay.
async fn assert_corrupt_frame_ends_session(name: &str, corrupt: &[u8]) {
    let mut bytes = hello_frame();
    bytes.extend_from_slice(corrupt);
    let Event::Worker(FromWorker::Error { message }) =
        first_event(&fake_worker_bytes(name, &bytes)).await
    else {
        panic!("expected an error after a damaged frame")
    };
    assert!(message.contains("ended unexpectedly"), "{message}");
}

#[tokio::test]
async fn unknown_frame_kind_after_greeting_ends_the_session_with_an_error() {
    assert_corrupt_frame_ends_session("kind", &raw_frame(99, b"anything")).await;
}

#[tokio::test]
async fn invalid_frame_length_after_greeting_ends_the_session_with_an_error() {
    // A length of zero is invalid.
    assert_corrupt_frame_ends_session("length0", &0u32.to_le_bytes()).await;
}

#[tokio::test]
async fn truncated_image_frame_after_greeting_ends_the_session_with_an_error() {
    // The image kind (2) with a header shorter than 8 bytes.
    assert_corrupt_frame_ends_session("image", &raw_frame(2, &[1, 2, 3])).await;
}

#[tokio::test]
async fn unknown_control_message_is_skipped_and_the_session_goes_on() {
    // An unknown JSON variant after the greeting does not end the session (a newer process could
    // send it), but it leaves a trace in the diagnostic log, without the content of the frame. So
    // does a frame that is not JSON at all. After both the session goes on and the next message
    // arrives.
    let mut bytes = hello_frame();
    bytes.extend(raw_frame(1, br#"{"t":"variant_from_the_future","x":1}"#));
    bytes.extend(raw_frame(1, b"this is not json"));
    rdp_proto::write_json(
        &mut bytes,
        &FromWorker::Notice {
            message: "next".into(),
        },
    )
    .unwrap();
    let got = events(&fake_worker_bytes("unknown", &bytes), 3).await;
    for ev in &got[..2] {
        let Event::Worker(FromWorker::Log { message }) = ev else {
            panic!("expected a log entry, got {ev:?}")
        };
        assert!(!message.contains("variant_from_the_future"), "{message}");
        assert!(!message.contains("this is not json"), "{message}");
    }
    let Event::Worker(FromWorker::Notice { message }) = &got[2] else {
        panic!(
            "expected a message after the skipped frames, got {:?}",
            got[2]
        )
    };
    assert_eq!(message, "next");
}

#[tokio::test]
async fn repeated_hello_is_skipped() {
    let mut bytes = hello_frame();
    bytes.extend(hello_frame());
    rdp_proto::write_json(
        &mut bytes,
        &FromWorker::Notice {
            message: "next".into(),
        },
    )
    .unwrap();
    let Event::Worker(FromWorker::Notice { message }) =
        first_event(&fake_worker_bytes("hello2", &bytes)).await
    else {
        panic!("expected a message after the repeated greeting")
    };
    assert_eq!(message, "next");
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
    let Event::Pointer(got) = first_event(&fake_worker_bytes("pointer", &bytes)).await else {
        panic!("expected a pointer")
    };
    assert_eq!(got, pointer);
}

#[tokio::test]
async fn pointer_default_and_hidden_arrive_in_order() {
    let mut bytes = hello_frame();
    rdp_proto::write_json(&mut bytes, &FromWorker::PointerHidden).unwrap();
    let Event::Worker(FromWorker::PointerHidden) =
        first_event(&fake_worker_bytes("hidden", &bytes)).await
    else {
        panic!("expected a hidden pointer")
    };
    let mut bytes = hello_frame();
    rdp_proto::write_json(&mut bytes, &FromWorker::PointerDefault).unwrap();
    let Event::Worker(FromWorker::PointerDefault) =
        first_event(&fake_worker_bytes("default", &bytes)).await
    else {
        panic!("expected the default pointer")
    };
}

/// Pointer frame (kind 4) with the given dimensions and data length.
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
    // A side of zero, a side above the limit (data matching the dimensions) and a data length that
    // does not match the dimensions.
    assert_corrupt_frame_ends_session("ptr-zero", &pointer_frame_raw(0, 4, 0)).await;
    assert_corrupt_frame_ends_session("ptr-big", &pointer_frame_raw(385, 1, 385 * 4)).await;
    assert_corrupt_frame_ends_session("ptr-length", &pointer_frame_raw(4, 4, 63)).await;
}
