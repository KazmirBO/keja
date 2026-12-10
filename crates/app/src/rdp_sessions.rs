//! Sesje RDP: proces pomocniczy `rdp-worker`, obraz do frontendu przez `ipc::Channel`.
//!
//! Do frontendu płyną dwa rodzaje wiadomości: JSON ze zdarzeniami sterującymi oraz surowe bajty
//! obrazu (`x,y,w,h` jako `u16 LE`, potem RGBA).

use model::{Id, Protocol};
use rdp::{
    CardRedirect, ConnectParams, Event, FromWorker, LinkProfile, Pointer, RdpClient, ToWorker,
};
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Manager, State};
use tokio::sync::mpsc::channel;
use uuid::Uuid;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::clipboard::{Arrived, ClipSync, Outcome, Ready, Resume};
use crate::flow::{Flow, RDP_WINDOW};
use crate::sessions::ask_trust;
use crate::state::AppState;

/// Podstawowy i największy odstęp między sprawdzeniami lokalnego schowka.
const CLIP_POLL: Duration = Duration::from_secs(1);
const CLIP_POLL_MAX: Duration = Duration::from_secs(10);

/// Odstęp do następnego sprawdzenia lokalnego schowka. Sprawdzenie czyta i haszuje całą zawartość,
/// a przy dużym obrazie trwa setki milisekund, więc odstęp rośnie z kosztem ostatniego odczytu tak,
/// żeby sprawdzanie zajmowało najwyżej ok. 5% czasu. Powrót fokusu do sesji sprawdza schowek od razu
/// (`rdp_clipboard_focus`), więc dłuższy odstęp opóźnia tylko zmiany zrobione w tle.
fn clip_poll_delay(cost: Duration) -> Duration {
    cost.saturating_mul(20).clamp(CLIP_POLL, CLIP_POLL_MAX)
}

#[tauri::command]
pub async fn connect_rdp(
    app: AppHandle,
    state: State<'_, AppState>,
    host_id: Id,
    width: u16,
    height: u16,
    password: Option<String>,
    on_event: Channel<InvokeResponseBody>,
) -> Result<Uuid, String> {
    // Licznik przeładowań musi być odczytany przed pierwszym `await`, inaczej przeładowanie
    // w czasie czekania na blokadę dokumentu uszłoby uwadze kontroli po wstawieniu sesji.
    let reloads = state.reloads.load(Ordering::SeqCst);
    let params = state
        .read(|doc| {
            let host = doc.tree.host(host_id).ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
            if host.protocol != Protocol::Rdp {
                return Err(lang::pick("This host does not use RDP.", "Ten host nie używa RDP.").to_string());
            }
            let r = doc.tree.resolve(host_id).map_err(|e| e.to_string())?;
            let username = r.fields.username.clone().ok_or_else(|| {
                lang::tr!(
                    "Host {} has no user set. Set it in the host editor.", "Host {} nie ma ustawionego użytkownika. Ustaw go w edycji hosta.",
                    host.name
                )
            })?;
            // Hasło podane przy łączeniu ma pierwszeństwo i nie jest zapisywane.
            let password = password
                .clone()
                .filter(|p| !p.is_empty())
                .or_else(|| r.fields.password.clone())
                .ok_or_else(|| {
                    lang::tr!(
                        "NEEDS_PASSWORD:Host {} has no saved password, and RDP with NLA requires one.", "NEEDS_PASSWORD:Host {} nie ma zapisanego hasła, a RDP z NLA go wymaga.",
                        host.name
                    )
                })?;
            Ok(ConnectParams {
                host: host.address.clone(),
                port: r.port,
                username,
                domain: r.fields.domain.clone(),
                password,
                kerberos: r.fields.rdp_kerberos.unwrap_or(false),
                kdc: r.fields.rdp_kdc.clone(),
                width: width.clamp(200, 8192),
                height: height.clamp(200, 8192),
                profile: link_profile(r.fields.rdp_profile, doc.settings.rdp_profile),
                webauthn: r.fields.rdp_webauthn.unwrap_or(false),
                smartcard: card_redirect(r.fields.rdp_smartcard),
            })
        })
        .await?;
    let (host, port) = (params.host.clone(), params.port);
    state.log(format!("RDP: connecting to {host}:{port}"));

    let worker = rdp::find_worker().ok_or_else(|| {
        let msg = if cfg!(debug_assertions) {
            lang::pick("RDP process not found (rdp-worker in tools/rdp/target/<profile>). Build it: cargo build --manifest-path tools/rdp/Cargo.toml, or set MRM_RDP_WORKER.", "Nie znaleziono procesu RDP (rdp-worker w tools/rdp/target/<profil>). Zbuduj go: cargo build --manifest-path tools/rdp/Cargo.toml, albo ustaw MRM_RDP_WORKER.")
        } else {
            lang::pick("RDP process (keja-rdp-worker) not found next to the application. Install the application again, or when building from source copy the process next to the application file or point to it with the MRM_RDP_WORKER variable.", "Nie znaleziono procesu RDP (keja-rdp-worker) obok aplikacji. Zainstaluj aplikację ponownie, a przy budowie ze źródeł skopiuj proces obok pliku aplikacji albo wskaż go zmienną MRM_RDP_WORKER.")
        };
        state.log(format!("RDP: {host}:{port}: {msg}"));
        msg.to_string()
    })?;
    // Ścieżka procesu w dzienniku pozwala od razu zobaczyć, która binarka obsługuje sesję.
    state.log(format!("RDP: process {}", worker.display()));
    let (tx, mut rx) = channel(rdp::EVENT_QUEUE);
    let client = RdpClient::spawn(&worker, params, tx).map_err(|e| {
        state.log(format!("RDP: {host}:{port}: cannot start the process: {e}"));
        lang::tr!(
            "Cannot start the RDP process: {e}",
            "Nie można uruchomić procesu RDP: {e}"
        )
    })?;
    let id = Uuid::new_v4();
    state.rdp.lock().expect("rdp").insert(id, client.clone());
    let sync = Arc::new(ClipSync::new(
        state.data_dir.join("clip").join(id.to_string()),
    ));
    let clip = SessionClip {
        sync: sync.clone(),
        app: app.clone(),
        host: host.clone(),
        on_event: on_event.clone(),
    };
    state
        .rdp_clip
        .lock()
        .expect("clip")
        .insert(id, clip.clone());
    let flow = Arc::new(Flow::new(RDP_WINDOW));
    state
        .rdp_flow
        .lock()
        .expect("flow")
        .insert(id, flow.clone());
    // Blokada pliku najpierw ustawia `inner` na `None`, a potem opróżnia mapy sesji (jak przy SSH).
    // Klient wstawiony po blokadzie trzeba zamknąć tutaj, zanim zostanie zwrócony do interfejsu.
    // To samo po przeładowaniu interfejsu w trakcie łączenia (`reset_after_reload`).
    let locked = state.inner.lock().await.is_none();
    if locked || state.reloads.load(Ordering::SeqCst) != reloads {
        state.rdp_clip.lock().expect("clip").remove(&id);
        state.rdp_flow.lock().expect("flow").remove(&id);
        let c = state.rdp.lock().expect("rdp").remove(&id);
        if let Some(c) = c {
            c.close();
        }
        return Err(crate::sessions::interrupted_message(locked).into());
    }

    // Sprawdzanie lokalnego schowka, gdy okno sesji ma fokus: zmiany są ogłaszane serwerowi.
    {
        let (app, sync, client) = (app.clone(), sync.clone(), client.clone());
        tokio::spawn(async move {
            let mut delay = CLIP_POLL;
            loop {
                tokio::time::sleep(delay).await;
                if !app
                    .state::<AppState>()
                    .rdp
                    .lock()
                    .expect("rdp")
                    .contains_key(&id)
                {
                    break;
                }
                if !sync.watching.load(Ordering::Relaxed) || !clipboard_enabled(&app) {
                    delay = CLIP_POLL;
                    continue;
                }
                let s = sync.clone();
                let started = Instant::now();
                if let Ok(Some(msg)) =
                    tauri::async_runtime::spawn_blocking(move || s.local_announcement()).await
                {
                    let _ = client.send(&msg);
                }
                delay = clip_poll_delay(started.elapsed());
            }
        });
    }

    // Koniec pętli zdarzeń (sesja zamknięta albo proces padł) anuluje otwarte pytanie o certyfikat.
    let (session_end, _) = tokio::sync::broadcast::channel::<()>(1);
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            match ev {
                Event::Image(img) => {
                    let mut body = Vec::with_capacity(8 + img.rgba.len());
                    for v in [img.x, img.y, img.width, img.height] {
                        body.extend_from_slice(&v.to_le_bytes());
                    }
                    body.extend_from_slice(&img.rgba);
                    // Liczymy przed wysłaniem: potwierdzenie z interfejsu może przyjść, zanim ta
                    // pętla wróci do pracy, a odjęte od licznika bez tej ramki zostałoby obcięte
                    // do zera i jej bajty zalegałyby w oknie na stałe.
                    flow.sent(body.len() as u64);
                    if on_event.send(InvokeResponseBody::Raw(body)).is_err() {
                        break;
                    }
                    // Po przekroczeniu okna czekamy na potwierdzenia z interfejsu; koniec sesji
                    // (zamknięcie karty, blokada pliku) przerywa czekanie.
                    let alive = || {
                        app.state::<AppState>()
                            .rdp
                            .lock()
                            .expect("rdp")
                            .contains_key(&id)
                    };
                    if !flow.wait(alive).await {
                        break;
                    }
                }
                // Wskaźnik myszy to komunikat sterujący: interfejs go nie potwierdza, więc nie liczy się w `Flow`.
                Event::Pointer(p) => {
                    let msg = pointer_message(&p);
                    if on_event.send(InvokeResponseBody::Json(msg)).is_err() {
                        break;
                    }
                }
                // Pytanie o certyfikat w osobnym zadaniu: pętla dalej odbiera zdarzenia (np. śmierć
                // procesu), a koniec sesji zamyka okno zaufania zamiast zostawiać je na 120 s.
                Event::Worker(FromWorker::Cert { fingerprint, .. }) => {
                    let (app, host, client) = (app.clone(), host.clone(), client.clone());
                    let mut ended = session_end.subscribe();
                    tokio::spawn(async move {
                        let accept = ask_trust(
                            app,
                            Protocol::Rdp,
                            host,
                            port,
                            lang::pick("TLS certificate (SHA-256)", "certyfikat TLS (SHA-256)")
                                .into(),
                            fingerprint,
                            async move {
                                let _ = ended.recv().await;
                            },
                        )
                        .await;
                        let _ = client.send(&ToWorker::Trust { accept });
                    });
                }
                // Wpisy diagnostyczne procesu zostają w dzienniku aplikacji, frontend ich nie dostaje.
                Event::Worker(FromWorker::Log { message }) => {
                    app.state::<AppState>()
                        .log(format!("RDP {host}: {message}"));
                }
                // Schowek obsługujemy po stronie backendu, frontend widzi tylko powiadomienia.
                Event::Worker(
                    FromWorker::ClipRemote { .. }
                    | FromWorker::ClipFiles { .. }
                    | FromWorker::ClipFilesDone { .. },
                )
                | Event::Clip { .. }
                    if !clipboard_enabled(&app) => {}
                // Serwer prosi o dane, a schowek jest wyłączony: odpowiadamy brakiem danych.
                Event::Worker(FromWorker::ClipRequest { kind }) if !clipboard_enabled(&app) => {
                    let _ = client.send(&ToWorker::ClipData {
                        kind,
                        data: Vec::new(),
                    });
                }
                // Bez fokusu zmiana zdalnego schowka czeka na powrót do sesji, żeby karta w tle
                // nie podmieniała schowka, z którego użytkownik korzysta w innym programie.
                Event::Worker(FromWorker::ClipRemote { kinds, files }) => {
                    if let Some(f) = sync.on_remote(kinds, files) {
                        let _ = client.send(&f.command());
                    }
                }
                Event::Clip { kind, data } => {
                    let outcome = sync.remote.lock().expect("clip").on_blob(kind, data);
                    match outcome {
                        // Bez fokusu dane czekają na jego powrót (patrz `ClipSync::arrived`).
                        Outcome::Set(item) => clip.arrived(Ready::Item(item)),
                        Outcome::Fetch(kind) => {
                            let _ = client.send(&ToWorker::ClipFetch { kind });
                        }
                        Outcome::Ignore => {}
                    }
                }
                Event::Worker(FromWorker::ClipFiles { files }) => {
                    if !files.is_empty() {
                        let dir = sync.next_download_dir();
                        let _ = client.send(&ToWorker::ClipDownload {
                            dir: dir.to_string_lossy().into_owned(),
                        });
                    }
                }
                Event::Worker(FromWorker::ClipFilesDone { paths }) => {
                    clip.arrived(Ready::Files(paths.into_iter().map(PathBuf::from).collect()));
                }
                Event::Worker(FromWorker::ClipRequest { kind }) => {
                    // Proces przekazuje najwyżej jedną prośbę naraz, a zadanie sprawdza, czy sesja
                    // jeszcze trwa, zanim przeliczy dane (obraz do DIB).
                    let (sync, client, app) = (sync.clone(), client.clone(), app.clone());
                    tauri::async_runtime::spawn_blocking(move || {
                        let alive = app
                            .state::<AppState>()
                            .rdp_clip
                            .lock()
                            .expect("clip")
                            .contains_key(&id);
                        if alive {
                            let _ = client.send(&sync.answer(kind));
                        }
                    });
                }
                Event::Worker(other) => {
                    let done =
                        matches!(other, FromWorker::Closed { .. } | FromWorker::Error { .. });
                    if let FromWorker::Error { message } = &other {
                        app.state::<AppState>()
                            .log(format!("RDP {host}: session ended: {message}"));
                    } else if done {
                        app.state::<AppState>()
                            .log(format!("RDP {host}: session ended"));
                    }
                    let json = serde_json::to_string(&other).unwrap_or_default();
                    if on_event.send(InvokeResponseBody::Json(json)).is_err() || done {
                        break;
                    }
                }
            }
        }
        let _ = session_end.send(());
        let st = app.state::<AppState>();
        st.rdp_clip.lock().expect("clip").remove(&id);
        st.rdp_flow.lock().expect("flow").remove(&id);
        if let Some(c) = st.rdp.lock().expect("rdp").remove(&id) {
            c.close();
        }
        // Przechwytywanie klawiszy należy do sesji: razem z nią się kończy.
        st.keys.release_for(id);
    });
    Ok(id)
}

/// Schowek sesji: stan synchronizacji oraz droga do dziennika diagnostycznego i do powiadomień w
/// widoku sesji (potrzebna także komendzie fokusu, która wstawia dane odłożone bez fokusu).
#[derive(Clone)]
pub struct SessionClip {
    pub sync: Arc<ClipSync>,
    app: AppHandle,
    host: String,
    on_event: Channel<InvokeResponseBody>,
}

impl SessionClip {
    fn log(&self, e: &str) {
        self.app
            .state::<AppState>()
            .log(format!("RDP {}: clipboard: {e}", self.host));
    }

    fn notice(&self, message: &str) {
        let msg = serde_json::json!({ "t": "notice", "message": message });
        let _ = self
            .on_event
            .send(InvokeResponseBody::Json(msg.to_string()));
    }

    /// Dane ze zdalnego schowka przyszły: z fokusem trafiają do schowka lokalnego (w tle), bez fokusu
    /// czekają gotowe na jego powrót, a użytkownik dostaje o tym powiadomienie.
    fn arrived(&self, ready: Ready) {
        let files = match &ready {
            Ready::Files(paths) => Some(paths.len()),
            Ready::Item(_) => None,
        };
        match self.sync.arrived(ready) {
            Arrived::Apply(ready) => {
                let clip = self.clone();
                tauri::async_runtime::spawn_blocking(move || clip.put(ready));
            }
            Arrived::Held => self.notice(&match files {
                Some(count) => lang::tr!(
                    "Items from the remote session clipboard were downloaded ({count}). They will go to the clipboard when you return to the session window.", "Pobrano elementy ze schowka zdalnej sesji ({count}). Trafią do schowka po powrocie do okna sesji."
                ),
                None => lang::pick("Data from the remote session clipboard will go to the clipboard when you return to the session window.", "Dane ze schowka zdalnej sesji trafią do schowka po powrocie do okna sesji.")
                    .to_string(),
            }),
            Arrived::Superseded => {}
        }
    }

    /// Wstawia gotowe dane do schowka lokalnego (blokujące, woła się z `spawn_blocking`).
    fn put(&self, ready: Ready) {
        match ready {
            Ready::Item(item) => {
                if let Err(e) = self.sync.apply(item) {
                    self.log(&e);
                }
            }
            // Powiadomienie dopiero po wstawieniu: wcześniej szło także wtedy, gdy schowek
            // systemowy odmówił, a w schowku zostawała stara zawartość.
            Ready::Files(paths) => {
                let count = paths.len();
                let message = match self.sync.apply_files(paths) {
                    Ok(()) => lang::tr!(
                        "Items from the remote session were copied to the clipboard ({count}).",
                        "Skopiowano do schowka elementy ze zdalnej sesji ({count})."
                    ),
                    Err(e) => {
                        self.log(&e);
                        lang::pick(
                            "Could not put the items from the remote session into the clipboard.",
                            "Nie udało się wstawić do schowka elementów ze zdalnej sesji.",
                        )
                        .to_string()
                    }
                };
                self.notice(&message);
            }
        }
    }
}

/// Przekierowanie czytników kart: wyłączone, dopóki żaden poziom go nie ustawi.
fn card_redirect(resolved: Option<model::CardRedirect>) -> CardRedirect {
    match resolved.unwrap_or_default() {
        model::CardRedirect::Off => CardRedirect::Off,
        model::CardRedirect::On => CardRedirect::On,
        model::CardRedirect::Neutral => CardRedirect::Neutral,
    }
}

/// Profil łącza sesji: wartość rozwiązana dla hosta, a gdy żaden poziom jej nie ustawia, domyślna z ustawień.
fn link_profile(resolved: Option<model::LinkProfile>, default: model::LinkProfile) -> LinkProfile {
    match resolved.unwrap_or(default) {
        model::LinkProfile::Fast => LinkProfile::Fast,
        model::LinkProfile::Slow => LinkProfile::Slow,
    }
}

/// Największy bok kursora CSS, który przyjmują przeglądarki (większy bywa ignorowany).
const CURSOR_MAX_SIDE: u16 = 128;

/// Komunikat JSON dla frontendu z bitmapą wskaźnika. Bitmapa niepoprawna albo większa niż limit
/// kursora CSS zamienia się na wskaźnik domyślny (lokalna strzałka).
fn pointer_message(p: &Pointer) -> String {
    #[derive(serde::Serialize)]
    struct Msg<'a> {
        t: &'static str,
        width: u16,
        height: u16,
        hot_x: u16,
        hot_y: u16,
        rgba: &'a [u8],
    }
    if !p.is_valid() || p.width > CURSOR_MAX_SIDE || p.height > CURSOR_MAX_SIDE {
        return r#"{"t":"pointer_default"}"#.to_string();
    }
    serde_json::to_string(&Msg {
        t: "pointer",
        width: p.width,
        height: p.height,
        hot_x: p.hot_x,
        hot_y: p.hot_y,
        rgba: &p.rgba,
    })
    .unwrap_or_else(|_| r#"{"t":"pointer_default"}"#.to_string())
}

fn clipboard_enabled(app: &AppHandle) -> bool {
    app.state::<AppState>()
        .config
        .lock()
        .expect("config")
        .rdp_clipboard
}

fn client(state: &AppState, id: Uuid) -> Result<RdpClient, String> {
    state
        .rdp
        .lock()
        .expect("rdp")
        .get(&id)
        .cloned()
        .ok_or_else(|| {
            lang::pick("The session no longer exists.", "Sesja już nie istnieje.").to_string()
        })
}

/// Wejście z klawiatury i myszy. Frontend może wysłać tylko wejście, Ctrl+Alt+Del i zmianę
/// rozmiaru: polecenia sterujące procesem i schowkiem (ścieżki plików, katalog pobierania) wysyła
/// wyłącznie backend.
///
/// Komenda jest celowo synchroniczna: Tauri wykonuje takie komendy po kolei, w kolejności wywołań,
/// a komendy `async` uruchamia jako osobne zadania, które mogły się wyprzedzać (puszczenie klawisza
/// przed jego wciśnięciem, kliknięcie w starym miejscu). Zapis do stdin procesu nie blokuje, bo proces
/// czyta stdin w osobnym wątku do nieograniczonej kolejki.
#[tauri::command]
pub fn rdp_send(state: State<'_, AppState>, id: Uuid, cmd: ToWorker) -> Result<(), String> {
    if !frontend_allowed(&cmd) {
        return Err(lang::pick(
            "This command is reserved for the application.",
            "To polecenie jest zarezerwowane dla aplikacji.",
        )
        .into());
    }
    client(&state, id)?.send(&cmd).map_err(|e| e.to_string())
}

/// Potwierdzenie z interfejsu: tyle bajtów obrazu zostało odebranych (patrz `Flow`).
#[tauri::command]
pub fn rdp_ack(state: State<'_, AppState>, id: Uuid, bytes: u64) {
    let flow = state.rdp_flow.lock().expect("flow").get(&id).cloned();
    if let Some(flow) = flow {
        flow.ack(bytes);
    }
}

#[tauri::command]
pub async fn rdp_close(state: State<'_, AppState>, id: Uuid) -> Result<(), String> {
    let c = state.rdp.lock().expect("rdp").remove(&id);
    if let Some(c) = c {
        c.close();
    }
    state.keys.release_for(id);
    Ok(())
}

/// Fokus okna sesji włącza (albo wyłącza) ogłaszanie zmian lokalnego schowka serwerowi.
///
/// Komenda jest celowo synchroniczna (jak `rdp_send`): Tauri wykonuje takie komendy po kolei, a
/// komendy `async` jako osobne zadania, więc szybkie focus i blur mogłyby się zamienić miejscami i
/// zostawić `watching` włączone bez fokusu (wtedy serwer dostawałby zmiany schowka z innych
/// programów). Odczyt schowka idzie w tle.
#[tauri::command]
pub fn rdp_clipboard_focus(
    state: State<'_, AppState>,
    id: Uuid,
    focused: bool,
) -> Result<(), String> {
    let client = client(&state, id)?;
    let clip = state
        .rdp_clip
        .lock()
        .expect("clip")
        .get(&id)
        .cloned()
        .ok_or(lang::pick(
            "The session no longer exists.",
            "Sesja już nie istnieje.",
        ))?;
    clip.sync.watching.store(focused, Ordering::Relaxed);
    if focused && state.config.lock().expect("config").rdp_clipboard {
        // Zmiana lokalna z czasu bez fokusu jest ogłaszana i wygrywa z odłożoną zdalną; jeśli jej nie
        // ma, wstawiamy dane pobrane bez fokusu albo pobieramy odłożoną zmianę zdalną. Ogłoszenie nie
        // jest wymuszane, żeby nie nadpisać zdalnego schowka starą lokalną zawartością.
        tauri::async_runtime::spawn_blocking(move || {
            // Fokus mógł zniknąć, zanim zadanie ruszyło.
            if !clip.sync.watching.load(Ordering::Relaxed) {
                return;
            }
            if let Some(msg) = clip.sync.local_announcement() {
                let _ = client.send(&msg);
                return;
            }
            match clip.sync.take_pending() {
                Some(Resume::Fetch(f)) => {
                    let _ = client.send(&f.command());
                }
                Some(Resume::Put(ready)) => clip.put(ready),
                None => {}
            }
        });
    }
    Ok(())
}

/// Polecenia, które frontend może wysłać do procesu RDP.
fn frontend_allowed(cmd: &ToWorker) -> bool {
    matches!(
        cmd,
        ToWorker::MouseMove { .. }
            | ToWorker::MouseButton { .. }
            | ToWorker::Wheel { .. }
            | ToWorker::Key { .. }
            | ToWorker::CtrlAltDel
            | ToWorker::Resize { .. }
    )
}

/// Wyłączenie schowka: serwer przestaje dostawać dane i pliki ogłoszone wcześniej.
pub fn clipboard_disabled(state: &AppState) {
    let clips: Vec<_> = state
        .rdp_clip
        .lock()
        .expect("clip")
        .iter()
        .map(|(id, c)| (*id, c.sync.clone()))
        .collect();
    for (id, clip) in clips {
        clip.forget_announced();
        if let Some(client) = state.rdp.lock().expect("rdp").get(&id).cloned() {
            let _ = client.send(&ToWorker::ClipAnnounce { kinds: Vec::new() });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdp::ClipKind;

    fn pointer(w: u16, h: u16) -> Pointer {
        Pointer {
            width: w,
            height: h,
            hot_x: 3,
            hot_y: 4,
            rgba: vec![7; usize::from(w) * usize::from(h) * 4],
        }
    }

    #[test]
    fn pointer_becomes_json_or_default() {
        let v: serde_json::Value = serde_json::from_str(&pointer_message(&pointer(2, 1))).unwrap();
        assert_eq!(v["t"], "pointer");
        assert_eq!(
            (v["width"].as_u64(), v["height"].as_u64()),
            (Some(2), Some(1))
        );
        assert_eq!(
            (v["hot_x"].as_u64(), v["hot_y"].as_u64()),
            (Some(3), Some(4))
        );
        assert_eq!(v["rgba"], serde_json::json!([7, 7, 7, 7, 7, 7, 7, 7]));
        // Dokładnie na granicy limitu kursora CSS.
        assert!(pointer_message(&pointer(128, 128)).contains(r#""t":"pointer""#));
        // Ponad limit, zerowy bok i niezgodny bufor dają wskaźnik domyślny.
        let default = r#"{"t":"pointer_default"}"#;
        assert_eq!(pointer_message(&pointer(129, 1)), default);
        assert_eq!(pointer_message(&pointer(1, 129)), default);
        assert_eq!(pointer_message(&pointer(0, 0)), default);
        let mut bad = pointer(2, 2);
        bad.rgba.pop();
        assert_eq!(pointer_message(&bad), default);
        // Pozostałe komunikaty wskaźnika idą istniejącą gałęzią JSON procesu.
        assert_eq!(
            serde_json::to_string(&FromWorker::PointerHidden).unwrap(),
            r#"{"t":"pointer_hidden"}"#
        );
    }

    #[test]
    fn card_redirect_is_off_unless_set() {
        use model::CardRedirect as M;
        assert_eq!(card_redirect(None), CardRedirect::Off);
        assert_eq!(card_redirect(Some(M::Off)), CardRedirect::Off);
        assert_eq!(card_redirect(Some(M::On)), CardRedirect::On);
        assert_eq!(card_redirect(Some(M::Neutral)), CardRedirect::Neutral);
    }

    #[test]
    fn link_profile_prefers_resolved_then_settings() {
        use model::LinkProfile as M;
        assert_eq!(link_profile(None, M::Fast), LinkProfile::Fast);
        assert_eq!(link_profile(None, M::Slow), LinkProfile::Slow);
        assert_eq!(link_profile(Some(M::Fast), M::Slow), LinkProfile::Fast);
        assert_eq!(link_profile(Some(M::Slow), M::Fast), LinkProfile::Slow);
    }

    #[test]
    fn clipboard_poll_slows_down_with_expensive_reads() {
        assert_eq!(clip_poll_delay(Duration::ZERO), CLIP_POLL);
        assert_eq!(clip_poll_delay(Duration::from_millis(10)), CLIP_POLL);
        assert_eq!(
            clip_poll_delay(Duration::from_millis(200)),
            Duration::from_secs(4)
        );
        assert_eq!(clip_poll_delay(Duration::from_secs(5)), CLIP_POLL_MAX);
        assert_eq!(clip_poll_delay(Duration::MAX), CLIP_POLL_MAX);
    }

    #[test]
    fn frontend_cannot_send_clipboard_or_control_commands() {
        assert!(frontend_allowed(&ToWorker::CtrlAltDel));
        assert!(frontend_allowed(&ToWorker::Resize {
            width: 800,
            height: 600
        }));
        for cmd in [
            ToWorker::ClipAnnounceFiles {
                paths: vec!["/home/u/.ssh".into()],
            },
            ToWorker::ClipDownload {
                dir: "/tmp/x".into(),
            },
            ToWorker::ClipFetch {
                kind: ClipKind::Text,
            },
            ToWorker::ClipFetchFiles,
            ToWorker::ClipAnnounce { kinds: vec![] },
            ToWorker::Trust { accept: true },
        ] {
            assert!(!frontend_allowed(&cmd), "{cmd:?}");
        }
    }
}
