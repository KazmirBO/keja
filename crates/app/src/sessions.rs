//! Sesje SSH: łączenie, strumień danych do frontendu i decyzje o zaufaniu do kluczy hostów.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use model::{Id, Protocol, TrustedKey};
use serde::Serialize;
use ssh::{
    Auth, AuthUsed, Hop, HostKeyInfo, HostKeyVerifier, KbdQuestion, KbdResponder, KeyOrigin,
    ShellEvent,
};
use tauri::ipc::{Channel, InvokeBody, InvokeResponseBody, Request};
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use std::io::Write as _;

use crate::flow::{Flow, SSH_WINDOW};
use crate::session_log;
use crate::state::{AppState, Live, PromptAnswer, TrustAnswer};

#[derive(Serialize, Clone)]
struct TrustRequest {
    id: Uuid,
    protocol: Protocol,
    host: String,
    port: u16,
    algorithm: String,
    fingerprint: String,
    /// Zapamiętany wcześniej odcisk, jeśli serwer przedstawił inny: dla tego samego algorytmu sam
    /// odcisk, a dla innego algorytmu z jego nazwą (zmiana algorytmu też jest ostrzeżeniem).
    previous: Option<String>,
}

/// Pytanie o klucz hosta z połączenia, które zaczęło się przed przeładowaniem interfejsu, nie
/// może trafić do nowego interfejsu (nie ma tam karty tej sesji): sprawdzamy licznik przeładowań
/// przed pytaniem i co 200 ms w jego trakcie.
async fn ask_ssh_trust(app: AppHandle, info: HostKeyInfo, reloads: u64) -> bool {
    let state = app.state::<AppState>();
    if state.reloads.load(Ordering::SeqCst) != reloads {
        return false;
    }
    let reloaded = {
        let app = app.clone();
        async move {
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if app.state::<AppState>().reloads.load(Ordering::SeqCst) != reloads {
                    return;
                }
            }
        }
    };
    ask_trust(
        app,
        Protocol::Ssh,
        info.host,
        info.port,
        info.algorithm,
        info.fingerprint,
        reloaded,
    )
    .await
}

/// Sprawdza zapamiętane zaufanie i w razie potrzeby pyta użytkownika (SSH: klucz hosta, RDP: certyfikat).
/// Zakończenie `cancel` (np. zamknięcie sesji w trakcie pytania) zamyka okno w interfejsie i odrzuca klucz.
pub async fn ask_trust(
    app: AppHandle,
    protocol: Protocol,
    host: String,
    port: u16,
    algorithm: String,
    fingerprint: String,
    cancel: impl std::future::Future<Output = ()>,
) -> bool {
    let info = TrustSubject {
        host,
        port,
        algorithm,
        fingerprint,
    };
    let state = app.state::<AppState>();
    let previous = {
        let guard = state.inner.lock().await;
        let Some(u) = guard.as_ref() else {
            return false;
        };
        let known = u.doc.trusted(protocol, &info.host, info.port);
        match previous_key(&known, &info.algorithm, &info.fingerprint) {
            None => return true,
            Some(previous) => previous,
        }
    };
    // Zapamiętany klucz się nie zgadza (zmiana klucza albo algorytmu): po akceptacji nowy klucz
    // zastępuje wszystkie stare tego hosta, także innych algorytmów.
    let changed = previous.is_some();
    // Wynik pytania trafia do dziennika: bez tego "klucz hosta został odrzucony" nie mówi, czy
    // odmówił użytkownik, czy pytanie wygasło albo zostało przerwane. Odcisk klucza zostaje w oknie.
    let subject = match protocol {
        Protocol::Ssh => format!("SSH: {}:{}: host key", info.host, info.port),
        Protocol::Rdp => format!("RDP {}:{}: certificate", info.host, info.port),
    };
    state.log(format!(
        "{subject} {} ({}): trust question",
        if changed {
            "different from the remembered one"
        } else {
            "unknown"
        },
        info.algorithm
    ));
    let id = Uuid::new_v4();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.trust.lock().expect("trust").insert(id, tx);
    // Blokada pliku mogła przejść między sprawdzeniem a wstawieniem pytania do mapy (`cancel_trust`
    // jej wtedy nie widział): bez ponownej kontroli pytanie trafiłoby do zablokowanego interfejsu.
    if state.inner.lock().await.is_none() {
        state.trust.lock().expect("trust").remove(&id);
        state.log(format!(
            "{subject}: question interrupted (the hosts file was locked)"
        ));
        return false;
    }
    let req = TrustRequest {
        id,
        protocol,
        host: info.host.clone(),
        port: info.port,
        algorithm: info.algorithm.clone(),
        fingerprint: info.fingerprint.clone(),
        previous,
    };
    if app.emit("trust-request", req).is_err() {
        state.trust.lock().expect("trust").remove(&id);
        state.log(format!(
            "{subject}: the question did not reach the interface"
        ));
        return false;
    }
    let asked = tokio::select! {
        a = tokio::time::timeout(Duration::from_secs(120), rx) => match a {
            Ok(Ok(answer)) => Asked::Answer(answer),
            // Nadawca zniknął bez odpowiedzi: pytanie anulowała blokada pliku albo zamknięcie sesji.
            Ok(Err(_)) => Asked::Interrupted,
            Err(_) => Asked::Timeout,
        },
        () = cancel => Asked::Interrupted,
    };
    if state.trust.lock().expect("trust").remove(&id).is_some() {
        // Nikt nie odpowiedział w czasie: interfejs zamyka okno, a połączenie się kończy.
        let _ = app.emit("trust-expired", id);
    }
    state.log(format!(
        "{subject}: {}",
        match &asked {
            Asked::Answer(a) if a.accept && a.remember => "trusted and remembered",
            Asked::Answer(a) if a.accept => "trusted for this connection only",
            Asked::Answer(_) => "rejected in the question window",
            Asked::Timeout => "no answer to the question within 120 s",
            Asked::Interrupted => {
                "question interrupted (session closed, file locked or interface reloaded)"
            }
        }
    ));
    match asked {
        Asked::Answer(a) if a.accept => {
            if a.remember {
                let key = TrustedKey {
                    protocol,
                    host: info.host,
                    port: info.port,
                    algorithm: info.algorithm,
                    fingerprint: info.fingerprint,
                };
                if let Err(e) = state
                    .mutate(|doc| {
                        if changed {
                            doc.trust_only(key);
                        } else {
                            doc.trust(key);
                        }
                        Ok(())
                    })
                    .await
                {
                    state.log(format!("could not remember the trusted key: {e}"));
                }
            }
            true
        }
        _ => false,
    }
}

/// Jak skończyło się pytanie o zaufanie.
enum Asked {
    Answer(TrustAnswer),
    Timeout,
    Interrupted,
}

/// `None`: klucz jest zaufany. `Some(previous)`: trzeba zapytać; `previous` to zapamiętany odcisk,
/// który się nie zgadza (dla innego algorytmu z jego nazwą), albo `None` przy pierwszym połączeniu.
fn previous_key(
    known: &[&TrustedKey],
    algorithm: &str,
    fingerprint: &str,
) -> Option<Option<String>> {
    if known
        .iter()
        .any(|k| k.algorithm == algorithm && k.fingerprint == fingerprint)
    {
        return None;
    }
    Some(
        known
            .iter()
            .find(|k| k.algorithm == algorithm)
            .map(|k| k.fingerprint.clone())
            .or_else(|| {
                known
                    .first()
                    .map(|k| format!("{} {}", k.algorithm, k.fingerprint))
            }),
    )
}

struct TrustSubject {
    host: String,
    port: u16,
    algorithm: String,
    fingerprint: String,
}

#[tauri::command]
pub async fn answer_trust(
    state: State<'_, AppState>,
    id: Uuid,
    accept: bool,
    remember: bool,
) -> Result<(), String> {
    let tx = state
        .trust
        .lock()
        .expect("trust")
        .remove(&id)
        .ok_or(lang::pick(
            "The question expired and the connection was aborted. Connect again.",
            "Pytanie wygasło, a połączenie zostało przerwane. Połącz się ponownie.",
        ))?;
    let _ = tx.send(TrustAnswer { accept, remember });
    Ok(())
}

#[derive(Serialize, Clone)]
struct PromptField {
    prompt: String,
    echo: bool,
}

/// Pytanie serwera SSH dla interfejsu. Teksty pochodzą z serwera (niezaufane, przycięte w `ssh`).
#[derive(Serialize, Clone)]
struct PromptRequest {
    id: Uuid,
    host: String,
    port: u16,
    username: String,
    name: String,
    instructions: String,
    fields: Vec<PromptField>,
}

/// Sprząta pytanie serwera, które skończyło się bez odpowiedzi z interfejsu: `ssh` porzuca
/// oczekiwanie po `ssh::KBD_USER_TIMEOUT`, a wtedy okno w interfejsie musi zniknąć.
struct PromptGuard {
    app: AppHandle,
    id: Uuid,
    subject: String,
}

impl Drop for PromptGuard {
    fn drop(&mut self) {
        let state = self.app.state::<AppState>();
        let pending = state
            .prompts
            .lock()
            .expect("prompts")
            .remove(&self.id)
            .is_some();
        if pending {
            state.log(format!("{}: no answer in time", self.subject));
            let _ = self.app.emit("ssh-prompt-expired", self.id);
        }
    }
}

/// Pyta użytkownika o odpowiedzi na pytanie serwera z keyboard-interactive (np. kod jednorazowy).
/// Do dziennika trafia tylko liczba pól i wynik: treść pytania pochodzi z serwera, a odpowiedzi
/// to hasła i kody. Jak przy kluczu hosta, pytanie z połączenia sprzed przeładowania interfejsu
/// nie trafia do nowego interfejsu.
async fn ask_ssh_prompt(app: AppHandle, question: KbdQuestion, reloads: u64) -> PromptAnswer {
    let state = app.state::<AppState>();
    if state.reloads.load(Ordering::SeqCst) != reloads {
        return None;
    }
    let subject = format!(
        "SSH: {}:{}: server question at login",
        question.host, question.port
    );
    state.log(format!("{subject} (fields: {})", question.fields.len()));
    let id = Uuid::new_v4();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.prompts.lock().expect("prompts").insert(id, tx);
    let guard = PromptGuard {
        app: app.clone(),
        id,
        subject,
    };
    // Blokada pliku mogła przejść przed wstawieniem pytania do mapy (patrz `ask_trust`).
    if state.inner.lock().await.is_none() {
        state.prompts.lock().expect("prompts").remove(&id);
        state.log(format!(
            "{}: interrupted (the hosts file was locked)",
            guard.subject
        ));
        return None;
    }
    let request = PromptRequest {
        id,
        host: question.host,
        port: question.port,
        username: question.username,
        name: question.name,
        instructions: question.instructions,
        fields: question
            .fields
            .into_iter()
            .map(|f| PromptField {
                prompt: f.prompt,
                echo: f.echo,
            })
            .collect(),
    };
    if app.emit("ssh-prompt-request", request).is_err() {
        state.prompts.lock().expect("prompts").remove(&id);
        state.log(format!("{}: did not reach the interface", guard.subject));
        return None;
    }
    let reloaded = async {
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if state.reloads.load(Ordering::SeqCst) != reloads {
                return;
            }
        }
    };
    let answer = tokio::select! {
        // Błąd odbioru: pytanie anulowała blokada pliku albo zamknięcie sesji.
        a = rx => a.ok(),
        () = reloaded => None,
    };
    if answer.is_none() {
        // Przerwane pytanie nie jest już "bez odpowiedzi w czasie": wpis znika tutaj, nie w `PromptGuard`.
        state.prompts.lock().expect("prompts").remove(&id);
    }
    state.log(format!(
        "{}: {}",
        guard.subject,
        match &answer {
            Some(Some(_)) => "answered",
            Some(None) => "cancelled in the question window",
            None => "interrupted (file locked or interface reloaded)",
        }
    ));
    answer.flatten()
}

#[tauri::command]
pub async fn answer_ssh_prompt(
    state: State<'_, AppState>,
    id: Uuid,
    answers: Option<Vec<String>>,
) -> Result<(), String> {
    let answers: PromptAnswer = answers.map(|a| a.into_iter().map(Zeroizing::new).collect());
    let tx = state
        .prompts
        .lock()
        .expect("prompts")
        .remove(&id)
        .ok_or(lang::pick(
            "The question expired and the connection was aborted. Connect again.",
            "Pytanie wygasło, a połączenie zostało przerwane. Połącz się ponownie.",
        ))?;
    let _ = tx.send(answers);
    Ok(())
}

/// Dane przystanku zebrane pod blokadą dokumentu; plik klucza i jego odszyfrowanie dzieją się
/// dopiero w `build_hop`, poza blokadą.
struct HopPlan {
    name: String,
    host: String,
    port: u16,
    username: String,
    stored_key: Option<Zeroizing<String>>,
    key_path: Option<String>,
    password: Option<Zeroizing<String>>,
    /// Starsze algorytmy SSH dla tego przystanku.
    legacy: bool,
    /// Typ terminala (używany tylko dla celu).
    term: Option<String>,
    /// Polecenie po zalogowaniu (używane tylko dla celu). Nie trafia do dziennika.
    login_command: Option<String>,
    /// Program uruchamiany w PTY zamiast powłoki konta (konsola CLI hosta Windows, tylko cel).
    /// Zawsze ze stałej listy `CliShell::command`.
    command: Option<&'static str>,
}

fn plan_for(doc: &model::Document, id: Id) -> Result<HopPlan, String> {
    let host = doc
        .tree
        .host(id)
        .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
    let r = doc.tree.resolve(id).map_err(|e| e.to_string())?;
    // Sekrety przenosimy z rozwiązanych pól zamiast klonować, żeby nie zostawiać kopii bez zerowania.
    let model::Fields {
        username,
        ssh_key,
        ssh_key_path,
        password,
        ssh_term,
        ssh_legacy,
        ssh_login_command,
        ..
    } = r.fields;
    let username = username.ok_or_else(|| {
        lang::tr!(
            "Host {} has no user set.",
            "Host {} nie ma ustawionego użytkownika.",
            host.name
        )
    })?;
    Ok(HopPlan {
        name: host.name.clone(),
        host: host.address.clone(),
        port: r.port,
        username,
        stored_key: ssh_key.map(|k| Zeroizing::new(k.openssh)),
        key_path: ssh_key_path,
        password: password.map(Zeroizing::new),
        legacy: ssh_legacy.unwrap_or(false),
        term: ssh_term,
        login_command: ssh_login_command,
        command: None,
    })
}

/// Plan celu konsoli CLI hosta RDP (SSH do OpenSSH Server na Windows): adres i dane logowania hosta,
/// port z `cli_port` (bez ustawienia 22, bo `port` hosta RDP to port RDP), użytkownik z domeną
/// i powłoka z `cli_shell`. Polecenie po zalogowaniu jest pomijane: formularz hosta RDP go nie ma,
/// a odziedziczone z katalogu jest pisane dla powłok hostów SSH, nie dla PowerShell.
fn cli_plan_for(doc: &model::Document, id: Id) -> Result<HopPlan, String> {
    let host = doc
        .tree
        .host(id)
        .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
    if host.protocol != Protocol::Rdp {
        return Err(lang::pick(
            "The CLI console is available only for RDP hosts.",
            "Konsola CLI jest dostępna tylko dla hostów RDP.",
        )
        .into());
    }
    let r = doc.tree.resolve(id).map_err(|e| e.to_string())?;
    let mut plan = plan_for(doc, id)?;
    plan.port = r.fields.cli_port.unwrap_or(model::CLI_DEFAULT_PORT);
    plan.username = cli_username(plan.username, r.fields.domain.as_deref());
    plan.command = r.fields.cli_shell.unwrap_or_default().command();
    plan.login_command = None;
    Ok(plan)
}

/// Nazwa konta dla OpenSSH na Windows: `domena\użytkownik`, gdy host ma domenę, a nazwa nie ma już
/// domeny w żadnej postaci (`DOMENA\u` albo `u@domena`).
fn cli_username(user: String, domain: Option<&str>) -> String {
    match domain.map(str::trim) {
        Some(d) if !d.is_empty() && !user.contains(['\\', '@']) => format!("{d}\\{user}"),
        _ => user,
    }
}

/// Odstęp podtrzymywania połączenia z ustawień (sekundy); 0 wyłącza.
fn keepalive(secs: u16) -> Option<Duration> {
    (secs > 0).then(|| Duration::from_secs(secs.into()))
}

/// "~/" i "~\\" (Windows) rozwija przez HOME albo USERPROFILE. Separatory na początku reszty są
/// pomijane: `join` ze ścieżką bezwzględną zastąpiłby katalog domowy, a na Windows ze ścieżką UNC
/// (`~/\\serwer\udział`) otworzyłby udział sieciowy.
fn expand_key_path(path: &str) -> Result<std::path::PathBuf, String> {
    let rest = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\"));
    match rest.map(|r| r.trim_start_matches(['/', '\\'])) {
        Some(rest) => {
            let home = std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()))
                .ok_or(lang::pick(
                    "Cannot determine the home directory for the key path.",
                    "Nie można ustalić katalogu domowego dla ścieżki klucza.",
                ))?;
            Ok(std::path::PathBuf::from(home).join(rest))
        }
        None => Ok(std::path::PathBuf::from(path)),
    }
}

/// Buduje listę metod w kolejności: klucz z pliku hostów, plik klucza, agent, zapisane hasło.
/// `one_time_password` dotyczy tylko celu i zastępuje wszystkie jego metody.
fn build_hop(
    plan: HopPlan,
    target: bool,
    one_time_password: Option<&str>,
    key_passphrase: Option<&str>,
    keepalive: Option<Duration>,
) -> Result<(Hop, Option<String>), String> {
    let HopPlan {
        name,
        host,
        port,
        username,
        stored_key,
        key_path,
        password,
        legacy,
        term: _,
        login_command: _,
        command: _,
    } = plan;
    let hop = |methods| Hop {
        host: host.clone(),
        port,
        username: username.clone(),
        methods,
        legacy,
        keepalive,
    };
    if let (true, Some(pw)) = (target, one_time_password) {
        return Ok((
            hop(vec![Auth::Password(Arc::new(Zeroizing::new(
                pw.to_owned(),
            )))]),
            None,
        ));
    }
    let mut methods = Vec::new();
    let mut skipped = None;
    if let Some(k) = stored_key {
        let key = ssh::parse_key(&k, None).map_err(|e| {
            lang::tr!(
                "The SSH key saved for {name} is damaged: {e}. Import it again.",
                "Klucz SSH zapisany dla {name} jest uszkodzony: {e}. Zaimportuj go ponownie."
            )
        })?;
        methods.push(Auth::Key {
            key,
            origin: KeyOrigin::Stored,
        });
    }
    // Ścieżka klucza jest zapisana w pliku hostów, a ten bywa zsynchronizowany między maszynami,
    // z których tylko część ma dany plik. Pliku, którego nie ma albo nie da się otworzyć, nie
    // traktujemy więc jak błędu: metoda jest pomijana, a notatka trafia do dziennika i do
    // komunikatu, gdy nie zadziała także żadna inna metoda.
    let key_text = match key_path {
        None => None,
        Some(p) => match ssh::read_key_file(&expand_key_path(&p)?) {
            Ok(text) => Some((p, text)),
            Err(ssh::KeyError::Unreadable(d)) => {
                skipped = Some(lang::tr!(
                    "skipped key file {p}: {d}",
                    "pominięto plik klucza {p}: {d}"
                ));
                None
            }
            Err(ssh::KeyError::TooLarge) => {
                return Err(lang::tr!(
                    "Key file {p} is too large (the limit is 64 KiB).",
                    "Plik klucza {p} jest za duży (limit 64 KiB)."
                ));
            }
            Err(other) => {
                return Err(lang::tr!(
                    "Key file {p}: {other}",
                    "Plik klucza {p}: {other}"
                ));
            }
        },
    };
    if let Some((p, text)) = key_text {
        let pass = if target {
            key_passphrase.filter(|s| !s.is_empty())
        } else {
            None
        };
        let key = ssh::parse_key(&text, pass).map_err(|e| match (e, target) {
            (ssh::KeyError::NeedsPassphrase, true) => {
                lang::tr!("NEEDS_KEY_PASSPHRASE:Key {p} is encrypted. Enter its passphrase.", "NEEDS_KEY_PASSPHRASE:Klucz {p} jest zaszyfrowany. Podaj jego hasło.")
            }
            (ssh::KeyError::WrongPassphrase, true) => {
                lang::tr!("NEEDS_KEY_PASSPHRASE:Wrong passphrase for key {p}. Try again.", "NEEDS_KEY_PASSPHRASE:Nieprawidłowe hasło klucza {p}. Spróbuj ponownie.")
            }
            (ssh::KeyError::NeedsPassphrase | ssh::KeyError::WrongPassphrase, false) => lang::tr!(
                "Key {p} of bastion {name} is encrypted. Import it into the hosts file or use the SSH agent.", "Klucz {p} bastionu {name} jest zaszyfrowany. Zaimportuj go do pliku z hostami albo użyj agenta SSH."
            ),
            (ssh::KeyError::Invalid(d), _) => {
                lang::tr!("File {p} does not contain a supported private key: {d}", "Plik {p} nie zawiera obsługiwanego klucza prywatnego: {d}")
            }
            (ssh::KeyError::TooLarge, _) => lang::tr!("Key file {p} is too large (the limit is 64 KiB).", "Plik klucza {p} jest za duży (limit 64 KiB)."),
            (ssh::KeyError::Unreadable(d), _) => {
                lang::tr!("Cannot read key file {p}: {d}", "Nie można odczytać pliku klucza {p}: {d}")
            }
        })?;
        methods.push(Auth::Key {
            key,
            origin: KeyOrigin::File(p),
        });
    }
    methods.push(Auth::Agent);
    if let Some(pw) = password {
        methods.push(Auth::Password(Arc::new(pw)));
    }
    Ok((hop(methods), skipped))
}

/// Komunikat dla połączenia przerwanego blokadą pliku albo przeładowaniem interfejsu.
pub fn interrupted_message(locked: bool) -> &'static str {
    if locked {
        lang::pick(
            "The hosts file was locked while connecting.",
            "Plik z hostami został zablokowany w trakcie łączenia.",
        )
    } else {
        lang::pick(
            "The interface was reloaded while connecting.",
            "Interfejs został przeładowany w trakcie łączenia.",
        )
    }
}

fn control(json: &str) -> InvokeResponseBody {
    InvokeResponseBody::Json(json.to_owned())
}

/// Porcja wyjścia, po której zebraniu komunikat idzie od razu (może ją przekroczyć o jeden pakiet).
const BATCH_MAX: usize = 64 * 1024;
/// Porcje mniejsze od tej idą do interfejsu najwyżej raz na `SMALL_GAP`. Każdy komunikat to osobne
/// wywołanie w widoku (małe ciała Tauri dostarcza przez `eval` z nieograniczoną kolejką), a `Flow`
/// liczy tylko bajty: bez tego serwer wysyłający pakiety po jednym bajcie zalewałby widok milionami
/// komunikatów w granicach okna. Duże porcje ogranicza okno `Flow`.
const SMALL_BATCH: usize = 16 * 1024;
const SMALL_GAP: Duration = Duration::from_millis(2);

/// Łączy zdarzenia z powłoki w porcje dla interfejsu. Kolejność zdarzeń zostaje zachowana:
/// zdarzenie sterujące odebrane w trakcie zbierania czeka na następne wywołanie `next`.
struct Batcher {
    rx: tokio::sync::mpsc::Receiver<ShellEvent>,
    held: Option<ShellEvent>,
    last_small: Option<tokio::time::Instant>,
}

impl Batcher {
    fn new(rx: tokio::sync::mpsc::Receiver<ShellEvent>) -> Self {
        Self {
            rx,
            held: None,
            last_small: None,
        }
    }

    async fn next(&mut self) -> Option<ShellEvent> {
        let ev = match self.held.take() {
            Some(ev) => ev,
            None => self.rx.recv().await?,
        };
        let ShellEvent::Data(mut buf) = ev else {
            return Some(ev);
        };
        self.fill(&mut buf);
        if buf.len() < SMALL_BATCH {
            // Pierwsza mała porcja po przerwie (np. echo klawisza) idzie bez czekania.
            if let Some(due) = self.last_small.map(|t| t + SMALL_GAP)
                && tokio::time::Instant::now() < due
            {
                tokio::time::sleep_until(due).await;
                self.fill(&mut buf);
            }
            self.last_small = Some(tokio::time::Instant::now());
        }
        Some(ShellEvent::Data(buf))
    }

    /// Dokłada do `buf` dane czekające już w kolejce, do `BATCH_MAX` albo pierwszego zdarzenia,
    /// które nie jest danymi.
    fn fill(&mut self, buf: &mut Vec<u8>) {
        while self.held.is_none() && buf.len() < BATCH_MAX {
            match self.rx.try_recv() {
                Ok(ShellEvent::Data(d)) => buf.extend_from_slice(&d),
                Ok(other) => self.held = Some(other),
                Err(_) => break,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn connect_ssh(
    app: AppHandle,
    state: State<'_, AppState>,
    host_id: Id,
    cols: u32,
    rows: u32,
    password: Option<String>,
    key_passphrase: Option<String>,
    cli: Option<bool>,
    on_event: Channel<InvokeResponseBody>,
) -> Result<Uuid, String> {
    // Konsola CLI hosta RDP: to samo połączenie SSH, ale na host Windows (patrz `cli_plan_for`).
    let cli = cli.unwrap_or(false);
    // Licznik przeładowań musi być odczytany przed pierwszym `await`, inaczej przeładowanie
    // w czasie czekania na blokadę dokumentu uszłoby uwadze kontroli po wstawieniu sesji.
    let reloads = state.reloads.load(Ordering::SeqCst);
    let (plans, host_name, keepalive_secs, settings_term) = state
        .read(|doc| {
            let host = doc
                .tree
                .host(host_id)
                .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
            if !cli && host.protocol != Protocol::Ssh {
                return Err(
                    lang::pick("This host does not use SSH.", "Ten host nie używa SSH.")
                        .to_string(),
                );
            }
            let name = host.name.clone();
            let mut plans = doc
                .tree
                .jump_chain(host_id)
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|id| plan_for(doc, id))
                .collect::<Result<Vec<_>, _>>()?;
            plans.push(if cli {
                cli_plan_for(doc, host_id)?
            } else {
                plan_for(doc, host_id)?
            });
            Ok((
                plans,
                name,
                doc.settings.ssh_keepalive_secs,
                doc.settings.ssh_term.clone(),
            ))
        })
        .await?;
    // Hasło podane przy łączeniu i hasło klucza dotyczą tylko celu i nie są nigdzie zapisywane.
    let asked_password = password.is_some();
    let target_has_saved_password = plans.last().is_some_and(|p| p.password.is_some());
    let target_key_path = plans.last().and_then(|p| p.key_path.clone());
    let term = plans
        .last()
        .and_then(|p| p.term.clone())
        .unwrap_or(settings_term);
    let login_command = plans.last().and_then(|p| p.login_command.clone());
    let command = plans.last().and_then(|p| p.command);
    let keepalive = keepalive(keepalive_secs);
    let legacy_hops = plans.iter().filter(|p| p.legacy).count();
    let last = plans.len().saturating_sub(1);
    // Odczyt pliku klucza i jego odszyfrowanie (KDF) poza blokadą dokumentu.
    let built = tokio::task::spawn_blocking(move || {
        let key_passphrase = key_passphrase.map(Zeroizing::new);
        let password = password.map(Zeroizing::new);
        plans
            .into_iter()
            .enumerate()
            .map(|(i, plan)| {
                build_hop(
                    plan,
                    i == last,
                    password.as_deref().map(String::as_str),
                    key_passphrase.as_deref().map(String::as_str),
                    keepalive,
                )
            })
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .map_err(|e| e.to_string())?
    .inspect_err(|e| {
        if !e.starts_with("NEEDS_KEY_PASSPHRASE:") {
            state.log(format!("SSH: {host_name}: {e}"));
        } else if let Some(reason) = e.strip_prefix("NEEDS_KEY_PASSPHRASE:") {
            let path = target_key_path.as_deref().unwrap_or("");
            // Rozróżnienie po początku tekstu w obu językach: kod błędu jest ten sam dla obu powodów.
            if reason.starts_with("Wrong") || reason.starts_with("Nieprawidłowe") {
                state.log(format!("SSH: {host_name}: wrong passphrase for key {path}"));
            } else {
                state.log(format!("SSH: {host_name}: key {path} needs a passphrase"));
            }
        }
    })?;
    let (hops, skipped): (Vec<Hop>, Vec<Option<String>>) = built.into_iter().unzip();
    let skipped: Vec<String> = skipped.into_iter().flatten().collect();
    for note in &skipped {
        state.log(format!("SSH: {host_name}: {note}"));
    }
    let hop_addrs: Vec<String> = hops
        .iter()
        .map(|h| format!("{}:{}", h.host, h.port))
        .collect();
    if cli {
        state.log(format!("SSH: connecting to {host_name} (CLI console)"));
    } else {
        state.log(format!("SSH: connecting to {host_name}"));
    }
    if legacy_hops > 0 {
        state.log(format!(
            "SSH: {host_name}: legacy algorithms allowed (hops: {legacy_hops})"
        ));
    }

    let app2 = app.clone();
    let verifier: HostKeyVerifier = Arc::new(move |info| {
        let app = app2.clone();
        Box::pin(ask_ssh_trust(app, info, reloads))
    });

    let app3 = app.clone();
    let responder: KbdResponder = Arc::new(move |question| {
        let app = app3.clone();
        Box::pin(ask_ssh_prompt(app, question, reloads))
    });

    let session = match ssh::Session::connect_interactive(&hops, verifier, responder).await {
        Ok(s) => s,
        Err(e) => {
            state.log(format!("SSH: {host_name}: {e}"));
            // Brak agenta, kluczy albo odrzucenie kluczy: frontend zapyta o hasło i spróbuje ponownie.
            // Serwer, który hasła nie przyjmuje (ani wprost, ani przez keyboard-interactive), nie
            // dostaje pytania, bo hasło i tak nie zostałoby wysłane.
            let needs_password =
                !asked_password && !target_has_saved_password && e.password_may_help();
            if needs_password {
                // Poprzedni wpis wygląda jak awaria, a to zwykła kolej rzeczy przy logowaniu hasłem.
                state.log(format!(
                    "SSH: {host_name}: no login method without a password, the program asks for the password and will connect again"
                ));
            }
            // Pominięty plik klucza bywa właściwą przyczyną niepowodzenia, więc komunikat go wymienia.
            let reason = if skipped.is_empty() {
                e.to_string()
            } else {
                format!("{e} ({})", skipped.join("; "))
            };
            return Err(if needs_password {
                format!("NEEDS_PASSWORD:{reason}")
            } else {
                reason
            });
        }
    };
    let opened = match command {
        Some(cmd) => session.open_command(&term, cols, rows, cmd).await,
        None => session.open_shell(&term, cols, rows).await,
    };
    let (shell, rx) = match opened {
        Ok(v) => v,
        Err(e) => {
            state.log(format!("SSH: {host_name}: {e}"));
            session.disconnect().await;
            return Err(e.to_string());
        }
    };
    state.log(format!("SSH: connected to {host_name}"));
    for note in session.notes() {
        state.log(format!("SSH: {host_name}: {note}"));
    }
    for (i, used) in session.auth_used().iter().enumerate() {
        let hop = hop_addrs.get(i).map(String::as_str).unwrap_or("?");
        let how = match used {
            AuthUsed::StoredKey(k) => {
                format!(
                    "with a key from the hosts file ({} {})",
                    k.algorithm, k.fingerprint
                )
            }
            AuthUsed::KeyFile { path, info } => format!(
                "with a key from the file {path} ({} {})",
                info.algorithm, info.fingerprint
            ),
            AuthUsed::Agent(k) => {
                format!(
                    "with a key from the SSH agent ({} {})",
                    k.algorithm, k.fingerprint
                )
            }
            AuthUsed::Password if asked_password && i + 1 == hop_addrs.len() => {
                "with the password given when connecting".to_string()
            }
            AuthUsed::Password => "with the password saved in the hosts file".to_string(),
            AuthUsed::Interactive => "with answers to the server's questions".to_string(),
            AuthUsed::None => "without authentication (the server did not require it)".to_string(),
        };
        state.log(format!("SSH: {host_name}: {hop}: authenticated {how}"));
    }
    let id = Uuid::new_v4();
    let live = Arc::new(Live {
        session,
        shell,
        name: host_name.clone(),
        sftp: tokio::sync::OnceCell::new(),
    });
    state
        .sessions
        .lock()
        .expect("sessions")
        .insert(id, live.clone());
    let flow = Arc::new(Flow::new(SSH_WINDOW));
    state
        .ssh_flow
        .lock()
        .expect("flow")
        .insert(id, flow.clone());
    // Blokada pliku najpierw ustawia `inner` na `None`, a potem opróżnia mapę sesji. Sesja wstawiona
    // przed blokadą zostanie zamknięta przez nią, a ta wstawiona po blokadzie widzi `None` i zamyka
    // się tutaj, zanim zostanie zwrócona do interfejsu.
    // Przeładowanie interfejsu w trakcie łączenia (`reset_after_reload`) działa tak samo: nowy
    // interfejs nie ma karty tej sesji.
    let locked = state.inner.lock().await.is_none();
    if locked || state.reloads.load(Ordering::SeqCst) != reloads {
        state.ssh_flow.lock().expect("flow").remove(&id);
        let l = state.sessions.lock().expect("sessions").remove(&id);
        if let Some(l) = l
            && let Some(msg) = close_live(l, Vec::new()).await
        {
            state.log(msg);
        }
        return Err(interrupted_message(locked).into());
    }
    // Polecenie po zalogowaniu (tylko cel). Treść nigdy nie trafia do dziennika.
    if let Some(cmd) = login_command {
        match live.shell.send_line(&cmd) {
            Ok(()) => state.log(format!("SSH: {host_name}: command after login sent")),
            Err(e) => state.log(format!(
                "SSH: {host_name}: command after login not sent: {e}"
            )),
        }
    }

    let app3 = app.clone();
    let log_sessions = state.config.lock().expect("config").log_sessions;
    let mut session_log = if log_sessions {
        let tag = id.simple().to_string();
        match session_log::open(&state.data_dir, &host_name, &tag[..8]) {
            Ok(f) => Some(f),
            Err(e) => {
                state.log(format!(
                    "session log: cannot create the file for {host_name}: {e}"
                ));
                None
            }
        }
    } else {
        None
    };
    tokio::spawn(async move {
        let alive = || {
            app3.state::<AppState>()
                .sessions
                .lock()
                .expect("sessions")
                .contains_key(&id)
        };
        let mut events = Batcher::new(rx);
        while let Some(ev) = events.next().await {
            // Sesja wyjęta z mapy (zamknięcie karty, blokada pliku) nie wysyła już niczego do
            // interfejsu, także gdy jej zamykanie czeka jeszcze na sieć.
            if !alive() {
                break;
            }
            let mut counted = false;
            let body = match ev {
                ShellEvent::Data(d) => {
                    if let Some(f) = session_log.as_mut()
                        && let Err(e) = f.write_all(&d)
                    {
                        // Pierwszy błąd zapisu (np. pełny dysk) trafia do dziennika, dalszy zapis
                        // jest wyłączony, żeby nie zalewać dziennika.
                        app3.state::<AppState>()
                            .log(format!("session log: writing for {host_name} stopped: {e}"));
                        session_log = None;
                    }
                    // Liczymy przed wysłaniem: potwierdzenie z interfejsu może przyjść, zanim ta
                    // pętla wróci do pracy (jak przy obrazie RDP).
                    flow.sent(d.len() as u64);
                    counted = true;
                    InvokeResponseBody::Raw(d)
                }
                ShellEvent::Exit(code) => control(&format!(r#"{{"t":"exit","code":{code}}}"#)),
                ShellEvent::Closed => control(r#"{"t":"closed"}"#),
            };
            if on_event.send(body).is_err() {
                break;
            }
            // Po przekroczeniu okna przestajemy odbierać zdarzenia z crate'a `ssh`: jego kolejka
            // się zapełnia i czytnik kanału staje, a z nim odbiór z sieci. Koniec sesji (zamknięcie
            // karty, blokada pliku) przerywa czekanie.
            if counted && !flow.wait(alive).await {
                break;
            }
        }
        app3.state::<AppState>()
            .ssh_flow
            .lock()
            .expect("flow")
            .remove(&id);
        let uploads = crate::upload::take_session_uploads(&app3.state::<AppState>(), Some(id));
        crate::download::drop_session_downloads(&app3.state::<AppState>(), id);
        let live = app3
            .state::<AppState>()
            .sessions
            .lock()
            .expect("sessions")
            .remove(&id);
        // Wysyłki przerywamy przed rozłączeniem, żeby pliki tymczasowe zniknęły z serwera.
        crate::upload::abort_pending(uploads).await;
        if let Some(live) = live {
            live.session.disconnect().await;
        }
        app3.state::<AppState>()
            .log(format!("SSH: session with {host_name} ended"));
    });
    Ok(id)
}

fn live(state: &AppState, id: Uuid) -> Result<Arc<Live>, String> {
    state
        .sessions
        .lock()
        .expect("sessions")
        .get(&id)
        .cloned()
        .ok_or_else(|| {
            lang::pick("The session no longer exists.", "Sesja już nie istnieje.").to_string()
        })
}

/// Dane z klawiatury jako surowe bajty; identyfikator sesji w nagłówku `x-session`.
/// Komenda jest synchroniczna celowo (jak `rdp_send`): Tauri wykonuje takie wywołania po kolei,
/// a `write` tylko wstawia bajty do kolejki sesji, z której jedno zadanie pisarza wysyła je do
/// kanału SSH. Komenda `async` byłaby uruchamiana jako osobne zadania i zamieniała porcje miejscami.
#[tauri::command]
pub fn ssh_write(state: State<'_, AppState>, request: Request<'_>) -> Result<(), String> {
    let InvokeBody::Raw(data) = request.body() else {
        return Err(lang::pick("Raw data expected.", "Oczekiwano surowych danych.").into());
    };
    let id = request
        .headers()
        .get("x-session")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(lang::pick(
            "Session identifier is missing.",
            "Brak identyfikatora sesji.",
        ))?;
    let live = live(&state, id)?;
    live.shell.write(data.clone()).map_err(|e| {
        // Serwer nie odbiera danych (kolejka zapisu pełna): wpis w dzienniku raz na sesję.
        if matches!(e, ssh::Error::WriteBacklog) && live.shell.first_backlog_report() {
            state.log(format!("SSH: {}: {e}", live.name));
        }
        e.to_string()
    })
}

/// Potwierdzenie z interfejsu: tyle bajtów wyjścia terminala zostało przetworzonych (patrz `Flow`).
/// Synchroniczna jak `ssh_write`: tylko odejmuje od licznika.
#[tauri::command]
pub fn ssh_ack(state: State<'_, AppState>, id: Uuid, bytes: u64) {
    let flow = state.ssh_flow.lock().expect("flow").get(&id).cloned();
    if let Some(flow) = flow {
        flow.ack(bytes);
    }
}

/// Zmiana rozmiaru idzie tą samą kolejką co dane, więc nie wyprzedza bajtów wysłanych przed nią.
#[tauri::command]
pub fn ssh_resize(
    state: State<'_, AppState>,
    id: Uuid,
    cols: u32,
    rows: u32,
) -> Result<(), String> {
    live(&state, id)?
        .shell
        .resize(cols, rows)
        .map_err(|e| e.to_string())
}

/// Najdłuższe zamykanie powłoki i rozłączanie sesji SSH. Oba tylko wstawiają komunikat do kolejki
/// połączenia, ale gdy serwer przestał odbierać dane, kolejka stoi pełna i czekanie nie miałoby końca.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Zamyka sesję SSH wyjętą już z mapy: najpierw przerywa jej wysyłki (`uploads`), żeby pliki
/// tymczasowe zniknęły z serwera, potem zamyka powłokę i rozłącza. Każdy krok ma limit czasu, więc
/// zawieszone połączenie nie zatrzymuje blokady pliku ani zamknięcia karty; po jego upływie uchwyt
/// jest porzucany, a połączenie kończy się, gdy zwolni go pętla russh. Zwraca wpis do dziennika
/// diagnostycznego, gdy limit czasu minął.
pub(crate) async fn close_live(
    live: Arc<Live>,
    uploads: Vec<Arc<crate::upload::Pending>>,
) -> Option<String> {
    crate::upload::abort_pending(uploads).await;
    let closed = tokio::time::timeout(CLOSE_TIMEOUT, async {
        let _ = live.shell.close().await;
        live.session.disconnect().await;
    })
    .await;
    closed.is_err().then(|| {
        format!(
            "SSH: {}: the server did not acknowledge the close in time, the connection was dropped",
            live.name
        )
    })
}

#[tauri::command]
pub async fn ssh_close(state: State<'_, AppState>, id: Uuid) -> Result<(), String> {
    let l = state.sessions.lock().expect("sessions").remove(&id);
    state.ssh_flow.lock().expect("flow").remove(&id);
    let uploads = crate::upload::take_session_uploads(&state, Some(id));
    crate::download::drop_session_downloads(&state, id);
    match l {
        Some(l) => {
            if let Some(msg) = close_live(l, uploads).await {
                state.log(msg);
            }
        }
        None => crate::upload::abort_pending(uploads).await,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(b: &[u8]) -> ShellEvent {
        ShellEvent::Data(b.to_vec())
    }

    #[tokio::test]
    async fn batcher_joins_queued_data_and_keeps_order() {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        for ev in [
            data(b"a"),
            data(b"b"),
            ShellEvent::Exit(3),
            data(b"c"),
            ShellEvent::Closed,
        ] {
            tx.send(ev).await.unwrap();
        }
        drop(tx);
        let mut b = Batcher::new(rx);
        assert!(matches!(b.next().await, Some(ShellEvent::Data(d)) if d == b"ab"));
        assert!(matches!(b.next().await, Some(ShellEvent::Exit(3))));
        assert!(matches!(b.next().await, Some(ShellEvent::Data(d)) if d == b"c"));
        assert!(matches!(b.next().await, Some(ShellEvent::Closed)));
        assert!(b.next().await.is_none());
    }

    #[tokio::test]
    async fn small_batches_are_spaced_and_large_ones_are_split() {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let mut b = Batcher::new(rx);
        tx.send(data(b"x")).await.unwrap();
        assert!(matches!(b.next().await, Some(ShellEvent::Data(d)) if d == b"x"));
        let first = tokio::time::Instant::now();
        tx.send(data(b"y")).await.unwrap();
        assert!(matches!(b.next().await, Some(ShellEvent::Data(d)) if d == b"y"));
        assert!(
            first.elapsed() >= SMALL_GAP,
            "druga mała porcja czeka co najmniej SMALL_GAP"
        );
        // Kolejka większa od BATCH_MAX daje kilka komunikatów, każdy najwyżej o pakiet dłuższy.
        let chunk = vec![7u8; 16 * 1024];
        for _ in 0..6 {
            tx.send(ShellEvent::Data(chunk.clone())).await.unwrap();
        }
        drop(tx);
        let mut sizes = Vec::new();
        while let Some(ShellEvent::Data(d)) = b.next().await {
            sizes.push(d.len());
        }
        assert_eq!(sizes, [BATCH_MAX, 2 * chunk.len()]);
    }

    fn key(alg: &str, fp: &str) -> TrustedKey {
        TrustedKey {
            protocol: Protocol::Ssh,
            host: "h".into(),
            port: 22,
            algorithm: alg.into(),
            fingerprint: fp.into(),
        }
    }

    #[test]
    fn changed_algorithm_is_reported_as_a_change() {
        let ed = key("ssh-ed25519", "AAA");
        let known = [&ed];
        assert_eq!(previous_key(&known, "ssh-ed25519", "AAA"), None);
        assert_eq!(
            previous_key(&known, "ssh-ed25519", "BBB"),
            Some(Some("AAA".into()))
        );
        // Inny algorytm przy zapamiętanym kluczu to też zmiana, a nie pierwsze połączenie.
        assert_eq!(
            previous_key(&known, "ecdsa-sha2-nistp256", "CCC"),
            Some(Some("ssh-ed25519 AAA".into()))
        );
        assert_eq!(previous_key(&[], "ssh-ed25519", "AAA"), Some(None));
    }

    fn plan() -> HopPlan {
        HopPlan {
            name: "h".into(),
            host: "h.example".into(),
            port: 22,
            username: "u".into(),
            stored_key: None,
            key_path: None,
            password: None,
            legacy: false,
            term: None,
            login_command: None,
            command: None,
        }
    }

    #[test]
    fn cli_username_adds_domain_once() {
        assert_eq!(cli_username("jan".into(), Some("FIRMA")), "FIRMA\\jan");
        assert_eq!(cli_username("jan".into(), Some("  ")), "jan");
        assert_eq!(cli_username("jan".into(), None), "jan");
        assert_eq!(cli_username("INNA\\jan".into(), Some("FIRMA")), "INNA\\jan");
        assert_eq!(
            cli_username("jan@firma.pl".into(), Some("FIRMA")),
            "jan@firma.pl"
        );
    }

    #[test]
    fn cli_plan_uses_rdp_host_with_cli_port_and_shell() {
        let mut doc = model::Document::default();
        let f = doc.tree.add_folder("Windows", None).unwrap();
        let rdp = doc
            .tree
            .add_host("srv", "srv.example", Protocol::Rdp, Some(f))
            .unwrap();
        let ssh = doc
            .tree
            .add_host("lin", "lin.example", Protocol::Ssh, None)
            .unwrap();
        for h in &mut doc.tree.hosts {
            h.fields.username = Some("jan".into());
        }
        doc.tree.folders[0].fields.domain = Some("FIRMA".into());
        doc.tree.hosts[0].fields.port = Some(3390);
        doc.tree.hosts[0].fields.password = Some("tajne".into());
        doc.tree.folders[0].fields.ssh_login_command = Some("sudo -i".into());
        let p = cli_plan_for(&doc, rdp).unwrap();
        assert_eq!(p.login_command, None);
        assert_eq!((p.host.as_str(), p.port), ("srv.example", 22));
        assert_eq!(p.username, "FIRMA\\jan");
        assert_eq!(p.password.as_deref().map(String::as_str), Some("tajne"));
        assert_eq!(p.command, Some("powershell.exe -NoLogo"));
        doc.tree.folders[0].fields.cli_port = Some(2222);
        doc.tree.hosts[0].fields.cli_shell = Some(model::CliShell::Server);
        let p = cli_plan_for(&doc, rdp).unwrap();
        assert_eq!((p.port, p.command), (2222, None));
        assert!(cli_plan_for(&doc, ssh).is_err());
        // Zwykły plan hosta SSH nie dostaje polecenia.
        assert_eq!(plan_for(&doc, ssh).unwrap().command, None);
    }

    fn hop4(
        plan: HopPlan,
        target: bool,
        pw: Option<&str>,
        kp: Option<&str>,
    ) -> Result<(Hop, Option<String>), String> {
        build_hop(plan, target, pw, kp, Some(ssh::DEFAULT_KEEPALIVE))
    }

    #[test]
    fn keepalive_from_settings() {
        assert_eq!(keepalive(0), None);
        assert_eq!(keepalive(30), Some(Duration::from_secs(30)));
    }

    #[test]
    fn legacy_flag_reaches_the_hop() {
        let (modern, _) = hop4(plan(), true, None, None).unwrap();
        assert!(!modern.legacy);
        let old = HopPlan {
            legacy: true,
            ..plan()
        };
        // Także przy haśle jednorazowym, które zastępuje metody celu.
        let (hop, _) = hop4(old, true, Some("jednorazowe"), None).unwrap();
        assert!(hop.legacy);
    }

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("mrm-sess-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Klucz ed25519 z `ssh-keygen`; `None`, gdy programu nie ma.
    fn keygen(d: &std::path::Path, name: &str, pass: &str) -> Option<std::path::PathBuf> {
        let path = d.join(name);
        std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", pass, "-f"])
            .arg(&path)
            .status()
            .ok()?
            .success()
            .then_some(path)
    }

    fn stored(text: &str) -> Zeroizing<String> {
        let (t, _) = ssh::import_key(text, None).unwrap();
        t
    }

    #[test]
    fn build_hop_orders_methods() {
        let d = dir("order");
        let Some(k) = keygen(&d, "k", "") else { return };
        let text = std::fs::read_to_string(&k).unwrap();
        let hop = hop4(
            HopPlan {
                stored_key: Some(stored(&text)),
                key_path: Some(k.to_string_lossy().into_owned()),
                password: Some(Zeroizing::new("p".into())),
                ..plan()
            },
            true,
            None,
            None,
        )
        .unwrap()
        .0;
        assert!(matches!(
            hop.methods.as_slice(),
            [
                Auth::Key {
                    origin: KeyOrigin::Stored,
                    ..
                },
                Auth::Key {
                    origin: KeyOrigin::File(_),
                    ..
                },
                Auth::Agent,
                Auth::Password(_)
            ]
        ));
        let (bare, _) = hop4(plan(), true, None, None).unwrap();
        assert!(matches!(bare.methods.as_slice(), [Auth::Agent]));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn one_time_password_replaces_target_methods() {
        let p = HopPlan {
            key_path: Some("/nie/ma/takiego/pliku".into()),
            password: Some(Zeroizing::new("zapisane".into())),
            ..plan()
        };
        // Plik klucza nie jest czytany, więc brak pliku nie przeszkadza.
        let (hop, _) = hop4(p, true, Some("jednorazowe"), None).unwrap();
        assert!(matches!(hop.methods.as_slice(), [Auth::Password(_)]));
        // Bastion nie dostaje hasła jednorazowego.
        let (b, _) = hop4(plan(), false, Some("x"), None).unwrap();
        assert!(matches!(b.methods.as_slice(), [Auth::Agent]));
    }

    #[test]
    fn encrypted_path_key_asks_on_target_only() {
        let d = dir("enc");
        let Some(k) = keygen(&d, "k", "haslo-klucza") else {
            return;
        };
        let p = || HopPlan {
            key_path: Some(k.to_string_lossy().into_owned()),
            ..plan()
        };
        let e = hop4(p(), true, None, None).unwrap_err();
        assert!(e.starts_with("NEEDS_KEY_PASSPHRASE:"), "{e}");
        let e = hop4(p(), false, None, Some("haslo-klucza")).unwrap_err();
        assert!(!e.starts_with("NEEDS_KEY_PASSPHRASE:"), "{e}");
        assert!(e.contains("of bastion") && e.contains("SSH agent"), "{e}");
        let (ok, _) = hop4(p(), true, None, Some("haslo-klucza")).unwrap();
        assert_eq!(ok.methods.len(), 2);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn wrong_key_passphrase_asks_again() {
        let d = dir("wrong");
        let Some(k) = keygen(&d, "k", "haslo-klucza") else {
            return;
        };
        let p = HopPlan {
            key_path: Some(k.to_string_lossy().into_owned()),
            ..plan()
        };
        let e = hop4(p, true, None, Some("zle")).unwrap_err();
        assert!(
            e.starts_with("NEEDS_KEY_PASSPHRASE:Wrong passphrase"),
            "{e}"
        );
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn key_file_over_limit_is_rejected() {
        let d = dir("big");
        let f = d.join("duzy");
        std::fs::write(&f, vec![b'a'; ssh::MAX_KEY_TEXT + 1]).unwrap();
        let p = HopPlan {
            key_path: Some(f.to_string_lossy().into_owned()),
            ..plan()
        };
        let e = hop4(p, true, None, None).unwrap_err();
        assert!(e.contains("too large"), "{e}");
        let p = HopPlan {
            key_path: Some(d.join("brak").to_string_lossy().into_owned()),
            ..plan()
        };
        // Pliku, którego nie ma, nie traktujemy jak błędu: metoda wypada, pozostałe zostają.
        let (hop, skipped) = hop4(p, true, None, None).unwrap();
        assert!(matches!(hop.methods.as_slice(), [Auth::Agent]));
        let note = skipped.expect("notatka o pominiętym pliku");
        assert!(note.starts_with("skipped key file"), "{note}");
        assert!(note.contains("brak"), "{note}");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn tilde_path_expands_with_home() {
        let e = expand_key_path("/abs/k").unwrap();
        assert_eq!(e, std::path::PathBuf::from("/abs/k"));
        if let Some(h) = std::env::var_os("HOME") {
            assert_eq!(
                expand_key_path("~/.ssh/k").unwrap(),
                std::path::PathBuf::from(&h).join(".ssh/k")
            );
            // Reszta zaczynająca się od separatora zostaje w katalogu domowym.
            assert_eq!(
                expand_key_path("~//etc/k").unwrap(),
                std::path::PathBuf::from(&h).join("etc/k")
            );
            assert!(
                expand_key_path("~/\\\\serwer\\k\\id")
                    .unwrap()
                    .starts_with(&h)
            );
        }
    }
}
