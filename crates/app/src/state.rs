use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use model::Document;
use tokio::sync::oneshot;
use uuid::Uuid;
use vault::Vault;

use crate::config::Config;

pub struct Unlocked {
    pub vault: Vault,
    pub doc: Document,
}

pub struct Live {
    pub session: ssh::Session,
    pub shell: ssh::ShellHandle,
    /// Nazwa hosta do dziennika diagnostycznego.
    pub name: String,
    /// Kanał SFTP do wysyłania plików, otwierany przy pierwszej wysyłce (`upload.rs`).
    pub sftp: tokio::sync::OnceCell<Arc<ssh::Sftp>>,
}

pub struct TrustAnswer {
    pub accept: bool,
    pub remember: bool,
}

/// Odpowiedzi użytkownika na pytanie serwera SSH (keyboard-interactive), po jednej na pole;
/// `None`, gdy użytkownik anulował okno.
pub type PromptAnswer = Option<Vec<zeroize::Zeroizing<String>>>;

const DIAG_LIMIT: usize = 500;

/// Limit czasu operacji na folderze synchronizacji. Folder bywa udziałem sieciowym (NFS, sshfs,
/// SMB), który po utracie sieci potrafi zawiesić odczyt na zawsze; operacja biegnie wtedy dalej
/// w wątku blokującym, ale komenda wraca z błędem i nie trzyma niczego, na co czeka blokada pliku.
/// W testach limity są krótsze, żeby test zawieszonego folderu nie trwał kilkunastu sekund.
#[cfg(not(test))]
pub const FOLDER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
#[cfg(test)]
pub const FOLDER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Krótszy limit dla sprawdzenia przed zapisem (`sync_pre`): to jedyna operacja na folderze
/// wykonywana pod blokadą dokumentu, więc tyle najdłużej czeka na nią blokada pliku.
#[cfg(not(test))]
const PRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(test)]
const PRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// Folder i wspólny skrót obu stron sprzed zapisu (wynik `sync_pre`).
pub type SyncPre = Option<(PathBuf, String)>;

/// Bieżący czas w sekundach epoki UNIX (0, gdy zegar jest przed epoką).
pub(crate) fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct AppState {
    pub path: PathBuf,
    pub data_dir: PathBuf,
    pub config: Mutex<Config>,
    /// Serializuje zapis `config.json` (wspólny plik tymczasowy): ostatni zapis niesie najnowszy stan.
    pub config_save: Mutex<()>,
    /// Dziennik diagnostyczny w pamięci. Nigdy nie trafiają tu hasła ani klucze.
    pub diag: Mutex<VecDeque<String>>,
    pub pending_link: Mutex<Option<String>>,
    /// Plik przyjęty przy pierwszym uruchomieniu (`commands::adopt_vault`): skrót jego treści
    /// i licznik blokad z tej chwili. Dopóki oba się zgadzają, plik nie był jeszcze odblokowany
    /// i można go odłożyć (`commands::discard_adopted`).
    pub adopted: Mutex<Option<(String, u64)>>,
    pub inner: tokio::sync::Mutex<Option<Unlocked>>,
    /// Plik odszyfrowany hasłem, który czeka na kod dodatkowego składnika. Żadna komenda poza
    /// `unlock_totp` nie ma do niego dostępu.
    pub pending_unlock: Mutex<Option<crate::mfa::PendingUnlock>>,
    /// Sekret TOTP z rozpoczętego włączania, jeszcze niezapisany w dokumencie.
    pub totp_enroll: Mutex<Option<crate::mfa::Enrollment>>,
    /// Plik z kluczem sprzętowym po podaniu hasła: jeszcze zaszyfrowany, czeka na klucz.
    pub pending_key: Mutex<Option<crate::hwkey::PendingKey>>,
    /// Rozpoczęte usuwanie klucza sprzętowego (sekrety kluczy, które zostają).
    pub key_removal: Mutex<Option<crate::hwkey::Removal>>,
    /// Klucz sprzętowy tego systemu; `None`, gdy jeszcze nieutworzony albo nieobsługiwany.
    pub authenticator: Mutex<Option<crate::hwkey::Key>>,
    /// Jedna operacja na kluczu sprzętowym naraz (urządzenie jest jedno).
    pub key_op: tokio::sync::Mutex<()>,
    pub sessions: Mutex<HashMap<Uuid, Arc<Live>>>,
    pub trust: Mutex<HashMap<Uuid, oneshot::Sender<TrustAnswer>>>,
    /// Otwarte pytania serwerów SSH do użytkownika (keyboard-interactive, np. kod jednorazowy).
    pub prompts: Mutex<HashMap<Uuid, oneshot::Sender<PromptAnswer>>>,
    pub rdp: Mutex<HashMap<Uuid, rdp::RdpClient>>,
    pub rdp_clip: Mutex<HashMap<Uuid, crate::rdp_sessions::SessionClip>>,
    /// Kontrola przepływu obrazu sesji RDP (potwierdzenia z interfejsu).
    pub rdp_flow: Mutex<HashMap<Uuid, Arc<crate::flow::Flow>>>,
    /// Kontrola przepływu wyjścia terminala sesji SSH (potwierdzenia z interfejsu).
    pub ssh_flow: Mutex<HashMap<Uuid, Arc<crate::flow::Flow>>>,
    /// Rozpoczęte wysyłki plików przez SFTP (`upload.rs`).
    pub uploads: crate::upload::Uploads,
    /// Przygotowane i trwające pobierania przez SFTP (`download.rs`).
    pub downloads: crate::download::Downloads,
    /// Przechwytywanie klawiszy systemowych przez sesję RDP (najwyżej jedno naraz).
    pub keys: crate::keys::Grabs,
    /// Licznik przeładowań interfejsu. Połączenie, które zaczęło się przed przeładowaniem, a skończyło
    /// po nim, nie ma karty w nowym interfejsie i zamyka się samo (jak przy blokadzie pliku).
    pub reloads: AtomicU64,
    /// Licznik blokad pliku (`lock_all`), zmieniany pod blokadą `inner`. Odblokowanie zapamiętuje go
    /// na początku i porzuca wynik, gdy plik zablokowano w trakcie (`commands::unlock_guard`).
    pub locks: AtomicU64,
    /// Pytanie o zakończenie programu zostało wysłane i czeka na odpowiedź.
    pub quit_pending: AtomicBool,
    /// Chwila ostatniej aktywności użytkownika (automatyczna blokada).
    pub activity: Mutex<crate::idle::Activity>,
    /// Jedna operacja na folderze synchronizacji naraz (`folder_io`). Trzymana w wątku blokującym,
    /// nigdy w zadaniu async, więc zawieszony folder nie blokuje środowiska tokio.
    pub sync_io: Arc<Mutex<()>>,
    /// Sprawdzanie stanu folderu (`sync_status`) jeszcze trwa: kolejne wywołanie co 30 s nie dokłada
    /// następnego wątku czekającego na zawieszony folder.
    pub sync_checking: Arc<AtomicBool>,
}

impl AppState {
    pub fn new(path: PathBuf) -> Self {
        let data_dir = path.parent().map(PathBuf::from).unwrap_or_default();
        let (config, warning) = Config::load(&data_dir.join("config.json"));
        let state = Self {
            path,
            data_dir,
            config: Mutex::new(config),
            config_save: Mutex::new(()),
            diag: Mutex::new(VecDeque::new()),
            pending_link: Mutex::new(None),
            adopted: Mutex::new(None),
            inner: tokio::sync::Mutex::new(None),
            pending_unlock: Mutex::new(None),
            totp_enroll: Mutex::new(None),
            pending_key: Mutex::new(None),
            key_removal: Mutex::new(None),
            authenticator: Mutex::new(None),
            key_op: tokio::sync::Mutex::new(()),
            sessions: Mutex::new(HashMap::new()),
            trust: Mutex::new(HashMap::new()),
            prompts: Mutex::new(HashMap::new()),
            rdp: Mutex::new(HashMap::new()),
            rdp_clip: Mutex::new(HashMap::new()),
            rdp_flow: Mutex::new(HashMap::new()),
            ssh_flow: Mutex::new(HashMap::new()),
            uploads: Mutex::new(HashMap::new()),
            downloads: Mutex::new(HashMap::new()),
            keys: crate::keys::Grabs::default(),
            reloads: AtomicU64::new(0),
            locks: AtomicU64::new(0),
            quit_pending: AtomicBool::new(false),
            activity: Mutex::new(crate::idle::Activity::now()),
            sync_io: Arc::new(Mutex::new(())),
            sync_checking: Arc::new(AtomicBool::new(false)),
        };
        if let Some(w) = warning {
            state.log(w);
        }
        state
    }

    /// Liczba sesji SSH i RDP w mapach.
    pub fn live_sessions(&self) -> usize {
        self.sessions.lock().expect("sessions").len() + self.rdp.lock().expect("rdp").len()
    }

    /// Zapamiętuje, że użytkownik właśnie czegoś użył (odmierzanie bezczynności).
    pub fn touch_activity(&self) {
        *self.activity.lock().expect("activity") = crate::idle::Activity::now();
    }

    /// Dopisuje wpis do dziennika diagnostycznego (czas to sekundy epoki UNIX).
    pub fn log(&self, msg: impl AsRef<str>) {
        let secs = unix_secs();
        let mut d = self.diag.lock().expect("diag");
        if d.len() >= DIAG_LIMIT {
            d.pop_front();
        }
        d.push_back(format!("{secs} {}", msg.as_ref()));
    }

    /// Zapisuje `config.json`. Błąd trafia do dziennika i do wyniku: komenda ustawień zgłasza go
    /// użytkownikowi, a zapis w tle (baza synchronizacji) tylko go loguje.
    pub fn save_config(&self) -> Result<(), String> {
        let _serial = self.config_save.lock().expect("config_save");
        let cfg = self.config.lock().expect("config").clone();
        cfg.save(&self.data_dir.join("config.json")).map_err(|e| {
            self.log(format!("could not save the configuration: {e}"));
            lang::tr!(
                "Could not save the configuration: {e}",
                "Nie udało się zapisać konfiguracji: {e}"
            )
        })
    }

    /// Wykonuje `f` (operację na folderze synchronizacji) w wątku blokującym, po jednej naraz
    /// (`sync_io`), i czeka na wynik najwyżej `limit`. Po upływie czasu zwraca błąd, a operacja
    /// kończy się sama, gdy folder odpowie.
    pub async fn folder_io<T, F>(&self, limit: std::time::Duration, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let io = self.sync_io.clone();
        let task = tokio::task::spawn_blocking(move || {
            let _one = io.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            f()
        });
        match tokio::time::timeout(limit, task).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(lang::tr!(
                "Sync folder operation failed: {e}",
                "Błąd operacji na folderze synchronizacji: {e}"
            )),
            Err(_) => Err(lang::pick(
                "The sync folder does not respond.",
                "Folder synchronizacji nie odpowiada.",
            )
            .into()),
        }
    }

    /// Przed zapisem: czy plik jest zsynchronizowany, więc po zapisie można go wysłać automatycznie.
    /// Zwraca folder i wspólny skrót obu stron. To on jest bazą dla wysyłki po zapisie, a nie
    /// `sync_base` z konfiguracji, które bywa puste albo nieaktualne (ustawienie folderu je zeruje),
    /// przez co zwykły zapis wyglądałby jak konflikt i wysyłka cicho by ustała. Wywołujący trzyma
    /// blokadę dokumentu, więc folder, który nie odpowiada w `PRE_TIMEOUT`, oznacza brak wysyłki.
    pub async fn sync_pre(&self) -> SyncPre {
        let folder = self.config.lock().expect("config").sync_folder.clone()?;
        let path = self.path.clone();
        let dir = folder.clone();
        let res = self
            .folder_io(PRE_TIMEOUT, move || {
                if !dir.is_dir() {
                    return None;
                }
                let local = sync::file_hash(&path).ok()??;
                let remote = sync::file_hash(&sync::remote_path(&dir)).ok()??;
                (local == remote).then_some(local)
            })
            .await;
        match res {
            Ok(hash) => hash.map(|h| (folder, h)),
            Err(e) => {
                self.log(format!("sync: automatic upload skipped: {e}"));
                None
            }
        }
    }

    /// Po zapisie: wysyła plik, jeśli przed zapisem był zsynchronizowany. Stan sprawdzamy ponownie,
    /// bo w trakcie zapisu zdalny plik mógł się zmienić (np. Syncthing dostarczył wersję z innej
    /// maszyny); wtedy nie wysyłamy, a użytkownik zobaczy konflikt w oknie synchronizacji.
    /// Wywołuje się ją po zwolnieniu blokady dokumentu. Błąd trafia tylko do dziennika.
    pub async fn sync_post(&self, pre: SyncPre) {
        let Some((folder, base)) = pre else { return };
        let path = self.path.clone();
        let dir = folder.clone();
        let res = self
            .folder_io(FOLDER_TIMEOUT, move || {
                match sync::status(&path, &dir, Some(&base))? {
                    sync::Status::LocalChanged => sync::push(&path, &dir, Some(&base)).map(Ok),
                    st => Ok(Err(st)),
                }
            })
            .await;
        let hash = match res.and_then(|r| r.map_err(|e| e.to_string())) {
            Ok(Ok(hash)) => hash,
            Ok(Err(st)) => {
                self.log(format!(
                    "sync: automatic upload skipped, state after saving: {st:?}"
                ));
                return;
            }
            Err(e) => {
                self.log(format!("sync: automatic upload failed: {e}"));
                return;
            }
        };
        let same = {
            let mut c = self.config.lock().expect("config");
            let same = c.sync_folder.as_deref() == Some(folder.as_path());
            if same {
                c.sync_base = Some(hash);
            }
            same
        };
        if same {
            // Błąd zapisu jest już w dzienniku; utracona baza daje najwyżej ostrożny konflikt.
            let _ = self.save_config();
            self.log("sync: file uploaded automatically");
        } else {
            self.log("sync: the folder was changed during the upload, the base was not saved");
        }
    }

    /// Wykonuje mutację na kopii dokumentu, zapisuje plik i dopiero potem podmienia stan.
    pub async fn mutate<R>(
        &self,
        f: impl FnOnce(&mut Document) -> Result<R, String>,
    ) -> Result<R, String> {
        let mut guard = self.inner.lock().await;
        let u = guard.as_mut().ok_or(lang::pick(
            "The hosts file is locked",
            "Plik z hostami jest zablokowany",
        ))?;
        let mut next = u.doc.clone();
        let out = f(&mut next)?;
        // Mutacja bez zmian nie zapisuje pliku: każdy zapis rotuje kopie `.bak` i wysyła plik
        // do synchronizacji, więc pusty zapis wypychałby starsze wersje z kopii.
        if next == u.doc {
            return Ok(out);
        }
        let pre = self.sync_pre().await;
        // Dokument z dodatkowym składnikiem jest zapisywany w wersji 2 formatu, której starszy
        // program nie otworzy (inaczej pominąłby ten wymóg i zgubił go przy zapisie).
        let was_protected = u.vault.protected();
        u.vault.set_protected(!next.mfa.is_empty());
        if let Err(e) = u.vault.save(&next) {
            u.vault.set_protected(was_protected);
            return Err(e.to_string());
        }
        u.doc = next;
        // Wysyłka biegnie już bez blokady dokumentu: zawieszony folder nie wstrzymuje blokady pliku.
        drop(guard);
        self.sync_post(pre).await;
        Ok(out)
    }

    /// Anuluje otwarte pytania o zaufanie do klucza hosta i pytania serwerów SSH do użytkownika.
    /// Upuszczenie nadawców kończy oczekiwanie w `ask_trust` i `ask_ssh_prompt` błędem odbioru,
    /// więc połączenie odrzuca klucz albo przerywa logowanie zamiast czekać 120 s.
    pub fn cancel_trust(&self) {
        self.trust.lock().expect("trust").clear();
        self.prompts.lock().expect("prompts").clear();
    }

    pub async fn read<R>(
        &self,
        f: impl FnOnce(&Document) -> Result<R, String>,
    ) -> Result<R, String> {
        let guard = self.inner.lock().await;
        let u = guard.as_ref().ok_or(lang::pick(
            "The hosts file is locked",
            "Plik z hostami jest zablokowany",
        ))?;
        f(&u.doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault::KdfParams;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mrm-app-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("hosts.mrm")
    }

    async fn unlocked(name: &str) -> AppState {
        let path = tmp(name);
        let doc = Document::default();
        let vault = Vault::create(&path, "tajne-haslo", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        state
    }

    #[tokio::test]
    async fn mutation_is_persisted_and_readable_after_reopen() {
        let state = unlocked("persist").await;
        state
            .mutate(|d| {
                d.tree
                    .add_folder("Firma", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        let (_, doc) = Vault::open::<Document>(&state.path, "tajne-haslo").unwrap();
        assert_eq!(doc.tree.folders.len(), 1);
        assert_eq!(doc.tree.folders[0].name, "Firma");
    }

    #[tokio::test]
    async fn failed_mutation_changes_neither_memory_nor_file() {
        let state = unlocked("fail").await;
        let res: Result<(), String> = state
            .mutate(|d| {
                d.tree
                    .add_folder("Tymczasowy", None)
                    .map_err(|e| e.to_string())?;
                Err("błąd w trakcie".into())
            })
            .await;
        assert!(res.is_err());
        assert_eq!(state.read(|d| Ok(d.tree.folders.len())).await.unwrap(), 0);
        let (_, doc) = Vault::open::<Document>(&state.path, "tajne-haslo").unwrap();
        assert!(doc.tree.folders.is_empty());
    }

    #[tokio::test]
    async fn autosync_pushes_only_when_previously_in_sync() {
        let state = unlocked("autosync").await;
        let remote = state.data_dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        let (_, base) = sync::sync(&state.path, &remote, None, None).unwrap();
        {
            let mut c = state.config.lock().unwrap();
            c.sync_folder = Some(remote.clone());
            c.sync_base = base;
        }
        // Zsynchronizowany plik: zmiana jest wysyłana automatycznie.
        state
            .mutate(|d| {
                d.tree
                    .add_folder("A", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&state.path).unwrap(),
            std::fs::read(sync::remote_path(&remote)).unwrap()
        );
        assert_eq!(
            state.config.lock().unwrap().sync_base,
            sync::file_hash(&state.path).unwrap()
        );

        // Ktoś zmienił zdalny plik: kolejny zapis nie może go nadpisać.
        std::fs::write(sync::remote_path(&remote), b"zmiana z innej maszyny").unwrap();
        state
            .mutate(|d| {
                d.tree
                    .add_folder("B", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(sync::remote_path(&remote)).unwrap(),
            b"zmiana z innej maszyny"
        );
        assert!(
            state
                .diag
                .lock()
                .unwrap()
                .iter()
                .all(|l| !l.contains("zmiana z innej maszyny"))
        );
    }

    #[tokio::test]
    async fn autosync_works_without_stored_base() {
        let state = unlocked("autosync-nobase").await;
        let remote = state.data_dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        // Folder ma już identyczny plik, a bazy nie ma (tak jest po ustawieniu folderu).
        std::fs::copy(&state.path, sync::remote_path(&remote)).unwrap();
        state.config.lock().unwrap().sync_folder = Some(remote.clone());
        assert_eq!(state.config.lock().unwrap().sync_base, None);
        state
            .mutate(|d| {
                d.tree
                    .add_folder("A", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&state.path).unwrap(),
            std::fs::read(sync::remote_path(&remote)).unwrap(),
            "zapis został wysłany mimo braku bazy"
        );
        assert_eq!(
            state.config.lock().unwrap().sync_base,
            sync::file_hash(&state.path).unwrap()
        );
        let konflikty = std::fs::read_dir(&remote)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".konflikt-")
            })
            .count();
        assert_eq!(konflikty, 0);
    }

    #[tokio::test]
    async fn autosync_skips_push_when_remote_changed_during_save() {
        let state = unlocked("autosync-race").await;
        let remote = state.data_dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        let (_, base) = sync::sync(&state.path, &remote, None, None).unwrap();
        {
            let mut c = state.config.lock().unwrap();
            c.sync_folder = Some(remote.clone());
            c.sync_base = base.clone();
        }
        let pre = state.sync_pre().await;
        assert!(pre.is_some());
        // Zapis lokalny i jednocześnie nowa wersja z innej maszyny.
        std::fs::write(&state.path, b"lokalny zapis").unwrap();
        std::fs::write(sync::remote_path(&remote), b"z innej maszyny").unwrap();
        state.sync_post(pre).await;
        assert_eq!(
            std::fs::read(sync::remote_path(&remote)).unwrap(),
            b"z innej maszyny"
        );
        assert_eq!(state.config.lock().unwrap().sync_base, base);
        let konflikty = std::fs::read_dir(&remote)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".konflikt-")
            })
            .count();
        assert_eq!(konflikty, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hung_sync_folder_does_not_hold_the_document_lock() {
        let state = unlocked("autosync-hung").await;
        let remote = state.data_dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        let (_, base) = sync::sync(&state.path, &remote, None, None).unwrap();
        {
            let mut c = state.config.lock().unwrap();
            c.sync_folder = Some(remote.clone());
            c.sync_base = base;
        }
        // Zawieszony folder: operacja na nim trzyma `sync_io` i nie wraca.
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (held, is_held) = std::sync::mpsc::channel::<()>();
        let io = state.sync_io.clone();
        let hang = std::thread::spawn(move || {
            let _g = io.lock().unwrap();
            held.send(()).unwrap();
            let _ = wait.recv();
        });
        is_held.recv().unwrap();
        // Sprawdzenie przed zapisem czeka najwyżej `PRE_TIMEOUT`, a zapis się udaje (bez wysyłki).
        let started = std::time::Instant::now();
        state
            .mutate(|d| {
                d.tree
                    .add_folder("A", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        assert!(started.elapsed() < PRE_TIMEOUT + std::time::Duration::from_secs(2));
        assert_eq!(state.read(|d| Ok(d.tree.folders.len())).await.unwrap(), 1);
        // Wysyłka nie potrzebuje blokady dokumentu i kończy się po `FOLDER_TIMEOUT`, nawet gdy
        // blokadę trzyma ktoś inny.
        let doc_lock = state.inner.lock().await;
        let started = std::time::Instant::now();
        let hash = sync::file_hash(&state.path).unwrap().unwrap();
        state.sync_post(Some((remote.clone(), hash))).await;
        assert!(started.elapsed() < FOLDER_TIMEOUT + std::time::Duration::from_secs(2));
        drop(doc_lock);
        let diag = state.diag.lock().unwrap().clone();
        assert_eq!(
            diag.iter()
                .filter(|l| l.contains("does not respond"))
                .count(),
            2,
            "{diag:?}"
        );
        release.send(()).unwrap();
        hang.join().unwrap();
    }

    #[tokio::test]
    async fn diagnostics_are_bounded() {
        let state = AppState::new(tmp("diag"));
        for i in 0..700 {
            state.log(format!("wpis {i}"));
        }
        let d = state.diag.lock().unwrap();
        assert_eq!(d.len(), 500);
        assert!(d.back().unwrap().ends_with("wpis 699"));
    }

    #[tokio::test]
    async fn mutation_without_changes_does_not_write_file() {
        let state = unlocked("noop").await;
        let before = std::fs::read(&state.path).unwrap();
        state.mutate(|_| Ok(())).await.unwrap();
        assert_eq!(std::fs::read(&state.path).unwrap(), before);
        assert!(!vault::backup_file(&state.path, 1).exists());

        // Prawdziwa zmiana nadal zapisuje plik (nowy nonce zmienia bajty).
        state
            .mutate(|d| {
                d.tree
                    .add_folder("Zmiana", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        assert_ne!(std::fs::read(&state.path).unwrap(), before);
    }

    #[tokio::test]
    async fn cancel_trust_drops_pending_questions() {
        let state = AppState::new(tmp("cancel-trust"));
        let (tx, rx) = oneshot::channel::<TrustAnswer>();
        state.trust.lock().unwrap().insert(Uuid::new_v4(), tx);
        let (ptx, prx) = oneshot::channel::<PromptAnswer>();
        state.prompts.lock().unwrap().insert(Uuid::new_v4(), ptx);
        state.cancel_trust();
        assert!(state.trust.lock().unwrap().is_empty());
        assert!(rx.await.is_err());
        // Pytanie serwera SSH (np. o kod jednorazowy) przepada razem z pytaniami o zaufanie.
        assert!(state.prompts.lock().unwrap().is_empty());
        assert!(prx.await.is_err());
    }

    /// Wstawia do mapy RDP prawdziwego klienta z atrapą procesu (bez sieci). Atrapa kończy się
    /// dopiero po zamknięciu jej wejścia, więc zdarzenie końca na zwróconym odbiorniku dowodzi,
    /// że klient został zamknięty. Poza Unix atrapy nie ma (`None`).
    #[cfg(unix)]
    fn insert_fake_rdp(state: &AppState) -> Option<tokio::sync::mpsc::Receiver<rdp::Event>> {
        // Prawdziwy klient RDP z atrapą procesu (bez sieci): kończy się dopiero po zamknięciu
        // jego wejścia, więc zdarzenie końca procesu dowodzi, że `close` zostało wywołane.
        let worker = tmp("reload-worker").with_file_name("rdp-worker");
        std::fs::write(&worker, "#!/bin/sh\ncat > /dev/null\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let (etx, erx) = tokio::sync::mpsc::channel(rdp::EVENT_QUEUE);
        let params = rdp::ConnectParams {
            host: "127.0.0.1".into(),
            port: 3389,
            username: "u".into(),
            domain: None,
            password: "p".into(),
            kerberos: false,
            kdc: None,
            width: 800,
            height: 600,
            profile: rdp::LinkProfile::Fast,
            webauthn: false,
            smartcard: rdp::CardRedirect::Off,
        };
        let mut attempts = 0;
        let client = loop {
            match rdp::RdpClient::spawn(&worker, params.clone(), etx.clone()) {
                Ok(c) => break c,
                // Świeżo zapisany skrypt bywa chwilowo zajęty (ETXTBSY) przy równoległych testach.
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 => {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => panic!("atrapa procesu: {e}"),
            }
        };
        drop(etx);
        state.rdp.lock().unwrap().insert(Uuid::new_v4(), client);
        Some(erx)
    }

    #[cfg(not(unix))]
    fn insert_fake_rdp(_state: &AppState) -> Option<tokio::sync::mpsc::Receiver<rdp::Event>> {
        None
    }

    #[tokio::test]
    async fn reload_closes_sessions_and_trust_but_keeps_file_unlocked() {
        let state = unlocked("reload").await;
        *state.pending_link.lock().unwrap() = Some("ssh://srv".into());
        let (tx, rx) = oneshot::channel::<TrustAnswer>();
        state.trust.lock().unwrap().insert(Uuid::new_v4(), tx);
        let erx = insert_fake_rdp(&state);
        crate::commands::reset_after_reload(&state).await;
        assert!(state.sessions.lock().unwrap().is_empty());
        assert!(state.rdp.lock().unwrap().is_empty(), "wpis RDP usunięty");
        if let Some(mut erx) = erx {
            assert!(
                tokio::time::timeout(std::time::Duration::from_secs(10), erx.recv())
                    .await
                    .is_ok(),
                "klient RDP nie został zamknięty"
            );
        }
        assert!(state.trust.lock().unwrap().is_empty());
        assert!(rx.await.is_err());
        // Plik zostaje odblokowany, a link czekający na odblokowanie nie ginie.
        assert!(state.read(|_| Ok(())).await.is_ok());
        assert_eq!(
            state.pending_link.lock().unwrap().as_deref(),
            Some("ssh://srv")
        );
        assert_eq!(state.reloads.load(std::sync::atomic::Ordering::SeqCst), 1);
        // Zamknięta sesja zostawia wpis w dzienniku (na Windows atrapy nie ma, więc brak wpisu).
        let logged = state.diag.lock().unwrap().len();
        assert_eq!(logged, usize::from(cfg!(unix)));
    }

    #[tokio::test]
    async fn reload_and_close_release_key_grab() {
        let state = unlocked("keys").await;
        let released = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let r = released.clone();
        state.keys.set(
            Uuid::new_v4(),
            Box::new(move || {
                r.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        );
        // `lock_all` i `reset_after_reload` zamykają sesje przez `close_all_sessions`.
        crate::commands::reset_after_reload(&state).await;
        assert_eq!(released.load(std::sync::atomic::Ordering::SeqCst), 1);
        // Drugi raz nie ma czego zwalniać.
        crate::commands::close_all_sessions(&state).await;
        assert_eq!(released.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn locked_state_rejects_access() {
        let state = AppState::new(tmp("locked"));
        assert!(state.read(|_| Ok(())).await.is_err());
        assert!(state.mutate(|_| Ok(())).await.is_err());
    }
}
