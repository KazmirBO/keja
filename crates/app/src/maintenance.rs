//! Synchronizacja, kopie zapasowe, dziennik diagnostyczny, konfiguracja lokalna i linki.

use std::path::PathBuf;

use model::link::{Link, parse_link};
use model::{Document, Id};
use serde::Serialize;
use tauri::State;

use crate::config::MAX_BACKUPS;
use crate::state::{AppState, FOLDER_TIMEOUT, Unlocked};

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

// ---------- synchronizacja ----------

#[derive(Serialize)]
pub struct SyncView {
    folder: Option<String>,
    /// "brak_pliku", "aktualny", "lokalne_zmiany", "zdalne_zmiany" albo "konflikt".
    status: Option<&'static str>,
    error: Option<String>,
}

#[derive(Serialize)]
pub struct SyncRun {
    view: SyncView,
    /// Po pobraniu zdalnej wersji plik jest zablokowany (mogło zmienić się hasło główne).
    locked: bool,
}

fn status_name(s: sync::Status) -> &'static str {
    match s {
        sync::Status::RemoteMissing => "brak_pliku",
        sync::Status::InSync => "aktualny",
        sync::Status::LocalChanged => "lokalne_zmiany",
        sync::Status::RemoteChanged => "zdalne_zmiany",
        sync::Status::Conflict => "konflikt",
    }
}

/// Zeruje znacznik trwającego sprawdzania, gdy operacja się skończy (także paniką).
struct CheckDone(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for CheckDone {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Stan synchronizacji do pokazania. Odczyt folderu biegnie poza środowiskiem async i z limitem
/// czasu (`AppState::folder_io`); gdy poprzednie sprawdzenie jeszcze trwa (folder nie odpowiada),
/// nie zaczyna kolejnego, tylko zgłasza błąd.
async fn sync_view(state: &AppState) -> SyncView {
    use std::sync::atomic::Ordering;
    let (folder, base) = {
        let c = state.config.lock().expect("config");
        (c.sync_folder.clone(), c.sync_base.clone())
    };
    let Some(folder) = folder else {
        return SyncView {
            folder: None,
            status: None,
            error: None,
        };
    };
    let res = if state.sync_checking.swap(true, Ordering::SeqCst) {
        Err(lang::pick(
            "The sync folder does not respond.",
            "Folder synchronizacji nie odpowiada.",
        )
        .to_string())
    } else {
        let done = CheckDone(state.sync_checking.clone());
        let (path, dir) = (state.path.clone(), folder.clone());
        state
            .folder_io(FOLDER_TIMEOUT, move || {
                let _done = done;
                sync::status(&path, &dir, base.as_deref())
            })
            .await
            .and_then(|r| r.map_err(err))
    };
    let (status, error) = match res {
        Ok(s) => (Some(status_name(s)), None),
        Err(e) => (None, Some(e)),
    };
    SyncView {
        folder: Some(folder.display().to_string()),
        status,
        error,
    }
}

#[tauri::command]
pub async fn sync_status(state: State<'_, AppState>) -> Result<SyncView, String> {
    Ok(sync_view(&state).await)
}

#[tauri::command]
pub async fn sync_set_folder(
    state: State<'_, AppState>,
    folder: Option<String>,
) -> Result<SyncView, String> {
    let folder = folder
        .map(|f| f.trim().to_owned())
        .filter(|f| !f.is_empty())
        .map(PathBuf::from);
    if let Some(f) = &folder {
        // Ścieżka względna zależałaby od katalogu, z którego uruchomiono program.
        if !f.is_absolute() {
            return Err(lang::pick(
                "The folder path must be absolute.",
                "Ścieżka folderu musi być bezwzględna.",
            )
            .into());
        }
        let dir = f.clone();
        if !state
            .folder_io(FOLDER_TIMEOUT, move || dir.is_dir())
            .await?
        {
            return Err(lang::tr!(
                "The folder does not exist: {}",
                "Folder nie istnieje: {}",
                f.display()
            ));
        }
    }
    {
        let mut c = state.config.lock().expect("config");
        c.sync_folder = folder;
        c.sync_base = None;
    }
    state.save_config()?;
    state.log("sync: folder changed");
    Ok(sync_view(&state).await)
}

/// Wynik `sync_pull_locked`.
struct SyncOutcome {
    status: sync::Status,
    new_base: Option<String>,
    pulled: bool,
}

/// Czy dany stan i rozstrzygnięcie kończą się pobraniem zdalnej wersji.
fn pulls(st: sync::Status, keep: Option<sync::Keep>) -> bool {
    matches!(
        (st, keep),
        (sync::Status::RemoteChanged, _) | (sync::Status::Conflict, Some(sync::Keep::Remote))
    )
}

/// Z treści zdalnego pliku do sprawdzenia potrzebny jest tylko dodatkowy składnik; reszta pól
/// (także nieznanych z nowszej wersji programu) jest pomijana.
#[derive(serde::Deserialize)]
struct MfaOnly {
    #[serde(default)]
    mfa: model::mfa::Mfa,
}

/// Czy zdalna wersja zdejmuje składnik otwierania, który chroni plik na tym komputerze: klucz
/// sprzętowy albo kody jednorazowe. Zwraca komunikat odmowy. Starsza wersja własnego pliku
/// (sprzed dodania klucza albo włączenia kodów) przechodzi kontrolę uwierzytelnienia, więc bez tego
/// ktoś z prawem zapisu do folderu i znający hasło mógłby po cichu zdjąć drugi składnik. Celowe
/// zdjęcie składnika na innym komputerze wymaga więc zdjęcia go także tutaj przed pobraniem.
/// Składniki lokalne pochodzą z odblokowanego pliku, a gdy plik jest zablokowany, z nagłówka.
fn removed_factor(
    local: Option<&[u8]>,
    remote: &[u8],
    unlocked: Option<&Unlocked>,
) -> Option<String> {
    let Ok(theirs) = vault::header_info(remote) else {
        // Struktury pliku pilnuje `validate_bytes` przed tą kontrolą.
        return None;
    };
    let ours = local.and_then(|d| vault::header_info(d).ok());
    let local_key = unlocked.is_some_and(|u| !u.vault.keys().is_empty())
        || ours.is_some_and(|i| i.hardware_key);
    // Wersja 2 bez listy kluczy zapisuje tylko plik z dodatkowym składnikiem w dokumencie.
    let local_codes = unlocked.is_some_and(|u| u.doc.mfa.totp.is_some())
        || ours.is_some_and(|i| i.protected && !i.hardware_key);
    if local_key && !theirs.hardware_key {
        return Some(
            lang::pick("The remote file does not require the security key that protects the file on this computer, so it was not downloaded (it could be a planted older version). If the key was removed on purpose on another computer, remove it here too (Settings) and sync again.", "Zdalny plik nie wymaga klucza sprzętowego, którym jest chroniony plik na tym komputerze, \
             więc go nie pobrano (mogłaby to być podrzucona starsza wersja). Jeśli klucz usunięto \
             celowo na innym komputerze, usuń go także tutaj (Ustawienia) i zsynchronizuj ponownie.")
                .into(),
        );
    }
    if !local_codes {
        return None;
    }
    let codes_gone = if !theirs.protected {
        // Wersja 1 formatu nie niesie dodatkowego składnika.
        true
    } else {
        // Ten sam klucz treści: sprawdzamy dokument. Inny klucz (inne hasło albo lista kluczy):
        // nie ma czym, a nagłówek w wersji 2 nie przeczy ochronie.
        match unlocked.map(|u| u.vault.read_bytes::<MfaOnly>(remote)) {
            Some(Ok(Some(doc))) => doc.mfa.totp.is_none(),
            Some(Ok(None)) | None => false,
            Some(Err(_)) => true,
        }
    };
    codes_gone.then(|| {
        lang::pick("The remote file does not require the one-time codes that protect the file on this computer, so it was not downloaded (it could be a planted older version). If the codes were turned off on purpose on another computer, turn them off here too (Settings) and sync again.", "Zdalny plik nie wymaga kodów jednorazowych, które chronią plik na tym komputerze, więc go \
         nie pobrano (mogłaby to być podrzucona starsza wersja). Jeśli kody wyłączono celowo \
         na innym komputerze, wyłącz je także tutaj (Ustawienia) i zsynchronizuj ponownie.")
            .into()
    })
}

/// Właściwa synchronizacja na `AppState`, bez `AppHandle` (dzięki temu da się ją testować).
/// Zdalny plik jest czytany raz, poza blokadą dokumentu i z limitem czasu, a stan, kontrola
/// i pobranie używają tych samych bajtów (plik zmieniany w trakcie nie podmieni sprawdzonej
/// wersji). Zdalny plik, który nie jest poprawnym plikiem MRMV, nie jest pobierany (błąd, lokalny
/// plik i konfiguracja bez zmian); poprawny plik z innym hasłem jest legalny. Nie jest też pobierany
/// plik, który zdejmuje klucz sprzętowy albo kody jednorazowe chroniące plik lokalny
/// (`removed_factor`). Po pobraniu klucz
/// znika z pamięci pod tą samą blokadą dokumentu, co zapis pliku (współbieżny `mutate` nie
/// nadpisze pobranego pliku starym dokumentem), potem anulowane są pytania o zaufanie. Wysyłka
/// do folderu biegnie już bez blokady dokumentu. Zamknięcie sesji i zdarzenie `vault-locked`
/// robi wywołujący przez `lock_all`.
async fn sync_pull_locked(
    state: &AppState,
    folder: &std::path::Path,
    base: Option<&str>,
    keep: Option<sync::Keep>,
) -> Result<SyncOutcome, String> {
    let dir = folder.to_owned();
    let remote = state
        .folder_io(FOLDER_TIMEOUT, move || sync::read_remote(&dir))
        .await?
        .map_err(err)?;
    let remote_hash = remote.as_deref().map(sync::hash_bytes);
    // Blokada dokumentu na czas odczytu i podmiany lokalnego pliku, żeby zapis z interfejsu
    // się nie wtrącił. Lokalny plik leży w katalogu danych, nie w folderze synchronizacji.
    let mut guard = state.inner.lock().await;
    let local = sync::read_capped(&state.path).map_err(err)?;
    let local_hash = local.as_deref().map(sync::hash_bytes);
    let status = sync::classify(local_hash.as_deref(), remote_hash.as_deref(), base);
    let (new_base, pulled) = match (status, keep) {
        (sync::Status::InSync, _) => (local_hash, false),
        (sync::Status::Conflict, None) => {
            return Err(lang::pick(
                "Conflict: choose which version to keep.",
                "Konflikt: wybierz, którą wersję zachować.",
            )
            .to_string());
        }
        (st, k) if pulls(st, k) => {
            let data = remote
                .as_deref()
                .ok_or_else(|| sync::Error::RemoteMissing.to_string())?;
            // Kontrola strukturalna, a gdy plik ma ten sam klucz co odblokowany sejf (ta sama sól
            // i parametry KDF), także pełne uwierzytelnienie: plik obcięty w szyfrogramie odpada.
            let checked = vault::validate_bytes(data).and_then(|()| match guard.as_ref() {
                Some(u) => u.vault.verify_bytes(data).map(|_| ()),
                None => Ok(()),
            });
            if let Err(e) = checked {
                state.log(format!("sync: download refused, remote file: {e}"));
                return Err(lang::tr!(
                    "The remote file does not look like a valid hosts file ({e}). It was not downloaded, the local file stays unchanged.",
                    "Zdalny plik nie wygląda na poprawny plik z hostami ({e}). Nie pobrano go, lokalny plik zostaje bez zmian."
                ));
            }
            if let Some(msg) = removed_factor(local.as_deref(), data, guard.as_ref()) {
                state.log("sync: download refused, the remote file removes an opening factor");
                return Err(msg);
            }
            let hash = sync::pull_bytes(&state.path, local.as_deref(), data, base).map_err(err)?;
            *guard = None;
            (Some(hash), true)
        }
        _ => {
            let data = local.ok_or_else(|| sync::Error::LocalMissing.to_string())?;
            drop(guard);
            let dir = folder.to_owned();
            let base = base.map(str::to_owned);
            let hash = state
                .folder_io(FOLDER_TIMEOUT, move || {
                    sync::push_bytes(&data, &dir, base.as_deref(), remote_hash.as_deref())
                })
                .await?
                .map_err(err)?;
            (Some(hash), false)
        }
    };
    if pulled {
        state.cancel_trust();
        state.log(
            "sync: the previous local version was kept in a file ending with .przed-pobraniem",
        );
    }
    Ok(SyncOutcome {
        status,
        new_base,
        pulled,
    })
}

/// Synchronizuje zgodnie ze stanem. W konflikcie wymaga `keep` ("local" albo "remote").
#[tauri::command]
pub async fn sync_run(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    keep: Option<String>,
) -> Result<SyncRun, String> {
    let keep = match keep.as_deref() {
        None => None,
        Some("local") => Some(sync::Keep::Local),
        Some("remote") => Some(sync::Keep::Remote),
        Some(_) => {
            return Err(lang::pick(
                "Unknown resolution choice.",
                "Nieznany wybór rozstrzygnięcia.",
            )
            .into());
        }
    };
    let (folder, base) = {
        let c = state.config.lock().expect("config");
        (
            c.sync_folder.clone().ok_or(lang::pick(
                "Sync is not configured.",
                "Synchronizacja nie jest skonfigurowana.",
            ))?,
            c.sync_base.clone(),
        )
    };
    let out = sync_pull_locked(&state, &folder, base.as_deref(), keep).await?;
    if out.pulled {
        // Klucz już zniknął pod blokadą; `lock_all` dokańcza resztę (zaufanie, sesje, zdarzenie).
        crate::commands::lock_all(&app, &state, "sync: file locked after the download").await;
    }
    let same_folder = {
        let mut c = state.config.lock().expect("config");
        let same = c.sync_folder.as_deref() == Some(folder.as_path());
        if same {
            c.sync_base = out.new_base;
        }
        same
    };
    if same_folder {
        // Błąd zapisu jest już w dzienniku; utracona baza daje najwyżej ostrożny konflikt.
        let _ = state.save_config();
    } else {
        state.log("sync: the folder was changed meanwhile, the base was not saved");
    }
    state.log(format!(
        "sync: {}{}",
        status_name(out.status),
        if out.pulled {
            ", remote version downloaded"
        } else {
            ""
        }
    ));
    Ok(SyncRun {
        view: sync_view(&state).await,
        locked: out.pulled,
    })
}

/// Różnice między wersją lokalną a plikiem z folderu synchronizacji.
#[derive(Serialize)]
pub struct SyncDiff {
    /// `false`: plik z folderu ma inne hasło główne, więc nie da się go odczytać kluczem z pamięci.
    readable: bool,
    diff: Option<model::diff::DocDiff>,
}

/// Porównuje dokument z pamięci z plikiem z folderu. Plik jest tylko czytany: przechodzi tę samą
/// kontrolę struktury co przed pobraniem, a odszyfrowuje go klucz z pamięci (bez pytania o hasło).
/// Wynik nazywa różnice bez wartości pól, więc hasła i klucze nie trafiają do interfejsu;
/// komunikaty błędów nie przytaczają treści pliku.
async fn sync_diff_for(state: &AppState, folder: &std::path::Path) -> Result<SyncDiff, String> {
    if state.inner.lock().await.is_none() {
        return Err(lang::pick(
            "The hosts file is locked",
            "Plik z hostami jest zablokowany",
        )
        .into());
    }
    // Odczyt folderu poza blokadą dokumentu i z limitem czasu.
    let dir = folder.to_owned();
    let remote = state
        .folder_io(FOLDER_TIMEOUT, move || sync::read_remote(&dir))
        .await?
        .map_err(err)?
        .ok_or(lang::pick(
            "There is no hosts file in the sync folder yet.",
            "W folderze synchronizacji nie ma jeszcze pliku z hostami.",
        ))?;
    // Blokada dokumentu na czas porównania, żeby porównywać spójną wersję lokalną.
    let guard = state.inner.lock().await;
    let u = guard.as_ref().ok_or(lang::pick(
        "The hosts file is locked",
        "Plik z hostami jest zablokowany",
    ))?;
    vault::validate_bytes(&remote).map_err(|e| {
        lang::tr!(
            "The file in the folder does not look like a valid hosts file ({e}).",
            "Plik w folderze nie wygląda na poprawny plik z hostami ({e})."
        )
    })?;
    let other = u
        .vault
        .read_bytes::<Document>(&remote)
        .map_err(|e| match e {
            vault::Error::Decrypt => {
                lang::pick("The file in the folder is damaged: it does not pass authentication.", "Plik w folderze jest uszkodzony: nie przechodzi uwierzytelnienia.").to_string()
            }
            vault::Error::Serde(_) => {
                lang::pick("The file in the folder has an unknown structure (it may come from a newer version of the program).", "Plik w folderze ma nieznaną strukturę (być może pochodzi z nowszej wersji programu).")
                    .to_string()
            }
            other => lang::tr!("Cannot read the file from the folder: {other}.", "Nie można odczytać pliku z folderu: {other}."),
        })?;
    Ok(match other {
        None => SyncDiff {
            readable: false,
            diff: None,
        },
        Some(doc) => SyncDiff {
            readable: true,
            diff: Some(model::diff::diff(&u.doc, &doc)),
        },
    })
}

/// Pokazuje, czym różni się wersja lokalna od pliku w folderze synchronizacji. Niczego nie zmienia.
#[tauri::command]
pub async fn sync_diff(state: State<'_, AppState>) -> Result<SyncDiff, String> {
    let folder = state
        .config
        .lock()
        .expect("config")
        .sync_folder
        .clone()
        .ok_or(lang::pick(
            "Sync is not configured.",
            "Synchronizacja nie jest skonfigurowana.",
        ))?;
    sync_diff_for(&state, &folder).await
}

// ---------- kopie zapasowe ----------

#[derive(Serialize)]
pub struct BackupInfo {
    n: usize,
    modified: u64,
    size: u64,
}

#[tauri::command]
pub async fn list_backups(state: State<'_, AppState>) -> Result<Vec<BackupInfo>, String> {
    let mut out = Vec::new();
    for n in 1..=MAX_BACKUPS {
        let p = vault::backup_file(&state.path, n);
        let Ok(meta) = std::fs::metadata(&p) else {
            continue;
        };
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        out.push(BackupInfo {
            n,
            modified,
            size: meta.len(),
        });
    }
    Ok(out)
}

/// Odszyfrowuje kopię zapasową. Kopię bez kluczy sprzętowych otwiera samo hasło. Kopia z tą samą
/// listą kluczy co otwarty plik korzysta z klucza danych z pamięci, więc klucza nie trzeba
/// dotykać. Kopii z inną listą kluczy program nie odczyta.
pub(crate) async fn read_backup(
    state: &AppState,
    n: usize,
    password: String,
) -> Result<Document, String> {
    let bad_password = || {
        lang::pick(
            "Wrong password for this backup or a damaged backup.",
            "Nieprawidłowe hasło dla tej kopii albo uszkodzona kopia.",
        )
        .to_string()
    };
    let file = vault::backup_file(&state.path, n);
    let password = zeroize::Zeroizing::new(password);
    let (probe_file, probe) = (file.clone(), password.clone());
    let plain =
        tokio::task::spawn_blocking(move || vault::open_backup::<Document>(&probe_file, &probe))
            .await
            .map_err(err)?;
    match plain {
        Ok(doc) => Ok(doc),
        Err(vault::Error::NeedsKey) => {
            let guard = state.inner.lock().await;
            let u = guard.as_ref().ok_or(lang::pick(
                "The hosts file is locked",
                "Plik z hostami jest zablokowany",
            ))?;
            // Argon2 liczy się długo: `block_in_place` nie zatrzymuje innych zadań tokio.
            tokio::task::block_in_place(|| u.vault.open_sibling::<Document>(&file, &password))
                .map_err(|e| match e {
                    vault::Error::Decrypt => bad_password(),
                    vault::Error::NeedsKey => {
                        lang::pick("This backup has a different list of security keys than the open file, so the program cannot read it.", "Ta kopia ma inną listę kluczy sprzętowych niż otwarty plik, więc program \
                         nie może jej odczytać.")
                            .to_string()
                    }
                    other => other.to_string(),
                })
        }
        Err(vault::Error::Decrypt) => Err(bad_password()),
        Err(other) => Err(other.to_string()),
    }
}

/// Kopia, którą ekran odblokowania proponuje, gdy pliku z hostami nie ma albo nie ma on struktury
/// pliku z hostami (wtedy nie da się go odblokować, a przywracanie z Ustawień wymaga odblokowania).
#[derive(Serialize, Debug, PartialEq)]
pub struct BackupRescue {
    n: usize,
    modified: u64,
    /// `true`: pliku nie ma; `false`: plik jest uszkodzony.
    missing: bool,
}

/// Najnowsza kopia o poprawnej strukturze, gdy plik główny nie istnieje albo jest uszkodzony.
/// Plik o poprawnej strukturze nie dostaje propozycji: błąd odszyfrowania może oznaczać złe hasło,
/// a ten plik zostałby wtedy niepotrzebnie zastąpiony starszą wersją.
fn rescue_candidate(path: &std::path::Path) -> Option<BackupRescue> {
    let missing = match std::fs::symlink_metadata(path) {
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => return None,
    };
    if !missing {
        match vault::validate_file(path) {
            Ok(()) => return None,
            // Błąd odczytu (np. brak uprawnień) to nie uszkodzenie; za duży plik już tak.
            Err(vault::Error::Io(e)) if e.kind() != std::io::ErrorKind::InvalidData => return None,
            // Plik zapisany przez nowszą wersję programu jest poprawny, tylko nieobsługiwany tutaj:
            // zastąpienie go starszą kopią wyrzuciłoby nowsze dane z obiegu (także z synchronizacji).
            Err(vault::Error::UnsupportedVersion(_) | vault::Error::UnsupportedFeatures) => {
                return None;
            }
            Err(_) => {}
        }
    }
    (1..=MAX_BACKUPS).find_map(|n| {
        let file = vault::backup_file(path, n);
        vault::validate_file(&file).ok()?;
        let modified = std::fs::metadata(&file)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Some(BackupRescue {
            n,
            modified,
            missing,
        })
    })
}

/// Propozycja kopii dla ekranu odblokowania (`None`, gdy plik jest odblokowany albo nie ma czego
/// proponować).
#[tauri::command]
pub async fn backup_rescue(state: State<'_, AppState>) -> Result<Option<BackupRescue>, String> {
    backup_rescue_in(&state).await
}

async fn backup_rescue_in(state: &AppState) -> Result<Option<BackupRescue>, String> {
    if state.inner.lock().await.is_some() {
        return Ok(None);
    }
    let path = state.path.clone();
    tokio::task::spawn_blocking(move || rescue_candidate(&path))
        .await
        .map_err(err)
}

/// Ustawia kopię nr `n` jako plik z hostami, gdy pliku nie ma albo jest uszkodzony. Plik zostaje
/// zablokowany: kopię otwiera hasło (i klucz sprzętowy), które obowiązywały w chwili jej zapisu.
/// Uszkodzony plik nie jest usuwany, tylko dostaje końcówkę `.uszkodzony-<czas>`; jego ścieżkę
/// zwraca komenda.
#[tauri::command]
pub async fn rescue_backup(state: State<'_, AppState>, n: usize) -> Result<Option<String>, String> {
    rescue_backup_in(&state, n).await
}

async fn rescue_backup_in(state: &AppState, n: usize) -> Result<Option<String>, String> {
    if !(1..=MAX_BACKUPS).contains(&n) {
        return Err(lang::pick("Invalid backup number.", "Nieprawidłowy numer kopii.").into());
    }
    // Blokada dokumentu wyklucza równoczesne odblokowanie i tworzenie pliku.
    let guard = state.inner.lock().await;
    if guard.is_some() {
        return Err(lang::pick(
            "The hosts file is unlocked; backups are restored in Settings.",
            "Plik z hostami jest odblokowany; kopie przywraca się w Ustawieniach.",
        )
        .into());
    }
    let path = state.path.clone();
    let aside = tokio::task::spawn_blocking(move || {
        if rescue_candidate(&path).is_none() {
            return Err(
                lang::pick("The hosts file has a valid structure, so it was not replaced with the backup. If the password does not match, backups are restored in Settings after unlocking.", "Plik z hostami ma poprawną strukturę, więc nie zastąpiono go kopią. Jeśli hasło \
                 się nie zgadza, kopie przywraca się w Ustawieniach po odblokowaniu.")
                    .to_string(),
            );
        }
        vault::promote_backup(&path, n).map_err(err)
    })
    .await
    .map_err(err)??;
    // Odłożone kroki odblokowania dotyczą poprzedniej treści pliku.
    crate::hwkey::clear(state);
    crate::mfa::clear(state);
    drop(guard);
    state.log(format!(
        "restored backup no. {n} as the hosts file{}",
        if aside.is_some() {
            "; the damaged file was kept under a name ending with .uszkodzony"
        } else {
            ""
        }
    ));
    Ok(aside.map(|p| p.display().to_string()))
}

/// Przywraca dokument z kopii. Hasło jest potrzebne, bo kopia mogła powstać przed zmianą hasła głównego.
#[tauri::command]
pub async fn restore_backup(
    state: State<'_, AppState>,
    n: usize,
    password: String,
) -> Result<(), String> {
    restore_in(&state, n, password).await
}

/// Przywraca kopię nr `n`; wspólna część komendy i testów.
pub(crate) async fn restore_in(state: &AppState, n: usize, password: String) -> Result<(), String> {
    if !(1..=MAX_BACKUPS).contains(&n) {
        return Err(lang::pick("Invalid backup number.", "Nieprawidłowy numer kopii.").into());
    }
    let doc = read_backup(state, n, password).await?;
    // Dodatkowy składnik (kody jednorazowe) zostaje bieżący: kopia nie może go wyłączyć bez kodu
    // ani przywrócić zużytych kodów zapasowych czy dawnego sekretu.
    let differs = state
        .mutate(|d| {
            let mfa = std::mem::take(&mut d.mfa);
            let differs = doc.mfa != mfa;
            *d = doc;
            d.mfa = mfa;
            Ok(differs)
        })
        .await?;
    state.log(format!("restored backup no. {n}"));
    if differs {
        state.log(format!(
            "restored backup no. {n}; the one-time code settings stay as they are now"
        ));
    }
    Ok(())
}

// ---------- diagnostyka i konfiguracja lokalna ----------

#[tauri::command]
pub async fn get_diagnostics(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(state.diag.lock().expect("diag").iter().cloned().collect())
}

#[tauri::command]
pub async fn clear_diagnostics(state: State<'_, AppState>) -> Result<(), String> {
    state.diag.lock().expect("diag").clear();
    Ok(())
}

#[derive(Serialize)]
pub struct LocalConfig {
    log_sessions: bool,
    rdp_clipboard: bool,
    logs_dir: String,
    backup_count: usize,
    check_updates: bool,
    prerelease_updates: bool,
    /// Wybrany język interfejsu albo `null`, gdy wyboru nie było (interfejs bierze język systemu).
    language: Option<String>,
}

#[tauri::command]
pub async fn get_local_config(state: State<'_, AppState>) -> Result<LocalConfig, String> {
    Ok(local_config(&state))
}

fn local_config(state: &AppState) -> LocalConfig {
    // Jedna blokada: dwa `lock()` w jednym wyrażeniu zakleszczały wątek, bo tymczasowa blokada
    // z pierwszego pola żyje do końca całego wyrażenia.
    let (log_sessions, rdp_clipboard, backup_count, check_updates, prerelease_updates, language) = {
        let c = state.config.lock().expect("config");
        (
            c.log_sessions,
            c.rdp_clipboard,
            c.backup_count,
            c.check_updates,
            c.prerelease_updates,
            // Wartość spoza listy (np. wpisana ręcznie w pliku) liczy się jak brak wyboru.
            c.language
                .as_deref()
                .filter(|l| crate::config::LANGUAGES.contains(l))
                .map(str::to_owned),
        )
    };
    LocalConfig {
        log_sessions,
        rdp_clipboard,
        backup_count,
        check_updates,
        prerelease_updates,
        language,
        logs_dir: state.data_dir.join("logs").display().to_string(),
    }
}

/// Zmienia liczbę kopii zapasowych: zapis w config.json, ustawienie w otwartym pliku i usunięcie
/// kopii o numerach powyżej nowego limitu (do 20).
#[tauri::command]
pub async fn set_backup_count(state: State<'_, AppState>, count: usize) -> Result<(), String> {
    if !(1..=MAX_BACKUPS).contains(&count) {
        return Err(lang::tr!(
            "The number of backups must be a number from 1 to {MAX_BACKUPS}.",
            "Liczba kopii zapasowych musi być liczbą od 1 do {MAX_BACKUPS}."
        ));
    }
    state.config.lock().expect("config").backup_count = count;
    // Bez zapisu w config.json nie usuwamy kopii: po ponownym uruchomieniu wróciłby stary limit.
    state.save_config()?;
    if let Some(u) = state.inner.lock().await.as_mut() {
        u.vault.set_backup_count(count);
    }
    let removed = prune_backups(&state.path, count);
    state.log(format!("backups: limit {count}, removed {removed}"));
    Ok(())
}

/// Usuwa `.bak{n}` dla n w (count+1)..=MAX_BACKUPS; zwraca liczbę usuniętych.
fn prune_backups(path: &std::path::Path, count: usize) -> usize {
    ((count + 1)..=MAX_BACKUPS)
        .filter(|&n| std::fs::remove_file(vault::backup_file(path, n)).is_ok())
        .count()
}

#[tauri::command]
pub async fn set_log_sessions(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    state.config.lock().expect("config").log_sessions = enabled;
    state.save_config()
}

/// Włącza albo wyłącza sprawdzanie nowej wersji przy starcie (pytanie do GitHuba wysyła interfejs).
#[tauri::command]
pub async fn set_check_updates(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    state.config.lock().expect("config").check_updates = enabled;
    state.save_config()
}

/// Włącza albo wyłącza informowanie o wydaniach wstępnych (rc) przy wersji stabilnej.
#[tauri::command]
pub async fn set_prerelease_updates(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<(), String> {
    state.config.lock().expect("config").prerelease_updates = enabled;
    state.save_config()
}

/// Zapisuje język interfejsu dla tej maszyny i przełącza na niego komunikaty backendu, które
/// przechodzą przez `lang` (na razie błędy bibliotek; komunikaty samej aplikacji i dziennik
/// diagnostyczny zostają po polsku). Działa także przy zablokowanym pliku, bo język wybiera się
/// już na ekranie odblokowania.
#[tauri::command]
pub async fn set_language(state: State<'_, AppState>, language: String) -> Result<(), String> {
    let Some(chosen) = known_language(&language) else {
        return Err(lang::pick("Unknown interface language.", "Nieznany język interfejsu.").into());
    };
    lang::set(chosen);
    state.config.lock().expect("config").language = Some(language);
    state.save_config()
}

/// Interfejs zgłasza język, w którym działa, gdy użytkownik go nie wybierał (język systemu).
/// Niczego nie zapisuje: przełącza tylko komunikaty backendu, żeby zgadzały się z interfejsem.
#[tauri::command]
pub fn ui_language(language: String) -> Result<(), String> {
    let Some(shown) = known_language(&language) else {
        return Err(lang::pick("Unknown interface language.", "Nieznany język interfejsu.").into());
    };
    lang::set(shown);
    Ok(())
}

/// Język o podanym kodzie, o ile jest na liście języków interfejsu.
fn known_language(code: &str) -> Option<lang::Lang> {
    crate::config::LANGUAGES
        .contains(&code)
        .then(|| lang::Lang::from_code(code))
        .flatten()
}

/// Strona wydań programu. Stała: komenda otwierająca przeglądarkę nie przyjmuje adresu z interfejsu.
pub const RELEASES_URL: &str = "https://github.com/KazmirBO/keja/releases";

/// Otwiera stronę wydań w domyślnej przeglądarce systemu. Adres jest stałą programu, więc do
/// polecenia systemowego nie trafia nic, co pochodzi z interfejsu albo z sieci.
#[tauri::command]
pub fn open_releases_page(state: State<'_, AppState>) -> Result<(), String> {
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("explorer");
        c.arg(RELEASES_URL);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(RELEASES_URL);
        c
    };
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    match cmd.spawn() {
        Ok(mut child) => {
            // Zbiera proces, żeby po zakończeniu xdg-open nie zostawał jako zombie.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            Ok(())
        }
        Err(e) => {
            state.log(format!("could not open the releases page: {e}"));
            Err(lang::tr!(
                "Could not open the browser. Address of the releases page: {RELEASES_URL}",
                "Nie udało się otworzyć przeglądarki. Adres strony wydań: {RELEASES_URL}"
            ))
        }
    }
}

#[tauri::command]
pub async fn set_rdp_clipboard(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    state.config.lock().expect("config").rdp_clipboard = enabled;
    // Wyłączenie działa od razu także wtedy, gdy nie udało się go zapisać na później.
    let saved = state.save_config();
    if !enabled {
        crate::rdp_sessions::clipboard_disabled(&state);
    }
    state.log(if enabled {
        "RDP clipboard on"
    } else {
        "RDP clipboard off"
    });
    saved
}

// ---------- linki ----------

#[derive(Serialize)]
pub struct LinkView {
    protocol: model::Protocol,
    host: String,
    port: Option<u16>,
    /// Port po rozstrzygnięciu: z linku albo domyślny dla protokołu. Jedno źródło dla dopasowania
    /// hosta i dla tekstu pytania w interfejsie.
    resolved_port: u16,
    username: Option<String>,
    domain: Option<String>,
    /// Zapisany host o tym samym adresie, protokole i porcie (link bez portu oznacza port
    /// domyślny protokołu). Interfejs pyta przed połączeniem, link nigdy nie łączy sam.
    matching_host: Option<Id>,
}

fn link_view(doc: &Document, link: Link) -> LinkView {
    let port = link.port.unwrap_or(link.protocol.default_port());
    let matching_host = doc
        .tree
        .hosts
        .iter()
        .find(|h| {
            h.protocol == link.protocol
                && h.address.eq_ignore_ascii_case(&link.host)
                && doc
                    .tree
                    .resolve(h.id)
                    .map(|r| r.port == port)
                    .unwrap_or(false)
        })
        .map(|h| h.id);
    LinkView {
        protocol: link.protocol,
        host: link.host,
        port: link.port,
        resolved_port: port,
        username: link.username,
        domain: link.domain,
        matching_host,
    }
}

#[tauri::command]
pub async fn resolve_link(state: State<'_, AppState>, url: String) -> Result<LinkView, String> {
    let link = parse_link(&url)
        .map_err(|e| lang::tr!("Invalid link: {e}.", "Nieprawidłowy link: {e}."))?;
    state.read(|doc| Ok(link_view(doc, link))).await
}

/// Link przekazany w argumentach uruchomienia, odbierany raz po odblokowaniu.
#[tauri::command]
pub async fn take_pending_link(state: State<'_, AppState>) -> Result<Option<String>, String> {
    Ok(state.pending_link.lock().expect("pending").take())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_without_port_matches_only_default_port() {
        let mut doc = Document::default();
        let h = doc
            .tree
            .add_host("srv", "srv", model::Protocol::Ssh, None)
            .unwrap();
        doc.tree
            .hosts
            .iter_mut()
            .find(|x| x.id == h)
            .unwrap()
            .fields
            .port = Some(2222);
        let link = |u: &str| link_view(&doc, parse_link(u).unwrap()).matching_host;
        assert_eq!(link("ssh://srv"), None, "port domyślny 22 to inny host");
        assert_eq!(link("ssh://srv:2222"), Some(h));
        assert_eq!(link("rdp://srv:2222"), None, "inny protokół");
        let view = |u: &str| link_view(&doc, parse_link(u).unwrap());
        assert_eq!(
            (view("ssh://srv").port, view("ssh://srv").resolved_port),
            (None, 22)
        );
        assert_eq!(view("rdp://srv").resolved_port, 3389);
        assert_eq!(view("ssh://srv:2222").resolved_port, 2222);
    }

    #[test]
    fn local_config_does_not_deadlock() {
        let dir = std::env::temp_dir().join(format!("mrm-localcfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = std::sync::Arc::new(AppState::new(dir.join("hosts.mrm")));
        let (tx, rx) = std::sync::mpsc::channel();
        let s = state.clone();
        std::thread::spawn(move || {
            let cfg = local_config(&s);
            let _ = tx.send(cfg.rdp_clipboard);
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok(),
            "odczyt konfiguracji lokalnej zawisł"
        );
        // Blokada konfiguracji jest wolna po odczycie.
        assert!(state.config.try_lock().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_backups_removes_only_numbers_above_limit() {
        let dir = std::env::temp_dir().join(format!("mrm-prune-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        for n in 1..=8 {
            std::fs::write(vault::backup_file(&path, n), b"x").unwrap();
        }
        assert_eq!(prune_backups(&path, 5), 3);
        for n in 1..=5 {
            assert!(vault::backup_file(&path, n).exists(), "{n}");
        }
        for n in 6..=8 {
            assert!(!vault::backup_file(&path, n).exists(), "{n}");
        }
        assert_eq!(prune_backups(&path, 5), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    use tokio::sync::oneshot;
    use uuid::Uuid;
    use vault::{KdfParams, Vault};

    fn dirs(name: &str) -> (PathBuf, PathBuf) {
        let d = std::env::temp_dir().join(format!("mrm-maint-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let remote = d.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        (d.join("hosts.mrm"), remote)
    }

    fn doc_with(name: &str) -> Document {
        let mut d = Document::default();
        d.tree.add_folder(name, None).unwrap();
        d
    }

    /// Stan z odblokowanym plikiem i jednym oczekującym pytaniem o zaufanie.
    async fn unlocked(path: PathBuf) -> (AppState, oneshot::Receiver<crate::state::TrustAnswer>) {
        let doc = doc_with("Lokalny");
        let vault = Vault::create(&path, "haslo", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        let (tx, rx) = oneshot::channel();
        state.trust.lock().unwrap().insert(Uuid::new_v4(), tx);
        (state, rx)
    }

    #[tokio::test]
    async fn restoring_backup_keeps_current_one_time_codes() {
        let (path, _) = dirs("przywracanie-mfa");
        let (state, _rx) = unlocked(path).await;
        // Kopia nr 1 to plik sprzed włączenia kodów, z jednym katalogiem więcej.
        state
            .mutate(|d| {
                d.tree
                    .add_folder("Z kopii", None)
                    .map_err(|e| e.to_string())?;
                Ok(())
            })
            .await
            .unwrap();
        let totp = model::mfa::Totp::new(vec![7; model::mfa::SECRET_LEN], &[]);
        state
            .mutate(|d| {
                d.tree.folders.retain(|f| f.name != "Z kopii");
                d.mfa.totp = Some(totp);
                Ok(())
            })
            .await
            .unwrap();
        let e = restore_in(&state, 0, "haslo".into()).await.unwrap_err();
        assert!(e.contains("numer"), "{e}");
        restore_in(&state, 1, "haslo".into()).await.unwrap();
        // Drzewo pochodzi z kopii, a wymóg kodu zostaje.
        state
            .read(|d| {
                assert!(d.tree.folders.iter().any(|f| f.name == "Z kopii"));
                assert!(d.mfa.totp.is_some());
                Ok(())
            })
            .await
            .unwrap();
        assert!(
            state
                .diag
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("stay as they are now"))
        );
    }

    #[tokio::test]
    async fn sync_diff_compares_with_remote_file_and_changes_nothing() {
        let (path, remote) = dirs("diff");
        let (state, _rx) = unlocked(path.clone()).await;
        // Bez pliku w folderze nie ma czego porównywać.
        let e = sync_diff_for(&state, &remote).await.err().unwrap();
        assert!(e.contains("no hosts file in the sync folder yet"), "{e}");
        // Zsynchronizowane: brak różnic.
        sync::sync(&path, &remote, None, None).unwrap();
        let same = sync_diff_for(&state, &remote).await.unwrap();
        assert!(same.readable);
        assert!(same.diff.unwrap().is_empty());
        // Lokalna zmiana z hasłem: różnica nazwana, bez wartości.
        state
            .mutate(|d| {
                let id = d
                    .tree
                    .add_host("db", "10.0.0.5", model::Protocol::Ssh, None)
                    .map_err(err)?;
                d.tree
                    .hosts
                    .iter_mut()
                    .find(|h| h.id == id)
                    .unwrap()
                    .fields
                    .password = Some("sekret-bazy".into());
                Ok(())
            })
            .await
            .unwrap();
        let local_before = std::fs::read(&path).unwrap();
        let remote_before = std::fs::read(sync::remote_path(&remote)).unwrap();
        let out = sync_diff_for(&state, &remote).await.unwrap();
        let d = out.diff.unwrap();
        assert_eq!(d.hosts.len(), 1);
        assert_eq!(d.hosts[0].side, model::diff::Side::LocalOnly);
        assert_eq!(d.hosts[0].name, "db");
        let json = serde_json::to_string(&d).unwrap();
        assert!(!json.contains("sekret-bazy"), "{json}");
        // Porównanie niczego nie zapisuje.
        assert_eq!(std::fs::read(&path).unwrap(), local_before);
        assert_eq!(
            std::fs::read(sync::remote_path(&remote)).unwrap(),
            remote_before
        );
        // Plik w folderze z innym hasłem głównym: nieczytelny, ale to nie błąd.
        let foreign = remote.join("obcy.mrm");
        Vault::create(
            &foreign,
            "inne-haslo",
            KdfParams::FAST_FOR_TESTS,
            &doc_with("Obcy"),
        )
        .unwrap();
        std::fs::copy(&foreign, sync::remote_path(&remote)).unwrap();
        let out = sync_diff_for(&state, &remote).await.unwrap();
        assert!(!out.readable);
        assert!(out.diff.is_none());
        // Uszkodzony i obcy plik: czytelny błąd.
        let mut broken = remote_before.clone();
        *broken.last_mut().unwrap() ^= 1;
        std::fs::write(sync::remote_path(&remote), &broken).unwrap();
        let e = sync_diff_for(&state, &remote).await.err().unwrap();
        assert!(e.contains("uszkodzony"), "{e}");
        std::fs::write(sync::remote_path(&remote), b"to nie jest plik z hostami").unwrap();
        let e = sync_diff_for(&state, &remote).await.err().unwrap();
        assert!(e.contains("does not look like a valid hosts file"), "{e}");
        // Zablokowany plik lokalny.
        *state.inner.lock().await = None;
        let e = sync_diff_for(&state, &remote).await.err().unwrap();
        assert!(e.contains("is locked"), "{e}");
    }

    #[tokio::test]
    async fn pull_locks_cancels_trust_and_keeps_previous_local_version() {
        let (path, remote) = dirs("pull");
        let (state, rx) = unlocked(path.clone()).await;
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        // Zdalna wersja zaszyfrowana innym hasłem (zmiana hasła głównego na innej maszynie).
        let other = remote.join("inne.mrm");
        Vault::create(
            &other,
            "nowe",
            KdfParams::FAST_FOR_TESTS,
            &doc_with("Zdalny"),
        )
        .unwrap();
        std::fs::copy(&other, sync::remote_path(&remote)).unwrap();
        let before = std::fs::read(&path).unwrap();

        let out = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .unwrap();
        assert!(out.pulled);
        assert!(state.inner.lock().await.is_none(), "plik zablokowany");
        assert!(state.trust.lock().unwrap().is_empty());
        assert!(rx.await.is_err(), "pytanie o zaufanie anulowane");
        assert_eq!(
            std::fs::read(sync::pre_pull_copy(&path)).unwrap(),
            before,
            "poprzednia lokalna wersja leży w kopii"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            std::fs::read(sync::remote_path(&remote)).unwrap()
        );
    }

    #[tokio::test]
    async fn truncated_remote_is_refused_and_local_file_is_untouched() {
        let (path, remote) = dirs("trunc");
        let (state, _rx) = unlocked(path.clone()).await;
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        let before = std::fs::read(&path).unwrap();
        let remote_file = sync::remote_path(&remote);
        let full = std::fs::read(&remote_file).unwrap();
        std::fs::write(&remote_file, &full[..30]).unwrap();

        let err = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .err()
            .expect("odmowa");
        assert!(err.contains("was not downloaded"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!sync::pre_pull_copy(&path).exists());
        assert!(state.inner.lock().await.is_some(), "plik nadal odblokowany");
        assert_eq!(state.trust.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn remote_truncated_inside_ciphertext_with_same_key_is_refused() {
        let (path, remote) = dirs("trunc-mid");
        // Dokument na tyle duży, żeby szyfrogram był wyraźnie dłuższy od nagłówka.
        let mut doc = doc_with("Lokalny");
        for i in 0..50 {
            doc.tree.add_folder(format!("k{i}"), None).unwrap();
        }
        let vault = Vault::create(&path, "haslo", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path.clone());
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        let before = std::fs::read(&path).unwrap();
        let remote_file = sync::remote_path(&remote);
        let full = std::fs::read(&remote_file).unwrap();
        // Strukturalnie poprawny (dłuższy niż nagłówek i znacznik), ale ucięty w połowie.
        std::fs::write(&remote_file, &full[..full.len() / 2]).unwrap();
        vault::validate_file(&remote_file).expect("strukturalnie przechodzi");

        let err = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .err()
            .expect("odmowa");
        assert!(err.contains("was not downloaded"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!sync::pre_pull_copy(&path).exists());
        assert!(state.inner.lock().await.is_some(), "plik nadal odblokowany");
    }

    #[tokio::test]
    async fn local_change_is_pushed_without_locking() {
        let (path, remote) = dirs("push");
        let (state, _rx) = unlocked(path.clone()).await;
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        state
            .mutate(|d| d.tree.add_folder("Nowy", None).map(|_| ()).map_err(err))
            .await
            .unwrap();
        let out = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .unwrap();
        assert_eq!(out.status, sync::Status::LocalChanged);
        assert!(!out.pulled);
        assert_eq!(out.new_base, sync::file_hash(&path).unwrap());
        assert_eq!(
            std::fs::read(&path).unwrap(),
            std::fs::read(sync::remote_path(&remote)).unwrap()
        );
        assert!(state.inner.lock().await.is_some(), "plik nadal odblokowany");
    }

    /// Rejestruje klucz sprzętowy w odblokowanym pliku (sekret jak z urządzenia, tu stały).
    async fn add_test_key(state: &AppState) {
        let mut guard = state.inner.lock().await;
        let u = guard.as_mut().unwrap();
        let salt = Vault::new_key_salt().unwrap();
        u.vault
            .add_key(&u.doc, "Klucz", b"cred", &salt, &[9; vault::KEY_SECRET_LEN])
            .unwrap();
    }

    #[tokio::test]
    async fn remote_without_hardware_key_is_not_pulled_until_removed_here() {
        let (path, remote) = dirs("bez-klucza");
        let (state, _rx) = unlocked(path.clone()).await;
        // Wersja sprzed dodania klucza: ta sama sól, samo hasło.
        let before_key = std::fs::read(&path).unwrap();
        add_test_key(&state).await;
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        let local = std::fs::read(&path).unwrap();
        std::fs::write(sync::remote_path(&remote), &before_key).unwrap();

        let err = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .err()
            .expect("odmowa");
        assert!(err.contains("security key"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), local);
        assert!(!sync::pre_pull_copy(&path).exists());
        assert!(state.inner.lock().await.is_some(), "plik nadal odblokowany");
        // Zablokowany plik: składnik widać w nagłówku lokalnego pliku.
        let saved = state.inner.lock().await.take();
        let err = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .err()
            .expect("odmowa bez odblokowania");
        assert!(err.contains("security key"), "{err}");
        *state.inner.lock().await = saved;
        // Klucz usunięty także tutaj: zdalną wersję można wybrać w konflikcie.
        {
            let mut guard = state.inner.lock().await;
            let u = guard.as_mut().unwrap();
            let salt = Vault::new_key_salt().unwrap();
            u.vault.remove_key(&u.doc, b"cred", &salt, &[]).unwrap();
        }
        let out = sync_pull_locked(&state, &remote, base.as_deref(), Some(sync::Keep::Remote))
            .await
            .unwrap();
        assert!(out.pulled);
        assert_eq!(std::fs::read(&path).unwrap(), before_key);
    }

    #[tokio::test]
    async fn remote_without_one_time_codes_is_not_pulled() {
        let (path, remote) = dirs("bez-kodow");
        let (state, _rx) = unlocked(path.clone()).await;
        // Wersja sprzed włączenia kodów (wersja 1 formatu, ta sama sól).
        let before_codes = std::fs::read(&path).unwrap();
        let totp = model::mfa::Totp::new(vec![7; model::mfa::SECRET_LEN], &[]);
        state
            .mutate(|d| {
                d.mfa.totp = Some(totp);
                Ok(())
            })
            .await
            .unwrap();
        // Wersja 2 tym samym kluczem, ale bez kodów w dokumencie, i zwykła zmiana z kodami.
        let (stripped, legit) = {
            let guard = state.inner.lock().await;
            let u = guard.as_ref().unwrap();
            let mut plain = u.doc.clone();
            plain.mfa = model::mfa::Mfa::default();
            u.vault.save(&plain).unwrap();
            let stripped = std::fs::read(&path).unwrap();
            let mut changed = u.doc.clone();
            changed.tree.add_folder("Zdalny", None).unwrap();
            u.vault.save(&changed).unwrap();
            let legit = std::fs::read(&path).unwrap();
            u.vault.save(&u.doc).unwrap();
            (stripped, legit)
        };
        assert_eq!(stripped[4], vault::FORMAT_PROTECTED);
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        let local = std::fs::read(&path).unwrap();
        for (name, data) in [("wersja 1", &before_codes), ("bez kodów", &stripped)] {
            std::fs::write(sync::remote_path(&remote), data).unwrap();
            let err = sync_pull_locked(&state, &remote, base.as_deref(), None)
                .await
                .err()
                .unwrap_or_else(|| panic!("odmowa: {name}"));
            assert!(err.contains("one-time codes"), "{name}: {err}");
            assert_eq!(std::fs::read(&path).unwrap(), local, "{name}");
        }
        // Zdalna zmiana, która zachowuje kody, jest pobierana jak dotąd.
        std::fs::write(sync::remote_path(&remote), &legit).unwrap();
        let out = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .unwrap();
        assert!(out.pulled);
        assert_eq!(std::fs::read(&path).unwrap(), legit);
    }

    #[tokio::test]
    async fn rescue_offers_backup_only_for_missing_or_damaged_file() {
        let (path, _) = dirs("ratunek");
        let v = Vault::create(&path, "haslo", KdfParams::FAST_FOR_TESTS, &doc_with("A")).unwrap();
        v.save(&doc_with("B")).unwrap();
        drop(v);
        let state = AppState::new(path.clone());
        // Plik o poprawnej strukturze: nic do proponowania ani przywracania.
        assert_eq!(backup_rescue_in(&state).await.unwrap(), None);
        let e = rescue_backup_in(&state, 1).await.unwrap_err();
        assert!(e.contains("valid structure"), "{e}");
        // Plik z nowszej wersji programu (nieznana wersja formatu albo nieznane flagi) nie jest
        // uszkodzony: bez propozycji i bez zastępowania kopią.
        let good = std::fs::read(&path).unwrap();
        let mut future = good.clone();
        future[4] = 3;
        std::fs::write(&path, &future).unwrap();
        assert!(matches!(
            vault::validate_file(&path),
            Err(vault::Error::UnsupportedVersion(3))
        ));
        assert_eq!(backup_rescue_in(&state).await.unwrap(), None);
        assert!(rescue_backup_in(&state, 1).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), future);
        // Uszkodzony plik: najnowsza kopia, a uszkodzony plik zostaje pod inną nazwą.
        std::fs::write(&path, b"MRMV").unwrap();
        let offer = backup_rescue_in(&state).await.unwrap().expect("propozycja");
        assert_eq!((offer.n, offer.missing), (1, false));
        let e = rescue_backup_in(&state, 0).await.unwrap_err();
        assert!(e.contains("numer"), "{e}");
        let aside = rescue_backup_in(&state, 1)
            .await
            .unwrap()
            .expect("zachowany");
        assert_eq!(std::fs::read(&aside).unwrap(), b"MRMV");
        let (_, d): (_, Document) = Vault::open(&path, "haslo").unwrap();
        assert!(d.tree.folders.iter().any(|f| f.name == "A"));
        // Brak pliku obok kopii: propozycja z informacją, że pliku nie ma.
        std::fs::remove_file(&path).unwrap();
        let offer = backup_rescue_in(&state).await.unwrap().expect("propozycja");
        assert_eq!((offer.n, offer.missing), (1, true));
        assert_eq!(rescue_backup_in(&state, 1).await.unwrap(), None);
        assert!(path.exists());
        // Odblokowany plik: nic nie jest proponowane ani przywracane.
        let (vault, doc) = Vault::open::<Document>(&path, "haslo").unwrap();
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        assert_eq!(backup_rescue_in(&state).await.unwrap(), None);
        assert!(rescue_backup_in(&state, 1).await.is_err());
        // Brak kopii: nic do proponowania.
        *state.inner.lock().await = None;
        std::fs::remove_file(&path).unwrap();
        for n in 1..=MAX_BACKUPS {
            let _ = std::fs::remove_file(vault::backup_file(&path, n));
        }
        assert_eq!(backup_rescue_in(&state).await.unwrap(), None);
    }

    #[test]
    fn unlock_error_points_to_newest_backup() {
        let (path, _) = dirs("komunikat");
        let msg = crate::commands::unlock_err(vault::Error::Truncated, &path);
        assert!(!msg.contains("newest backup"), "{msg}");
        std::fs::write(vault::backup_file(&path, 2), b"x").unwrap();
        let msg = crate::commands::unlock_err(vault::Error::Truncated, &path);
        assert!(
            msg.contains(&vault::backup_file(&path, 2).display().to_string()),
            "{msg}"
        );
        let msg = crate::commands::unlock_err(vault::Error::Decrypt, &path);
        assert!(msg.contains("If the password is correct"), "{msg}");
        // Błąd niezwiązany z treścią pliku nie podsuwa kopii.
        let msg = crate::commands::unlock_err(vault::Error::NeedsKey, &path);
        assert!(!msg.contains("newest backup"), "{msg}");
    }

    #[tokio::test]
    async fn oversized_remote_is_refused_and_local_file_is_untouched() {
        let (path, remote) = dirs("toolarge");
        let (state, _rx) = unlocked(path.clone()).await;
        let before = std::fs::read(&path).unwrap();
        let f = std::fs::File::create(sync::remote_path(&remote)).unwrap();
        f.set_len(sync::MAX_FILE + 1).unwrap();
        drop(f);
        let err = sync_pull_locked(&state, &remote, None, Some(sync::Keep::Remote))
            .await
            .err()
            .expect("odmowa");
        assert!(err.contains("too large"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(state.inner.lock().await.is_some());
        let e = sync_diff_for(&state, &remote).await.err().unwrap();
        assert!(e.contains("too large"), "{e}");
    }
}
