use model::{Document, Id, Protocol, Settings, StoredKey, TrustedKey};
use tauri::State;
use tauri::ipc::{InvokeBody, Request};
use vault::{KdfParams, Opened, Vault};

use crate::dto::{DocView, FieldsIo, FolderInput, FolderView, HostInput, HostView};
use crate::state::{AppState, Unlocked};

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

/// Mapuje błędy vaulta na komunikaty dla użytkownika.
fn vault_err(e: vault::Error) -> String {
    match e {
        vault::Error::Decrypt => lang::pick(
            "Wrong master password or a damaged file.",
            "Nieprawidłowe hasło główne albo uszkodzony plik.",
        )
        .into(),
        other => other.to_string(),
    }
}

/// Błąd odblokowania. Przy błędzie odszyfrowania albo uszkodzonej strukturze pliku komunikat
/// wskazuje pełne ścieżki kopii, z których da się wrócić: sprzed ostatniego pobrania przy
/// synchronizacji i najnowszej kopii zapasowej `.bakN` (uszkodzonego pliku nie da się odblokować,
/// więc przywracanie z Ustawień nie wchodzi w grę).
pub(crate) fn unlock_err(e: vault::Error, path: &std::path::Path) -> String {
    let decrypt = matches!(e, vault::Error::Decrypt);
    let damaged = decrypt
        || matches!(
            e,
            vault::Error::Truncated
                | vault::Error::BadMagic
                | vault::Error::BadKeys
                | vault::Error::BadKdfParams
                | vault::Error::Serde(_)
        );
    let mut msg = vault_err(e);
    if !damaged {
        return msg;
    }
    let copy = sync::pre_pull_copy(path);
    if copy.exists() {
        msg.push_str(&lang::tr!(
            " The version from before the last sync download is in the file: {}",
            " Wersja sprzed ostatniego pobrania przy synchronizacji leży w pliku: {}",
            copy.display()
        ));
    }
    if let Some(backup) = (1..=crate::config::MAX_BACKUPS)
        .map(|n| vault::backup_file(path, n))
        .find(|b| b.exists())
    {
        // Błąd odszyfrowania to najczęściej pomyłka w haśle, więc kopia jest tylko podpowiedzią.
        let lead = if decrypt {
            lang::pick(
                " If the password is correct, the file may be damaged. ",
                " Jeśli hasło jest poprawne, plik mógł zostać uszkodzony. ",
            )
        } else {
            " "
        };
        msg.push_str(&lang::tr!(
            "{lead}The newest backup is in the file: {} (to use it, close the program and give it the name of the hosts file).", "{lead}Najnowsza kopia zapasowa leży w pliku: {} (aby jej użyć, zamknij program i nadaj jej nazwę pliku z hostami).",
            backup.display()
        ));
    }
    msg
}

#[tauri::command]
pub async fn vault_state(state: State<'_, AppState>) -> Result<&'static str, String> {
    if state.inner.lock().await.is_some() {
        Ok("unlocked")
    } else if state.path.exists() {
        Ok("locked")
    } else {
        Ok("missing")
    }
}

/// Komunikat dla odblokowania (albo utworzenia pliku) przerwanego blokadą pliku.
pub(crate) fn unlock_interrupted() -> &'static str {
    lang::pick(
        "Unlocking was interrupted because the file was locked meanwhile. Enter the master password again.",
        "Odblokowanie przerwano, bo plik zablokowano w trakcie. Podaj hasło główne ponownie.",
    )
}

/// Blokada dokumentu na koniec odblokowania rozpoczętego przy liczniku blokad `locks`. `None`,
/// gdy w trakcie (np. podczas liczenia Argon2 albo czekania na klucz) przyszła blokada pliku:
/// wynik odblokowania przepada, a plik zostaje zablokowany. Licznik zmienia się pod tą samą
/// blokadą (`lock_all`), więc odblokowanie, które ją dostanie wcześniej, zostanie przez blokadę
/// zamknięte, a późniejsze zobaczy nowy licznik.
pub(crate) async fn unlock_guard(
    state: &AppState,
    locks: u64,
) -> Option<tokio::sync::MutexGuard<'_, Option<Unlocked>>> {
    let guard = state.inner.lock().await;
    (state.locks.load(std::sync::atomic::Ordering::SeqCst) == locks).then_some(guard)
}

#[tauri::command]
pub async fn create_vault(state: State<'_, AppState>, password: String) -> Result<(), String> {
    if password.chars().count() < 8 {
        return Err(lang::pick(
            "The master password must be at least 8 characters long.",
            "Hasło główne musi mieć co najmniej 8 znaków.",
        )
        .into());
    }
    let locks = state.locks.load(std::sync::atomic::Ordering::SeqCst);
    let path = state.path.clone();
    let doc = Document::default();
    let (vault, doc) = tokio::task::spawn_blocking(move || {
        Vault::create(path, &password, KdfParams::DEFAULT, &doc).map(|v| (v, doc))
    })
    .await
    .map_err(err)?
    .map_err(vault_err)?;
    let mut vault = vault;
    vault.set_backup_count(state.config.lock().expect("config").backup_count);
    let Some(mut inner) = unlock_guard(&state, locks).await else {
        return Err(unlock_interrupted().into());
    };
    *inner = Some(Unlocked { vault, doc });
    drop(inner);
    state.touch_activity();
    Ok(())
}

/// Pierwsze uruchomienie z plikiem z hostami przeniesionym z innego komputera: treść pliku
/// wybranego w oknie (surowe bajty; pliki czyta okno, nie backend) zostaje plikiem z hostami tej
/// instalacji. Działa tylko wtedy, gdy pliku jeszcze nie ma. Plik zostaje zablokowany: hasło
/// główne, klucz sprzętowy i kod sprawdza dopiero zwykłe odblokowanie.
#[tauri::command]
pub async fn adopt_vault(state: State<'_, AppState>, request: Request<'_>) -> Result<(), String> {
    let InvokeBody::Raw(data) = request.body() else {
        return Err(lang::pick("Raw data expected.", "Oczekiwano surowych danych.").into());
    };
    adopt_in(&state, data.clone()).await
}

/// Komunikat dla treści, której nie da się przyjąć jako pliku z hostami.
fn adopt_err(e: vault::Error, data: &[u8]) -> String {
    match e {
        vault::Error::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists => {
            lang::pick("The hosts file already exists; it was not replaced.", "Plik z hostami już istnieje; nie został zastąpiony.").into()
        }
        vault::Error::Io(io) if io.kind() == std::io::ErrorKind::InvalidData => {
            lang::pick("The selected file is too large for a hosts file (over 64 MiB).", "Wybrany plik jest za duży na plik z hostami (ponad 64 MiB).").into()
        }
        vault::Error::BadMagic if vault::looks_like_export(data) => {
            lang::pick("This is a hosts export file, not a hosts file. Create a new file and load the export in Settings.", "To jest plik eksportu hostów, a nie plik z hostami. Utwórz nowy plik, a eksport wczytaj w Ustawieniach.").into()
        }
        vault::Error::BadMagic => lang::pick("The selected file is not a hosts file of this program.", "Wybrany plik nie jest plikiem z hostami tego programu.").into(),
        vault::Error::Truncated | vault::Error::BadKeys | vault::Error::BadKdfParams => {
            lang::pick("The selected hosts file is damaged or truncated.", "Wybrany plik z hostami jest uszkodzony albo obcięty.").into()
        }
        vault::Error::UnsupportedVersion(_) | vault::Error::UnsupportedFeatures => {
            lang::pick("The selected file was saved by a newer version of the program. Update the program and select the file again.", "Wybrany plik zapisała nowsza wersja programu. Zaktualizuj program i wskaż plik ponownie.").into()
        }
        other => lang::tr!("Could not save the hosts file: {other}.", "Nie udało się zapisać pliku z hostami: {other}."),
    }
}

/// Wspólna część `adopt_vault` i testów.
pub(crate) async fn adopt_in(state: &AppState, data: Vec<u8>) -> Result<(), String> {
    // Blokada dokumentu wyklucza równoczesne odblokowanie i przywrócenie kopii.
    let guard = state.inner.lock().await;
    if guard.is_some() {
        return Err(lang::pick(
            "The hosts file is unlocked; it was not replaced.",
            "Plik z hostami jest odblokowany; nie został zastąpiony.",
        )
        .into());
    }
    let path = state.path.clone();
    let size = data.len();
    let hash = tokio::task::spawn_blocking(move || {
        vault::adopt_bytes(&path, &data)
            .map(|()| sync::hash_bytes(&data))
            .map_err(|e| adopt_err(e, &data))
    })
    .await
    .map_err(err)??;
    // Odłożone kroki odblokowania dotyczyłyby innej treści pliku.
    crate::hwkey::clear(state);
    crate::mfa::clear(state);
    // Licznik blokad czytany pod blokadą dokumentu, jak w `lock_document`.
    let locks = state.locks.load(std::sync::atomic::Ordering::SeqCst);
    *state.adopted.lock().expect("adopted") = Some((hash, locks));
    drop(guard);
    // Bez nazwy i ścieżki wybranego pliku: okno ich nie przekazuje, a dziennik ich nie potrzebuje.
    state.log(format!(
        "adopted an existing hosts file ({size} B); it waits to be unlocked"
    ));
    Ok(())
}

/// Wycofuje `adopt_vault`, gdy przyjętego pliku nie da się odblokować (zły plik albo nieznane
/// hasło): plik dostaje nazwę `<plik>.odrzucony-<czas>` (zwracaną przez komendę) i program wraca
/// do pierwszego uruchomienia. Działa tylko dla pliku przyjętego w tym uruchomieniu programu,
/// który od tamtej chwili nie był odblokowany ani zmieniony; żadnego innego pliku nie rusza.
#[tauri::command]
pub async fn discard_adopted(state: State<'_, AppState>) -> Result<String, String> {
    discard_in(&state).await
}

/// Wspólna część `discard_adopted` i testów.
pub(crate) async fn discard_in(state: &AppState) -> Result<String, String> {
    fn gone() -> &'static str {
        lang::pick(
            "This hosts file is no longer a freshly adopted file, so it stays in place.",
            "Ten plik z hostami nie jest już świeżo przyjętym plikiem, więc zostaje na miejscu.",
        )
    }
    let guard = state.inner.lock().await;
    if guard.is_some() {
        return Err(gone().into());
    }
    let adopted = state.adopted.lock().expect("adopted").clone();
    let Some((hash, at)) = adopted else {
        return Err(gone().into());
    };
    // Blokada pliku po przyjęciu oznacza, że plik mógł już być odblokowany i używany.
    if at != state.locks.load(std::sync::atomic::Ordering::SeqCst) {
        *state.adopted.lock().expect("adopted") = None;
        return Err(gone().into());
    }
    let path = state.path.clone();
    let aside = tokio::task::spawn_blocking(move || {
        let same = matches!(sync::file_hash(&path), Ok(Some(current)) if current == hash);
        if !same {
            return Err(gone().to_string());
        }
        vault::set_aside(&path).map_err(err)
    })
    .await
    .map_err(err)??;
    *state.adopted.lock().expect("adopted") = None;
    crate::hwkey::clear(state);
    crate::mfa::clear(state);
    drop(guard);
    state.log("moved the adopted hosts file aside under a name ending with .odrzucony");
    Ok(aside.display().to_string())
}

/// Pierwszy krok odblokowania: hasło główne. Plik z kluczem sprzętowym zostaje zaszyfrowany
/// i czeka na klucz (`NEEDS_KEY:`), plik z kodami czeka odszyfrowany na kod (`NEEDS_TOTP:`).
pub(crate) async fn unlock_with(
    state: &AppState,
    password: String,
    key: Option<crate::hwkey::Key>,
) -> Result<(), String> {
    let locks = state.locks.load(std::sync::atomic::Ordering::SeqCst);
    unlock_from(state, password, key, locks).await
}

/// `unlock_with` od zapamiętanego licznika blokad `locks` (osobno dla testów).
async fn unlock_from(
    state: &AppState,
    password: String,
    key: Option<crate::hwkey::Key>,
    locks: u64,
) -> Result<(), String> {
    let path = state.path.clone();
    let opened = tokio::task::spawn_blocking(move || Vault::open_step::<Document>(path, &password))
        .await
        .map_err(err)?
        .map_err(|e| unlock_err(e, &state.path))?;
    // Wynik (także krok klucza albo kodu) zapisujemy pod blokadą dokumentu i tylko wtedy, gdy
    // w trakcie liczenia Argon2 nie przyszła blokada pliku.
    let Some(mut inner) = unlock_guard(state, locks).await else {
        return Err(unlock_interrupted().into());
    };
    let (mut vault, doc) = match opened {
        Opened::Ready(vault, doc) => (vault, doc),
        Opened::NeedsKey(challenge) => {
            let Some(key) = key else {
                return Err(
                    lang::pick("This file is protected with a security key, and this version of the program does not support such keys on this system.", "Ten plik jest zabezpieczony kluczem sprzętowym, a ta wersja programu nie \
                     obsługuje kluczy sprzętowych na tym systemie.")
                        .into(),
                );
            };
            // Hasła nie da się jeszcze sprawdzić: bez sekretu klucza nie ma czym odszyfrować.
            crate::hwkey::begin(state, challenge);
            return Err(crate::hwkey::needs_key(key.as_ref()));
        }
    };
    vault.set_backup_count(state.config.lock().expect("config").backup_count);
    // Plik z dodatkowym składnikiem: odszyfrowana zawartość czeka na kod i nie jest jeszcze
    // dostępna dla żadnej komendy.
    if doc.mfa.totp.is_some() {
        crate::mfa::begin_second_step(state, Unlocked { vault, doc });
        return Err(crate::mfa::needs_totp().into());
    }
    *inner = Some(Unlocked { vault, doc });
    drop(inner);
    state.touch_activity();
    state.log("hosts file unlocked");
    Ok(())
}

#[tauri::command]
pub async fn unlock(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    password: String,
) -> Result<(), String> {
    let key = crate::hwkey::authenticator(&app, &state);
    unlock_with(&state, password, key).await
}

#[tauri::command]
pub async fn lock(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    lock_all(&app, &state, "hosts file locked").await;
    Ok(())
}

/// Blokada pliku z dowolnego miejsca (komenda, zasobnik): usuwa klucz z pamięci, zamyka sesje SSH
/// i RDP wraz z pytaniami o zaufanie, a na końcu emituje `vault-locked`, żeby interfejs schował
/// drzewo i karty.
pub async fn lock_all(app: &tauri::AppHandle, state: &AppState, log: &str) {
    use tauri::Emitter;
    lock_document(state).await;
    close_all_sessions(state).await;
    state.log(log);
    let _ = app.emit("vault-locked", ());
}

/// Pierwsza część `lock_all`: usuwa klucz i odszyfrowany dokument z pamięci, bez zamykania sesji.
async fn lock_document(state: &AppState) {
    // Kolejność jest celowa: najpierw znika klucz w pamięci, potem anulowane są pytania o zaufanie
    // i zamykane sesje. Połączenie, które skończy się po opróżnieniu map, zobaczy już zablokowany plik.
    // Licznik blokad zmienia się pod blokadą dokumentu: odblokowanie w toku porzuci wtedy swój
    // wynik (`unlock_guard`), zamiast otworzyć plik po tej blokadzie.
    {
        let mut inner = state.inner.lock().await;
        state
            .locks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *inner = None;
    }
    // Plik czekający na kod albo na klucz sprzętowy i niedokończone zmiany składników też znikają.
    crate::mfa::clear(state);
    crate::hwkey::clear(state);
    // Pytanie o zakończenie programu przepada razem z interfejsem (`onLocked`), więc kolejna
    // prośba o zamknięcie musi znów zapytać, a nie kończyć program jako "druga prośba".
    state
        .quit_pending
        .store(false, std::sync::atomic::Ordering::SeqCst);
}

/// Anuluje pytania o zaufanie i zamyka wszystkie sesje SSH i RDP, nie ruszając blokady pliku.
/// Sesje są najpierw wyjmowane z map, a dopiero potem zamykane: pętle sesji kończą się przez brak
/// wpisu w mapie. Sesje SSH zamykają się równolegle i z limitem czasu (`sessions::close_live`), więc
/// serwer, który przestał odbierać dane, nie zatrzymuje blokady pliku. Zwraca liczbę zamkniętych sesji.
pub async fn close_all_sessions(state: &AppState) -> usize {
    state.cancel_trust();
    // Przechwytywanie klawiszy należy do sesji RDP: musi zniknąć razem z nimi (na Windows
    // zapomniany hak zatrzymywałby całą klawiaturę, dopóki okno jest na pierwszym planie).
    state.keys.release_all();
    // Rozpoczęte wysyłki plików giną razem z sesjami: każda sesja przerywa swoje przed rozłączeniem.
    let mut uploads = crate::upload::take_session_uploads(state, None);
    crate::download::cancel_all(state);
    let ssh: Vec<_> = state.sessions.lock().expect("sessions").drain().collect();
    let rdp: Vec<_> = state
        .rdp
        .lock()
        .expect("rdp")
        .drain()
        .map(|(_, c)| c)
        .collect();
    let count = ssh.len() + rdp.len();
    for c in rdp {
        c.close();
    }
    let tasks: Vec<_> = ssh
        .into_iter()
        .map(|(id, l)| {
            let (own, rest) = std::mem::take(&mut uploads)
                .into_iter()
                .partition(|p| p.session() == id);
            uploads = rest;
            tokio::spawn(crate::sessions::close_live(l, own))
        })
        .collect();
    for t in tasks {
        if let Ok(Some(msg)) = t.await {
            state.log(msg);
        }
    }
    count
}

/// Prośba o zakończenie programu (zamknięcie okna albo "Zakończ" w zasobniku). Bez sesji albo bez
/// `confirm_quit` kończy od razu. Przed `app.exit` sesje są zamykane (`close_all_sessions`), bo
/// `app.exit` kończy proces bez destruktorów: wysyłki zostawiłyby na serwerze pliki tymczasowe. Inaczej pokazuje okno i emituje `quit-requested`; druga prośba,
/// gdy pytanie czeka na odpowiedź, kończy program bez pytania (interfejs mógł nie odpowiadać).
pub async fn request_quit(app: tauri::AppHandle) {
    use std::sync::atomic::Ordering;
    use tauri::{Emitter, Manager};
    let state = app.state::<AppState>();
    let sessions = state.live_sessions();
    let confirm = sessions > 0
        && state
            .inner
            .lock()
            .await
            .as_ref()
            .is_some_and(|u| u.doc.settings.confirm_quit);
    if !confirm || state.quit_pending.swap(true, Ordering::SeqCst) {
        close_all_sessions(&state).await;
        // `app.exit` nie czeka na zadania pobierania: ich pliki tymczasowe usuwamy sami.
        ssh::remove_partial_downloads();
        app.exit(0);
        return;
    }
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
    let _ = app.emit(
        "quit-requested",
        serde_json::json!({ "sessions": sessions }),
    );
}

/// Odpowiedź interfejsu na pytanie o zakończenie programu.
#[tauri::command]
pub async fn answer_quit(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    quit: bool,
) -> Result<(), String> {
    if quit {
        close_all_sessions(&state).await;
        // `app.exit` nie czeka na zadania pobierania: ich pliki tymczasowe usuwamy sami.
        ssh::remove_partial_downloads();
        app.exit(0);
    } else {
        state
            .quit_pending
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
    Ok(())
}

/// Początek ładowania strony w głównym oknie. Po przeładowaniu (F5, Ctrl+R, menu WebView) nowy
/// interfejs nie ma uchwytów do działających sesji, więc zostałyby osierocone. Plik zostaje
/// odblokowany. Pierwsze ładowanie przy starcie nie ma sesji i nie ma skutków ubocznych.
pub async fn reset_after_reload(state: &AppState) {
    use std::sync::atomic::Ordering;
    // Najpierw licznik, potem mapy: połączenie w toku widzi zmianę po wstawieniu sesji do mapy.
    state.reloads.fetch_add(1, Ordering::SeqCst);
    state.quit_pending.store(false, Ordering::SeqCst);
    // Nowy interfejs nie pamięta, że czekał na kod albo klucz: odblokowanie zaczyna się od hasła.
    crate::mfa::clear(state);
    crate::hwkey::clear(state);
    let closed = close_all_sessions(state).await;
    if closed > 0 {
        state.log(format!("interface reloaded: sessions closed ({closed})"));
    }
}

#[tauri::command]
pub async fn change_password(
    state: State<'_, AppState>,
    old: String,
    new: String,
) -> Result<(), String> {
    if new.chars().count() < 8 {
        return Err(lang::pick(
            "The new password must be at least 8 characters long.",
            "Nowe hasło musi mieć co najmniej 8 znaków.",
        )
        .into());
    }
    // Sprawdzenie starego hasła osobnym otwarciem pliku, żeby nie zaufać samemu stanowi sesji.
    // Pliku z kluczem sprzętowym samo hasło nie otwiera: wtedy stare hasło porównujemy niżej
    // z kluczem z pamięci, bez pytania o klucz.
    let path = state.path.clone();
    let old = zeroize::Zeroizing::new(old);
    let probe = old.clone();
    let keyed = match tokio::task::spawn_blocking(move || {
        Vault::open::<Document>(path, &probe).map(|_| ())
    })
    .await
    .map_err(err)?
    {
        Ok(()) => false,
        Err(vault::Error::NeedsKey) => true,
        Err(e) => return Err(vault_err(e)),
    };
    let mut guard = state.inner.lock().await;
    let u = guard.as_mut().ok_or(lang::pick(
        "The hosts file is locked",
        "Plik z hostami jest zablokowany",
    ))?;
    if keyed && !tokio::task::block_in_place(|| u.vault.check_password(&old)).map_err(vault_err)? {
        return Err(vault_err(vault::Error::Decrypt));
    }
    let pre = state.sync_pre().await;
    // Argon2 (ok. 64 MiB) liczy się długo: `block_in_place` nie zatrzymuje innych zadań tokio.
    tokio::task::block_in_place(|| u.vault.change_password(&new, &u.doc)).map_err(vault_err)?;
    drop(guard);
    state.sync_post(pre).await;
    state.log("master password changed");
    Ok(())
}

/// Zmiana nie może zepsuć łańcucha bastionów hosta, który przed nią działał (cykl, bastion RDP,
/// bastion poza drzewem). Hosty zepsute wcześniej nie blokują niezwiązanych zmian.
pub(crate) fn check_jumps(before: &model::Tree, after: &model::Tree) -> Result<(), String> {
    for h in &after.hosts {
        if before.host(h.id).is_some() && before.jump_chain(h.id).is_err() {
            continue;
        }
        if let Err(e) = after.jump_chain(h.id) {
            return Err(lang::tr!(
                "The change breaks the bastion chain of host {}: {e}.",
                "Zmiana psuje łańcuch bastionów hosta {}: {e}.",
                h.name
            ));
        }
    }
    Ok(())
}

fn view(doc: &Document) -> DocView {
    DocView {
        folders: doc.tree.folders.iter().map(FolderView::from).collect(),
        hosts: doc.tree.hosts.iter().map(HostView::from).collect(),
        settings: doc.settings.clone(),
        trusted_count: doc.trusted_keys.len(),
        mfa: (&doc.mfa).into(),
    }
}

#[tauri::command]
pub async fn get_doc(state: State<'_, AppState>) -> Result<DocView, String> {
    state.read(|d| Ok(view(d))).await
}

/// Zaufane klucze hostów SSH i certyfikaty RDP do listy w Ustawieniach, w kolejności hostów.
#[tauri::command]
pub async fn list_trusted_keys(state: State<'_, AppState>) -> Result<Vec<TrustedKey>, String> {
    state
        .read(|doc| {
            let mut keys = doc.trusted_keys.clone();
            keys.sort_by_key(|k| {
                (
                    k.host.to_ascii_lowercase(),
                    k.port,
                    k.protocol == Protocol::Rdp,
                    k.algorithm.clone(),
                )
            });
            Ok(keys)
        })
        .await
}

/// Usuwa wskazane zaufane klucze jednym zapisem pliku i zwraca liczbę usuniętych. Klucz, którego
/// już nie ma (albo ma inny odcisk niż na liście), jest pomijany. Otwarte sesje działają dalej;
/// następne połączenie z takim hostem znów pyta o klucz.
#[tauri::command]
pub async fn remove_trusted_keys(
    state: State<'_, AppState>,
    keys: Vec<TrustedKey>,
) -> Result<usize, String> {
    let removed = state.mutate(|doc| Ok(doc.forget_trusted(&keys))).await?;
    if removed > 0 {
        state.log(format!("removed trusted keys and certificates: {removed}"));
    }
    Ok(removed)
}

/// Importuje klucz z wejścia poza blokadą dokumentu (KDF klucza bywa wolny).
async fn prepare_input<T: Send + 'static>(
    mut input: T,
    fields: fn(&mut T) -> &mut FieldsIo,
) -> Result<(T, Option<StoredKey>), String> {
    let (input, imported) = tokio::task::spawn_blocking(move || {
        let r = fields(&mut input).prepare();
        (input, r)
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok((input, imported?))
}

/// Do dziennika trafiają tylko algorytm i odcisk, nigdy tekst klucza.
fn import_summary(key: Option<&StoredKey>) -> Option<(String, String)> {
    key.map(|k| (k.algorithm.clone(), k.fingerprint.clone()))
}

fn log_import(state: &AppState, key: Option<(String, String)>, what: &str, name: &str) {
    if let Some((algorithm, fingerprint)) = key {
        state.log(format!(
            "imported an SSH key ({algorithm} {fingerprint}) for {what} \"{name}\""
        ));
    }
}

#[tauri::command]
pub async fn save_folder(state: State<'_, AppState>, input: FolderInput) -> Result<Id, String> {
    if input.name.trim().is_empty() {
        return Err(lang::pick(
            "The folder name cannot be empty.",
            "Nazwa katalogu nie może być pusta.",
        )
        .into());
    }
    let (input, imported) = prepare_input(input, |i| &mut i.fields).await?;
    let name = input.name.trim().to_owned();
    let logged = import_summary(imported.as_ref());
    let id = state
        .mutate(|doc| {
            let before = doc.tree.clone();
            let id = match input.id {
                Some(id) => {
                    let existing = doc
                        .tree
                        .folder(id)
                        .ok_or(lang::pick("No such folder", "Nie ma takiego katalogu"))?
                        .clone();
                    if existing.parent != input.parent {
                        doc.tree.move_folder(id, input.parent).map_err(err)?;
                    }
                    id
                }
                None => doc
                    .tree
                    .add_folder(input.name.trim(), input.parent)
                    .map_err(err)?,
            };
            let f = doc
                .tree
                .folders
                .iter_mut()
                .find(|f| f.id == id)
                .expect("istnieje");
            f.name = input.name.trim().to_owned();
            f.fields = input.fields.apply(&f.fields, imported);
            check_jumps(&before, &doc.tree)?;
            Ok(id)
        })
        .await?;
    log_import(&state, logged, "folder", &name);
    Ok(id)
}

#[tauri::command]
pub async fn save_host(state: State<'_, AppState>, input: HostInput) -> Result<Id, String> {
    save_host_in(&state, input).await
}

pub(crate) async fn save_host_in(state: &AppState, mut input: HostInput) -> Result<Id, String> {
    if input.name.trim().is_empty() || input.address.trim().is_empty() {
        return Err(lang::pick(
            "Host name and address are required.",
            "Nazwa i adres hosta są wymagane.",
        )
        .into());
    }
    // Formularz RDP nie pokazuje sekcji klucza, więc wklejony wcześniej tekst (przed zmianą
    // protokołu) nie może trafić do pliku jako ukryty sekret.
    if input.protocol == Protocol::Rdp {
        input.fields.ssh_key = None;
        input.fields.ssh_key_passphrase = None;
        // Ukryta ścieżka klucza nie może blokować zapisu błędem o niewidocznym polu.
        input.fields.ssh_key_path = None;
        // To samo dotyczy ukrytego typu terminala.
        input.fields.ssh_term = None;
        // I ukrytemu rozmiarowi czcionki terminala oraz poleceniu po zalogowaniu.
        input.fields.terminal_font_size = None;
        input.fields.ssh_login_command = None;
    }
    let (input, imported) = prepare_input(input, |i| &mut i.fields).await?;
    let name = input.name.trim().to_owned();
    let logged = import_summary(imported.as_ref());
    let id = state
        .mutate(|doc| {
            let before = doc.tree.clone();
            // Kopia istniejącego hosta zaczyna od jego pól, więc zapisane hasło i klucz przechodzą,
            // jeśli formularz ich nie zmienia (`FieldsIo::apply` zachowuje je z pól bazowych).
            let copied = match (input.id, input.copy_from) {
                (None, Some(src)) => Some(
                    doc.tree
                        .host(src)
                        .ok_or(lang::pick(
                            "The host to copy from does not exist.",
                            "Nie ma hosta, z którego miała powstać kopia.",
                        ))?
                        .fields
                        .clone(),
                ),
                _ => None,
            };
            let id = match input.id {
                Some(id) => {
                    doc.tree
                        .host(id)
                        .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
                    doc.tree.move_host(id, input.folder).map_err(err)?;
                    id
                }
                None => doc
                    .tree
                    .add_host(
                        input.name.trim(),
                        input.address.trim(),
                        input.protocol,
                        input.folder,
                    )
                    .map_err(err)?,
            };
            let h = doc
                .tree
                .hosts
                .iter_mut()
                .find(|h| h.id == id)
                .expect("istnieje");
            h.name = input.name.trim().to_owned();
            h.address = input.address.trim().to_owned();
            h.protocol = input.protocol;
            h.notes = input.notes;
            let base = copied.unwrap_or_else(|| h.fields.clone());
            h.fields = input.fields.apply(&base, imported);
            // Bastion nie może prowadzić do cyklu ani zepsuć łańcuchów innych hostów (np. zmiana
            // protokołu bastionu na RDP).
            doc.tree.jump_chain(id).map_err(err)?;
            check_jumps(&before, &doc.tree)?;
            Ok(id)
        })
        .await?;
    log_import(state, logged, "host", &name);
    Ok(id)
}

#[tauri::command]
pub async fn delete_folder(state: State<'_, AppState>, id: Id) -> Result<usize, String> {
    state
        .mutate(|doc| doc.tree.remove_folder(id).map(|h| h.len()).map_err(err))
        .await
}

#[tauri::command]
pub async fn delete_host(state: State<'_, AppState>, id: Id) -> Result<(), String> {
    state
        .mutate(|doc| doc.tree.remove_host(id).map(|_| ()).map_err(err))
        .await
}

#[tauri::command]
pub async fn move_host(
    state: State<'_, AppState>,
    id: Id,
    folder: Option<Id>,
) -> Result<(), String> {
    state
        .mutate(|doc| {
            let before = doc.tree.clone();
            doc.tree.move_host(id, folder).map_err(err)?;
            check_jumps(&before, &doc.tree)
        })
        .await
}

#[tauri::command]
pub async fn move_folder(
    state: State<'_, AppState>,
    id: Id,
    parent: Option<Id>,
) -> Result<(), String> {
    state
        .mutate(|doc| {
            let before = doc.tree.clone();
            doc.tree.move_folder(id, parent).map_err(err)?;
            check_jumps(&before, &doc.tree)
        })
        .await
}

#[tauri::command]
pub async fn set_favorite(
    state: State<'_, AppState>,
    id: Id,
    favorite: bool,
) -> Result<(), String> {
    state
        .mutate(|doc| {
            doc.tree
                .hosts
                .iter_mut()
                .find(|h| h.id == id)
                .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?
                .favorite = favorite;
            Ok(())
        })
        .await
}

#[tauri::command]
pub async fn save_settings(state: State<'_, AppState>, settings: Settings) -> Result<(), String> {
    validate_settings(&settings)?;
    state
        .mutate(|doc| {
            doc.settings = settings;
            Ok(())
        })
        .await
}

/// Sprawdza ustawienia przed zapisem: motyw, schemat terminala, skróty i rozmiar czcionki.
fn validate_settings(settings: &Settings) -> Result<(), String> {
    if !matches!(settings.theme.as_str(), "dark" | "light" | "system") {
        return Err(lang::pick("Unknown theme.", "Nieznany motyw.").into());
    }
    if !matches!(
        settings.terminal_scheme.as_str(),
        "domyslny" | "szary" | "kontrast" | "kolorowy"
    ) {
        return Err(lang::pick(
            "Unknown terminal color scheme.",
            "Nieznany schemat terminala.",
        )
        .into());
    }
    if settings.shortcuts.len() > 64
        || settings
            .shortcuts
            .iter()
            .any(|(k, v)| k.len() > 64 || v.len() > 64 || v.is_empty())
    {
        return Err(lang::pick(
            "Invalid keyboard shortcuts.",
            "Nieprawidłowe skróty klawiszowe.",
        )
        .into());
    }
    if !(9..=32).contains(&settings.terminal_font_size) {
        return Err(lang::pick(
            "The terminal font size must be a number from 9 to 32.",
            "Rozmiar czcionki terminala musi być liczbą od 9 do 32.",
        )
        .into());
    }
    if !ssh::valid_term(&settings.ssh_term) {
        return Err(lang::pick("The default terminal type can have at most 64 characters: letters, digits and - _ . + (e.g. xterm-256color).", "Domyślny typ terminala może mieć najwyżej 64 znaki: litery, cyfry oraz - _ . + (np. xterm-256color).").into());
    }
    if settings.terminal_scrollback > 100_000 {
        return Err(lang::pick(
            "The scrollback history must be a number from 0 to 100000 lines.",
            "Historia przewijania musi być liczbą od 0 do 100000 wierszy.",
        )
        .into());
    }
    if settings.ssh_keepalive_secs > 3600 {
        return Err(lang::pick(
            "The SSH keepalive interval must be a number from 0 to 3600 seconds.",
            "Odstęp podtrzymywania połączenia SSH musi być liczbą od 0 do 3600 sekund.",
        )
        .into());
    }
    if settings.auto_lock_minutes > 1440 {
        return Err(lang::pick(
            "The auto-lock time must be a number from 0 to 1440 minutes.",
            "Czas automatycznej blokady musi być liczbą od 0 do 1440 minut.",
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{Protocol, Tree};

    #[test]
    fn folder_change_that_creates_bastion_cycle_is_rejected() {
        let mut t = Tree::default();
        let fa = t.add_folder("A", None).unwrap();
        let fb = t.add_folder("B", None).unwrap();
        let a = t.add_host("a", "a", Protocol::Ssh, Some(fa)).unwrap();
        let b = t.add_host("b", "b", Protocol::Ssh, Some(fb)).unwrap();
        t.hosts
            .iter_mut()
            .find(|h| h.id == a)
            .unwrap()
            .fields
            .jump_host = Some(b);
        let before = t.clone();
        // Katalog z bastionem B dostaje bastion A: A -> B -> A.
        t.folders
            .iter_mut()
            .find(|f| f.id == fb)
            .unwrap()
            .fields
            .jump_host = Some(a);
        let e = check_jumps(&before, &t).unwrap_err();
        assert!(e.contains("cycle"), "{e}");
    }

    #[test]
    fn settings_validation_rejects_bad_values() {
        assert!(validate_settings(&Settings::default()).is_ok());

        let with_size = |terminal_font_size| Settings {
            terminal_font_size,
            ..Settings::default()
        };
        assert!(validate_settings(&with_size(8)).is_err());
        assert!(validate_settings(&with_size(33)).is_err());
        assert!(validate_settings(&with_size(9)).is_ok());
        assert!(validate_settings(&with_size(32)).is_ok());

        let with = |f: fn(&mut Settings)| {
            let mut s = Settings::default();
            f(&mut s);
            validate_settings(&s)
        };
        assert!(with(|s| s.terminal_scrollback = 100_001).is_err());
        assert!(with(|s| s.ssh_keepalive_secs = 3601).is_err());
        assert!(with(|s| s.auto_lock_minutes = 1441).is_err());
        assert!(with(|s| s.ssh_term = "x y".into()).is_err());
        assert!(with(|s| s.terminal_scrollback = 0).is_ok());
        assert!(with(|s| s.terminal_scrollback = 100_000).is_ok());
        assert!(with(|s| s.ssh_keepalive_secs = 0).is_ok());
        assert!(with(|s| s.ssh_keepalive_secs = 3600).is_ok());
        assert!(with(|s| s.auto_lock_minutes = 0).is_ok());
        assert!(with(|s| s.auto_lock_minutes = 1440).is_ok());

        let unknown_theme = Settings {
            theme: "neon".into(),
            ..Settings::default()
        };
        assert!(validate_settings(&unknown_theme).is_err());

        let unknown_scheme = Settings {
            terminal_scheme: "nieznany".into(),
            ..Settings::default()
        };
        assert!(validate_settings(&unknown_scheme).is_err());
        assert!(with(|s| s.terminal_scheme = "kolorowy".into()).is_ok());
    }

    #[tokio::test]
    async fn lock_during_unlock_discards_the_result() {
        use vault::{KdfParams, Vault};
        let dir = std::env::temp_dir().join(format!("mrm-unlock-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        Vault::create(
            &path,
            "haslo-glowne",
            KdfParams::FAST_FOR_TESTS,
            &Document::default(),
        )
        .unwrap();
        let state = AppState::new(path);
        // Odblokowanie zaczęło się przed blokadą pliku, a skończyło po niej.
        let started = state.locks.load(std::sync::atomic::Ordering::SeqCst);
        lock_document(&state).await;
        let e = unlock_from(&state, "haslo-glowne".into(), None, started)
            .await
            .unwrap_err();
        assert_eq!(e, unlock_interrupted());
        assert!(state.inner.lock().await.is_none());
        assert!(state.pending_unlock.lock().unwrap().is_none());
        assert!(state.pending_key.lock().unwrap().is_none());
        // Odblokowanie zaczęte po blokadzie działa jak zwykle.
        unlock_with(&state, "haslo-glowne".into(), None)
            .await
            .unwrap();
        assert!(state.inner.lock().await.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn adopt_takes_a_valid_file_only_when_none_exists() {
        use vault::{KdfParams, Vault};
        let dir = std::env::temp_dir().join(format!("mrm-adopt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Plik z "innego komputera"; hasło powstaje w trakcie testu, nie jest stałą w kodzie.
        let source = dir.join("zrodlo.mrm");
        let secret = format!("{}-z-innego-komputera", std::process::id());
        drop(
            Vault::create(
                &source,
                &secret,
                KdfParams::FAST_FOR_TESTS,
                &Document::default(),
            )
            .unwrap(),
        );
        let data = std::fs::read(&source).unwrap();
        let path = dir.join("hosts.mrm");
        let state = AppState::new(path.clone());
        // Treść, która nie jest plikiem z hostami, nie trafia na dysk.
        let e = adopt_in(&state, b"cos innego".to_vec()).await.unwrap_err();
        assert!(e.contains("is not a hosts file"), "{e}");
        let e = adopt_in(&state, b"MRMX".to_vec()).await.unwrap_err();
        assert!(e.contains("hosts export file"), "{e}");
        // Obcięcie widać bez hasła tylko w nagłówku; resztę wykryje dopiero odblokowanie.
        let e = adopt_in(&state, data[..20].to_vec()).await.unwrap_err();
        assert!(e.contains("damaged"), "{e}");
        assert!(!path.exists());
        // Poprawny plik zostaje przyjęty bajt w bajt i czeka zablokowany.
        adopt_in(&state, data.clone()).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), data);
        assert!(state.inner.lock().await.is_none());
        // Istniejącego pliku nie zastępuje ani przed odblokowaniem, ani po nim.
        let e = adopt_in(&state, data.clone()).await.unwrap_err();
        assert!(e.contains("already exists"), "{e}");
        // Świeżo przyjęty plik da się odłożyć (zły plik albo nieznane hasło) i wskazać ponownie.
        let aside = discard_in(&state).await.unwrap();
        assert!(aside.contains(".odrzucony-"), "{aside}");
        assert!(!path.exists());
        assert_eq!(std::fs::read(&aside).unwrap(), data);
        assert!(
            discard_in(&state).await.is_err(),
            "nie ma już czego odkładać"
        );
        adopt_in(&state, data.clone()).await.unwrap();
        // Po odblokowaniu i blokadzie plik jest zwykłym plikiem z hostami: zostaje na miejscu.
        unlock_with(&state, secret, None).await.unwrap();
        assert!(state.inner.lock().await.is_some());
        let e = adopt_in(&state, data).await.unwrap_err();
        assert!(e.contains("is unlocked"), "{e}");
        assert!(discard_in(&state).await.is_err());
        lock_document(&state).await;
        assert!(discard_in(&state).await.is_err());
        assert!(path.exists());
        assert!(state.adopted.lock().unwrap().is_none());
        // Dziennik nie zawiera ścieżki pliku.
        let diag = state.diag.lock().expect("diag");
        assert!(
            diag.iter()
                .any(|l| l.contains("adopted an existing hosts file"))
        );
        assert!(diag.iter().all(|l| !l.contains("hosts.mrm")));
        drop(diag);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn duplicated_host_keeps_secrets_unless_changed() {
        use crate::dto::{FieldsIo, HostInput};
        use crate::state::Unlocked;
        use vault::{KdfParams, Vault};
        let dir = std::env::temp_dir().join(format!("mrm-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        let doc = Document::default();
        let vault = Vault::create(&path, "haslo-glowne", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        let input = |copy_from: Option<Id>, fields: FieldsIo| HostInput {
            id: None,
            name: "kopia".into(),
            address: "10.0.0.2".into(),
            protocol: Protocol::Ssh,
            folder: None,
            notes: String::new(),
            fields,
            copy_from,
        };
        async fn password(state: &AppState, id: Id) -> Option<String> {
            state
                .read(|d| Ok(d.tree.host(id).unwrap().fields.password.clone()))
                .await
                .unwrap()
        }
        let src = save_host_in(
            &state,
            HostInput {
                name: "zrodlo".into(),
                address: "10.0.0.1".into(),
                ..input(
                    None,
                    FieldsIo {
                        username: Some("admin".into()),
                        password: Some("tajne".into()),
                        ..FieldsIo::default()
                    },
                )
            },
        )
        .await
        .unwrap();
        // Formularz kopii nie zna hasła: przychodzi bez niego, a kopia je dostaje.
        let copy = save_host_in(
            &state,
            input(
                Some(src),
                FieldsIo {
                    username: Some("inny".into()),
                    ..FieldsIo::default()
                },
            ),
        )
        .await
        .unwrap();
        assert_ne!(copy, src);
        assert_eq!(password(&state, copy).await.as_deref(), Some("tajne"));
        state
            .read(|d| {
                let c = d.tree.host(copy).unwrap();
                assert_eq!(c.fields.username.as_deref(), Some("inny"));
                assert!(!c.favorite);
                Ok(())
            })
            .await
            .unwrap();
        // Usunięcie i podmiana hasła w formularzu kopii działają jak przy zwykłym zapisie.
        let cleared = save_host_in(
            &state,
            input(
                Some(src),
                FieldsIo {
                    clear_password: true,
                    ..FieldsIo::default()
                },
            ),
        )
        .await
        .unwrap();
        assert_eq!(password(&state, cleared).await, None);
        let replaced = save_host_in(
            &state,
            input(
                Some(src),
                FieldsIo {
                    password: Some("nowe".into()),
                    ..FieldsIo::default()
                },
            ),
        )
        .await
        .unwrap();
        assert_eq!(password(&state, replaced).await.as_deref(), Some("nowe"));
        // Źródło bez zmian, nowy host bez kopii nie dostaje cudzego hasła, nieznane źródło to błąd.
        assert_eq!(password(&state, src).await.as_deref(), Some("tajne"));
        let plain = save_host_in(&state, input(None, FieldsIo::default()))
            .await
            .unwrap();
        assert_eq!(password(&state, plain).await, None);
        let e = save_host_in(&state, input(Some(Id::new_v4()), FieldsIo::default()))
            .await
            .unwrap_err();
        assert!(e.contains("copy from"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn setting_defaults_match_ssh_crate() {
        let d = Settings::default();
        assert_eq!(d.ssh_term, ssh::DEFAULT_TERM);
        assert_eq!(
            u64::from(d.ssh_keepalive_secs),
            ssh::DEFAULT_KEEPALIVE.as_secs()
        );
    }

    #[test]
    fn already_broken_host_does_not_block_unrelated_changes() {
        let mut t = Tree::default();
        let x = t.add_host("x", "x", Protocol::Ssh, None).unwrap();
        t.hosts[0].fields.jump_host = Some(uuid::Uuid::new_v4());
        let before = t.clone();
        t.add_host("y", "y", Protocol::Ssh, None).unwrap();
        assert!(t.jump_chain(x).is_err());
        assert!(check_jumps(&before, &t).is_ok());
    }
}
