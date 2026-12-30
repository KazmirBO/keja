//! Export and import of hosts: an encrypted `.mrmx` file with the chosen categories of data.
//!
//! Passwords and keys do not pass through the interface: on import the frontend passes the
//! encrypted bytes of the file and the file's password, and gets back only numbers and a list of
//! categories. Data from the file is untrusted, so before merging it goes through the same checks
//! as the host form, and the SSH key data (algorithm, fingerprint) is computed anew instead of
//! being taken from the file.

use std::io::Write;
use std::path::{Path, PathBuf};

use model::import::Converted;
use model::transfer::{self, Existing, Package, Parts, Report, Summary};
use model::{Fields, Id, StoredKey};
use serde::{Deserialize, Serialize};
use tauri::State;
use vault::KdfParams;
use zeroize::Zeroizing;

use crate::dto::{
    command_error, font_error, is_network_path, path_error, term_error, valid_key_path,
};
use crate::state::AppState;

/// The biggest import file accepted. The frontend passes the bytes as a JSON array, so the limit
/// also protects against a giant message.
pub const MAX_IMPORT_FILE: usize = 4 * 1024 * 1024;
const EXTENSION: &str = "mrmx";
const MIN_PASSWORD: usize = 8;

fn blocking_err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

fn default_name() -> String {
    let secs = crate::state::unix_secs();
    let (y, m, d) = vault::civil_date(secs / 86_400);
    format!("hosts-{y:04}-{m:02}-{d:02}.{EXTENSION}")
}

/// Suggested path of the export file: the downloads directory, and when the system does not give
/// one, the home directory.
#[tauri::command]
pub fn export_default_path(app: tauri::AppHandle) -> String {
    let dir = crate::picker::default_dir(&app).unwrap_or_default();
    dir.join(default_name()).to_string_lossy().into_owned()
}

/// Target path from the form field: absolute, in an existing directory, with the `.mrmx` extension
/// (appended when missing).
fn export_path(raw: &str) -> Result<PathBuf, String> {
    let path = export_text(raw)?;
    match path.parent() {
        Some(dir) if dir.is_dir() => Ok(path),
        _ => Err(lang::pick(
            "The folder of the export file does not exist.",
            "Katalog pliku eksportu nie istnieje.",
        )
        .into()),
    }
}

/// The checks of `export_path` that do not touch the disk.
fn export_text(raw: &str) -> Result<PathBuf, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(lang::pick(
            "Enter the path of the export file.",
            "Podaj ścieżkę pliku eksportu.",
        )
        .into());
    }
    if raw.len() > 4096 || raw.chars().any(char::is_control) {
        return Err(lang::pick(
            "The export file path contains characters that are not allowed.",
            "Ścieżka pliku eksportu zawiera niedozwolone znaki.",
        )
        .into());
    }
    let mut path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(lang::pick(
            "The export file path must be absolute.",
            "Ścieżka pliku eksportu musi być bezwzględna.",
        )
        .into());
    }
    if path.file_name().is_none() || raw.ends_with(['/', '\\']) {
        return Err(lang::pick(
            "Enter the name of the export file, not just a folder.",
            "Podaj nazwę pliku eksportu, nie sam katalog.",
        )
        .into());
    }
    let has_ext = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(EXTENSION));
    if !has_ext {
        let mut name = path.file_name().unwrap_or_default().to_owned();
        name.push(format!(".{EXTENSION}"));
        path.set_file_name(name);
    }
    Ok(path)
}

/// Writes a new file: it does not overwrite an existing one and does not follow a link
/// (`create_new`), on Unix with permissions for the owner only. After a write error the incomplete
/// file is removed.
fn write_new(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut file = opts.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => lang::pick(
            "A file with this name already exists. Enter a different name.",
            "Plik o tej nazwie już istnieje. Podaj inną nazwę.",
        )
        .to_string(),
        _ => lang::tr!(
            "Cannot create the export file: {e}",
            "Nie można utworzyć pliku eksportu: {e}"
        ),
    })?;
    let res = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    res.map_err(|e| {
        let _ = std::fs::remove_file(path);
        lang::tr!(
            "Cannot write the export file: {e}",
            "Nie można zapisać pliku eksportu: {e}"
        )
    })
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ExportDone {
    /// Path of the saved file (with the extension appended).
    pub path: String,
    pub folders: usize,
    pub hosts: usize,
    pub trusted_keys: usize,
}

async fn export_to(
    state: &AppState,
    path: &str,
    password: Zeroizing<String>,
    parts: Parts,
    folder: Option<Id>,
    kdf: KdfParams,
) -> Result<ExportDone, String> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(lang::pick(
            "The export file password must be at least 8 characters long.",
            "Hasło pliku eksportu musi mieć co najmniej 8 znaków.",
        )
        .into());
    }
    let path = export_path(path)?;
    let pkg = state
        .read(|doc| {
            transfer::export(doc, folder, parts)
                .map_err(|e| lang::tr!("Cannot export: {e}.", "Nie można wyeksportować: {e}."))
        })
        .await?;
    if pkg.folders.is_empty() && pkg.hosts.is_empty() {
        return Err(lang::pick(
            "Nothing to export: the host list is empty.",
            "Nie ma czego eksportować: lista hostów jest pusta.",
        )
        .into());
    }
    // A file that the import would reject by its own limits is not created.
    transfer::check(&pkg).map_err(|e| {
        lang::tr!("Cannot export: the list exceeds the import limits ({e}). Shorten the notes or export a smaller folder.", "Nie można wyeksportować: lista przekracza limity importu ({e}). Skróć notatki albo wyeksportuj mniejszy katalog.")
    })?;
    let done = ExportDone {
        path: path.to_string_lossy().into_owned(),
        folders: pkg.folders.len(),
        hosts: pkg.hosts.len(),
        trusted_keys: pkg.trusted_keys.len(),
    };
    // The KDF is slow on purpose, so encryption and writing go outside the async threads.
    tokio::task::spawn_blocking(move || {
        let data = vault::seal_export(&password, kdf, &pkg).map_err(|e| e.to_string())?;
        if data.len() > MAX_IMPORT_FILE {
            return Err(lang::pick("The export file would exceed the import limit (4 MiB). Export a smaller folder or fewer categories.", "Plik eksportu przekroczyłby limit importu (4 MiB). Wyeksportuj mniejszy katalog albo mniej kategorii.").to_string());
        }
        write_new(&path, &data)
    })
    .await
    .map_err(blocking_err)??;
    state.log(format!(
        "export: saved {} hosts and {} folders",
        done.hosts, done.folders
    ));
    Ok(done)
}

/// Exports the whole list (`folder == None`) or one folder with its contents to a new file.
#[tauri::command]
pub async fn export_hosts(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    path: String,
    password: String,
    parts: Parts,
    folder: Option<Id>,
) -> Result<ExportDone, String> {
    crate::picker::confirm_new_file(&window, &state, &export_text(&path)?).await?;
    export_to(
        &state,
        &path,
        Zeroizing::new(password),
        parts,
        folder,
        KdfParams::DEFAULT,
    )
    .await
}

/// Empty text is no value, as in the form.
fn non_empty(v: &mut Option<String>) {
    if v.as_ref().is_some_and(|s| s.trim().is_empty()) {
        *v = None;
    }
}

/// Text without the spaces around it, as the form saves it: a user name with one at its end, easy
/// to miss in a list, would not sign in.
fn trimmed(v: &mut Option<String>) {
    non_empty(v);
    if let Some(s) = v {
        *s = s.trim().to_owned();
    }
}

/// Brings the fields from the file to the form the host form would save, and rejects values the
/// form would not accept. It computes the SSH key data (algorithm, fingerprint) from the key
/// itself: the file could give someone else's fingerprint with a different key. It removes a key
/// path pointing at a network share (and then returns `true`): on Windows connecting to the host
/// would open it and send the user's NTLM hash to a server chosen by the file's author. One typed
/// by hand is still accepted by the form.
fn clean_fields(f: &mut Fields) -> Result<bool, String> {
    trimmed(&mut f.username);
    trimmed(&mut f.domain);
    trimmed(&mut f.rdp_kdc);
    non_empty(&mut f.terminal_scheme);
    non_empty(&mut f.ssh_key_path);
    non_empty(&mut f.ssh_term);
    non_empty(&mut f.ssh_login_command);
    if f.password.as_ref().is_some_and(|p| p.is_empty()) {
        f.password = None;
    }
    if let Some(p) = &mut f.ssh_key_path {
        *p = p.trim().to_owned();
        if !valid_key_path(p) {
            return Err(path_error().into());
        }
    }
    let network = f.ssh_key_path.as_deref().is_some_and(is_network_path);
    if network {
        f.ssh_key_path = None;
    }
    if let Some(t) = &mut f.ssh_term {
        *t = t.trim().to_owned();
        if !ssh::valid_term(t) {
            return Err(term_error().into());
        }
    }
    if f.terminal_font_size.is_some_and(|n| !(9..=32).contains(&n)) {
        return Err(font_error().into());
    }
    if let Some(c) = &mut f.ssh_login_command {
        *c = c.trim().to_owned();
        if !ssh::valid_login_command(c) {
            return Err(command_error().into());
        }
    }
    // Earlier versions saved port 0, so one such host must not refuse the whole file.
    f.port = f.port.filter(|p| *p != 0);
    f.cli_port = f.cli_port.filter(|p| *p != 0);
    if let Some(k) = &f.ssh_key {
        let (openssh, info) = ssh::import_key(&k.openssh, None).map_err(|_| {
            lang::pick(
                "cannot read the saved SSH key",
                "nie można odczytać zapisanego klucza SSH",
            )
            .to_string()
        })?;
        f.ssh_key = Some(StoredKey {
            openssh: openssh.as_str().into(),
            algorithm: info.algorithm,
            fingerprint: info.fingerprint,
        });
    }
    Ok(network)
}

/// Checks the fields of the whole bundle; returns the number of network paths removed.
fn clean(pkg: &mut Package) -> Result<usize, String> {
    let mut network = 0;
    for f in &mut pkg.folders {
        network += usize::from(clean_fields(&mut f.fields).map_err(|e| {
            lang::tr!(
                "The file contains invalid data of folder {}: {e}",
                "Plik zawiera nieprawidłowe dane katalogu {}: {e}",
                f.name
            )
        })?);
    }
    for h in &mut pkg.hosts {
        network += usize::from(clean_fields(&mut h.fields).map_err(|e| {
            lang::tr!(
                "The file contains invalid data of host {}: {e}",
                "Plik zawiera nieprawidłowe dane hosta {}: {e}",
                h.name
            )
        })?);
    }
    Ok(network)
}

fn import_err(e: transfer::Error) -> String {
    lang::tr!("Cannot import: {e}.", "Nie można zaimportować: {e}.")
}

/// Kind of the import file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileFormat {
    /// Encrypted export file.
    #[default]
    Mrmx,
    /// A plain list of hosts (name, address, protocol, folder), without passwords and options.
    Csv,
    /// OpenSSH client configuration (`~/.ssh/config`).
    #[serde(rename = "ssh_config")]
    SshConfig,
    /// mRemoteNG connections file (`confCons.xml`); the password is its master password (empty:
    /// the default of mRemoteNG).
    Mremoteng,
    /// Remote Desktop file (`.rdp`).
    Rdp,
}

/// A file of another program as an import bundle. `file_name` names the host of an `.rdp` file.
fn foreign_package(
    data: &[u8],
    password: &str,
    format: FileFormat,
    file_name: Option<&str>,
) -> Result<Converted, String> {
    use model::import::{Error, mremoteng, rdp_file, ssh_config};
    let read = match format {
        FileFormat::SshConfig => ssh_config::package(data),
        FileFormat::Mremoteng => mremoteng::package(data, password),
        FileFormat::Rdp => rdp_file::package(data, file_name),
        FileFormat::Mrmx | FileFormat::Csv => unreachable!("not a file of another program"),
    };
    read.map_err(|e| match e {
        // The interface recognizes the code and asks for the master password.
        Error::NeedsPassword | Error::WrongPassword => lang::tr!(
            "MRNG_PASSWORD:Cannot read the file: {e}.",
            "MRNG_PASSWORD:Nie można odczytać pliku: {e}."
        ),
        e => lang::tr!(
            "Cannot read the file: {e}.",
            "Nie można odczytać pliku: {e}."
        ),
    })
}

/// A list of hosts from a CSV file as an import bundle. The password is not used.
fn csv_package(data: &[u8]) -> Result<Package, String> {
    let text = std::str::from_utf8(data).map_err(|_| {
        lang::pick("The CSV file is not saved in UTF-8 encoding. Save it as UTF-8 and try again.", "Plik CSV nie jest zapisany w kodowaniu UTF-8. Zapisz go jako UTF-8 i spróbuj ponownie.")
            .to_string()
    })?;
    model::csv::package_from_csv(text).map_err(|e| {
        lang::tr!(
            "Cannot read the CSV file: {e}.",
            "Nie można odczytać pliku CSV: {e}."
        )
    })
}

/// What an import file gave: the bundle, the number of removed key paths to network shares and what
/// of a foreign file did not come over (`model::import::Converted`).
struct Opened {
    pkg: Package,
    network: usize,
    skipped: usize,
    jumps_lost: usize,
    password_from_folder: usize,
}

/// Decrypts (export file) or reads (CSV, files of other programs) and checks the import file.
/// Messages do not contain the file's content (a structure read error could quote a field value).
fn open_package(
    data: &[u8],
    password: &str,
    format: FileFormat,
    file_name: Option<&str>,
) -> Result<Opened, String> {
    if data.len() > MAX_IMPORT_FILE {
        return Err(lang::pick(
            "The file is too large for a hosts import file (the limit is 4 MiB).",
            "Plik jest za duży na plik importu hostów (limit 4 MiB).",
        )
        .into());
    }
    // Before the choice of the reader: the interface does not recognize a hosts file (`hosts.mrm`, a
    // backup) and would send it as a file of another program.
    if vault::looks_like_vault(data) {
        return Err(lang::pick("This is a hosts file, not an export file. A hosts file is moved through sync or a backup.", "To jest plik z hostami, a nie plik eksportu. Plik z hostami przenosi się przez synchronizację albo kopię zapasową.").into());
    }
    let plain = |package| Converted {
        package,
        skipped: 0,
        jumps_lost: 0,
        password_from_folder: 0,
    };
    let Converted {
        package: mut pkg,
        skipped,
        jumps_lost,
        password_from_folder,
    } = match format {
        FileFormat::Mrmx => plain(export_package(data, password)?),
        FileFormat::Csv => plain(csv_package(data)?),
        _ => foreign_package(data, password, format, file_name)?,
    };
    transfer::strip_marks(&mut pkg);
    transfer::check(&pkg).map_err(import_err)?;
    let network = clean(&mut pkg)?;
    Ok(Opened {
        pkg,
        network,
        skipped,
        jumps_lost,
        password_from_folder,
    })
}

/// Decrypts an export file.
fn export_package(data: &[u8], password: &str) -> Result<Package, String> {
    vault::open_export(data, password).map_err(|e| match e {
        vault::Error::NotExport => lang::pick("This is not a hosts export file.", "To nie jest plik eksportu hostów.").to_string(),
        vault::Error::Decrypt => {
            lang::pick("Wrong export file password or the file is damaged.", "Nieprawidłowe hasło pliku eksportu albo plik jest uszkodzony.").to_string()
        }
        vault::Error::Serde(_) => {
            lang::pick("The export file has an unknown structure (it may come from a newer version of the program).", "Plik eksportu ma nieznaną strukturę (być może pochodzi z nowszej wersji programu).")
                .to_string()
        }
        vault::Error::Truncated => lang::pick("The export file is damaged or truncated.", "Plik eksportu jest uszkodzony albo obcięty.").to_string(),
        other => lang::tr!("Cannot read the export file: {other}.", "Nie można odczytać pliku eksportu: {other}."),
    })
}

async fn open_blocking(
    data: Vec<u8>,
    password: Zeroizing<String>,
    format: FileFormat,
    file_name: Option<String>,
) -> Result<Opened, String> {
    tokio::task::spawn_blocking(move || {
        open_package(&data, &password, format, file_name.as_deref())
    })
    .await
    .map_err(blocking_err)?
}

async fn preview_as(
    state: &AppState,
    data: Vec<u8>,
    password: Zeroizing<String>,
    format: FileFormat,
    file_name: Option<String>,
) -> Result<Summary, String> {
    let opened = open_blocking(data, password, format, file_name).await?;
    let mut summary = state
        .read(|doc| Ok(transfer::summarize(doc, &opened.pkg)))
        .await?;
    summary.skipped = opened.skipped;
    summary.jumps_lost = opened.jumps_lost;
    summary.password_from_folder = opened.password_from_folder;
    Ok(summary)
}

/// Import preview: the categories present in the file and the number of new and already existing
/// items.
#[tauri::command]
pub async fn import_preview(
    state: State<'_, AppState>,
    data: Vec<u8>,
    password: String,
    format: Option<FileFormat>,
    name: Option<String>,
) -> Result<Summary, String> {
    preview_as(
        &state,
        data,
        Zeroizing::new(password),
        format.unwrap_or_default(),
        name,
    )
    .await
}

async fn import_as(
    state: &AppState,
    data: Vec<u8>,
    password: Zeroizing<String>,
    format: FileFormat,
    file_name: Option<String>,
    parts: Parts,
    existing: Existing,
) -> Result<Report, String> {
    let Opened {
        pkg,
        network: network_paths,
        skipped,
        jumps_lost,
        password_from_folder: _,
    } = open_blocking(data, password, format, file_name).await?;
    let report = state
        .mutate(|doc| {
            let before = doc.tree.clone();
            let report = transfer::import(doc, &pkg, parts, existing).map_err(import_err)?;
            // Merging must not leave a bastion cycle or a bastion that is not an SSH host.
            crate::commands::check_jumps(&before, &doc.tree)
                .map_err(|e| lang::tr!("Import aborted. {e}", "Import przerwany. {e}"))?;
            Ok(report)
        })
        .await?;
    state.log(format!(
        "import: added {} hosts and {} folders, updated {} hosts and {} folders, trusted keys: {}",
        report.hosts_added,
        report.folders_added,
        report.hosts_updated,
        report.folders_updated,
        report.trusted_added
    ));
    if report.secrets_cleared > 0 {
        state.log(format!(
            "import: the file changed the address or protocol of {} hosts, their local passwords, keys and RDP sign-in settings were removed",
            report.secrets_cleared
        ));
    }
    if report.addresses_kept > 0 {
        state.log(format!(
            "import: {} hosts kept the old address and protocol because they inherit a local password or key",
            report.addresses_kept
        ));
    }
    if report.forwards_disabled > 0 {
        state.log(format!(
            "import: port forwards of {} hosts were switched off, because the file changed their address or protocol",
            report.forwards_disabled
        ));
    }
    if report.inherit_password_total > 0 {
        state.log(format!(
            "import: {} added or moved hosts use a password saved on a local folder or in the default settings",
            report.inherit_password_total
        ));
    }
    if report.bastions_moved > 0 {
        state.log(format!(
            "import: the file changed the address of {} bastions",
            report.bastions_moved
        ));
    }
    if skipped > 0 {
        state.log(format!(
            "import: skipped {skipped} entries of the file that cannot be imported"
        ));
    }
    if jumps_lost > 0 {
        state.log(format!(
            "import: the way to {jumps_lost} hosts of the file (ProxyJump, ProxyCommand) did not come over in full"
        ));
    }
    if network_paths > 0 && parts.key_paths && pkg.parts.key_paths {
        state.log(format!(
            "import: skipped key paths pointing to a network share: {network_paths}"
        ));
    }
    Ok(report)
}

/// Imports an export file, a CSV list or a file of another program: takes the categories chosen in
/// `parts` (and present in the file), and skips or updates the items that already exist. The whole
/// import is one document mutation.
#[tauri::command]
pub async fn import_hosts(
    state: State<'_, AppState>,
    data: Vec<u8>,
    password: String,
    format: Option<FileFormat>,
    name: Option<String>,
    parts: Parts,
    existing: Existing,
) -> Result<Report, String> {
    import_as(
        &state,
        data,
        Zeroizing::new(password),
        format.unwrap_or_default(),
        name,
        parts,
        existing,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Unlocked;
    use model::{Document, Protocol, TrustedKey};
    use vault::Vault;

    const FAST: KdfParams = KdfParams::FAST_FOR_TESTS;

    /// Preview and import of an encrypted export file (most tests).
    async fn preview(
        state: &AppState,
        data: Vec<u8>,
        password: Zeroizing<String>,
    ) -> Result<Summary, String> {
        preview_as(state, data, password, FileFormat::Mrmx, None).await
    }

    async fn import_from(
        state: &AppState,
        data: Vec<u8>,
        password: Zeroizing<String>,
        parts: Parts,
        existing: Existing,
    ) -> Result<Report, String> {
        import_as(
            state,
            data,
            password,
            FileFormat::Mrmx,
            None,
            parts,
            existing,
        )
        .await
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mrm-transfer-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    async fn state_with(dir: &Path, doc: Document) -> AppState {
        let path = dir.join("hosts.mrm");
        let vault = Vault::create(&path, "main-pass", FAST, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        state
    }

    fn pass(p: &str) -> Zeroizing<String> {
        Zeroizing::new(p.to_owned())
    }

    /// The Produkcja folder with a bastion and a database (password, port, bastion) and the
    /// database's trusted key.
    fn sample() -> (Document, Id, Id, Id) {
        let mut doc = Document::default();
        let prod = doc.tree.add_folder("Produkcja", None).unwrap();
        let bastion = doc
            .tree
            .add_host("bastion", "bastion.example", Protocol::Ssh, Some(prod))
            .unwrap();
        let db = doc
            .tree
            .add_host("db", "10.0.0.5", Protocol::Ssh, Some(prod))
            .unwrap();
        let h = doc.tree.hosts.iter_mut().find(|h| h.id == db).unwrap();
        h.notes = "database".into();
        h.fields.username = Some("postgres".into());
        h.fields.password = Some("db-pass".into());
        h.fields.port = Some(2222);
        h.fields.jump_host = Some(bastion);
        doc.trusted_keys.push(TrustedKey {
            protocol: Protocol::Ssh,
            host: "10.0.0.5".into(),
            port: 2222,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:db".into(),
            via: None,
        });
        (doc, prod, bastion, db)
    }

    #[test]
    fn the_default_name_carries_the_date() {
        assert!(default_name().starts_with("hosts-") && default_name().ends_with(".mrmx"));
    }

    #[test]
    fn export_path_requires_absolute_file_in_existing_directory() {
        let d = dir("path");
        let ok = export_path(&d.join("list.mrmx").to_string_lossy()).unwrap();
        assert_eq!(ok, d.join("list.mrmx"));
        // The extension is appended, the letter case of an existing one does not matter.
        let ext = export_path(&format!("  {}  ", d.join("list").to_string_lossy())).unwrap();
        assert_eq!(ext, d.join("list.mrmx"));
        let ext = export_path(&d.join("list.json").to_string_lossy()).unwrap();
        assert_eq!(ext, d.join("list.json.mrmx"));
        let upper = export_path(&d.join("LIST.MRMX").to_string_lossy()).unwrap();
        assert_eq!(upper, d.join("LIST.MRMX"));
        assert!(export_path("").is_err());
        assert!(export_path("list.mrmx").is_err());
        assert!(export_path(&d.join("missing").join("list.mrmx").to_string_lossy()).is_err());
        assert!(export_path(&format!("{}/", d.to_string_lossy())).is_err());
        assert!(export_path(&format!("{}\n", d.join("a\nb").to_string_lossy())).is_err());
    }

    #[tokio::test]
    async fn export_then_import_moves_only_selected_parts() {
        let d = dir("roundtrip");
        let (doc, prod, bastion, db) = sample();
        let source = state_with(&d, doc).await;
        let target_dir = dir("roundtrip-target");
        let target = state_with(&target_dir, Document::default()).await;

        let file = d.join("list").to_string_lossy().into_owned();
        let done = export_to(&source, &file, pass("file-pass"), Parts::ALL, None, FAST)
            .await
            .unwrap();
        assert_eq!((done.folders, done.hosts, done.trusted_keys), (1, 2, 1));
        assert!(done.path.ends_with("list.mrmx"));
        let data = std::fs::read(&done.path).unwrap();
        assert_eq!(&data[..4], b"MRMX");
        // Secrets are not in the file in the clear.
        let text = String::from_utf8_lossy(&data);
        assert!(!text.contains("db-pass") && !text.contains("postgres"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&done.path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // A second export under the same name does not overwrite the file.
        let again = export_to(&source, &file, pass("file-pass"), Parts::ALL, None, FAST).await;
        assert!(again.unwrap_err().contains("already exists"));
        assert_eq!(std::fs::read(&done.path).unwrap(), data);

        // Preview: everything new, categories from the file.
        let sum = preview(&target, data.clone(), pass("file-pass"))
            .await
            .unwrap();
        assert_eq!((sum.folders_new, sum.hosts_new, sum.trusted_new), (1, 2, 1));
        assert_eq!(sum.parts, Parts::ALL);
        // The preview changes nothing.
        target
            .read(|doc| {
                assert_eq!(*doc, Document::default());
                Ok(())
            })
            .await
            .unwrap();

        // Import without passwords and without trusted keys.
        let parts = Parts {
            passwords: false,
            trusted_keys: false,
            ..Parts::ALL
        };
        let report = import_from(
            &target,
            data.clone(),
            pass("file-pass"),
            parts,
            Existing::Skip,
        )
        .await
        .unwrap();
        assert_eq!((report.folders_added, report.hosts_added), (1, 2));
        assert_eq!(report.trusted_added, 0);
        target
            .read(|doc| {
                let h = doc.tree.host(db).unwrap();
                assert_eq!(h.folder, Some(prod));
                assert_eq!(h.notes, "database");
                assert_eq!(h.fields.username.as_deref(), Some("postgres"));
                assert_eq!(h.fields.port, Some(2222));
                assert_eq!(h.fields.jump_host, Some(bastion));
                assert_eq!(h.fields.password, None);
                assert!(doc.trusted_keys.is_empty());
                assert_eq!(doc.tree.jump_chain(db).unwrap(), vec![bastion]);
                Ok(())
            })
            .await
            .unwrap();
        // The import reached the disk: after the file is opened again the hosts are in place.
        let (_, reopened) = Vault::open::<Document>(&target.path, "main-pass").unwrap();
        assert_eq!(reopened.tree.hosts.len(), 2);

        // Another import with updating and passwords: nothing new, the password is added.
        let report = import_from(
            &target,
            data,
            pass("file-pass"),
            Parts::ALL,
            Existing::Update,
        )
        .await
        .unwrap();
        assert_eq!((report.folders_added, report.hosts_added), (0, 0));
        assert_eq!(report.hosts_updated, 1);
        assert_eq!(report.trusted_added, 1);
        target
            .read(|doc| {
                assert_eq!(
                    doc.tree.host(db).unwrap().fields.password.as_deref(),
                    Some("db-pass")
                );
                assert_eq!(doc.tree.hosts.len(), 2);
                Ok(())
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn export_of_one_folder_and_refusals() {
        let d = dir("folder");
        let (mut doc, prod, _, _) = sample();
        doc.tree
            .add_host("loose", "pc.example", Protocol::Rdp, None)
            .unwrap();
        let state = state_with(&d, doc).await;
        let file = d.join("prod.mrmx").to_string_lossy().into_owned();
        let done = export_to(
            &state,
            &file,
            pass("file-pass"),
            Parts::default(),
            Some(prod),
            FAST,
        )
        .await
        .unwrap();
        assert_eq!((done.folders, done.hosts, done.trusted_keys), (1, 2, 0));
        // Too short a password, a tree folder that does not exist, an empty list.
        let short = export_to(&state, &file, pass("short-1"), Parts::ALL, None, FAST).await;
        assert!(short.unwrap_err().contains("at least 8"));
        let other = d.join("other.mrmx").to_string_lossy().into_owned();
        let missing = export_to(
            &state,
            &other,
            pass("file-pass"),
            Parts::ALL,
            Some(Id::new_v4()),
            FAST,
        )
        .await;
        assert!(missing.unwrap_err().contains("no such folder"));
        assert!(!Path::new(&other).exists());
        let empty_dir = dir("folder-empty");
        let empty = state_with(&empty_dir, Document::default()).await;
        let nothing = export_to(&empty, &other, pass("file-pass"), Parts::ALL, None, FAST).await;
        assert!(nothing.unwrap_err().contains("Nothing to export"));
        assert!(!Path::new(&other).exists());
        // A list that the import would reject by its own limits (too long a note) is not created.
        let long_dir = dir("folder-limit");
        let mut long = Document::default();
        let h = long
            .tree
            .add_host("long", "long.example", Protocol::Ssh, None)
            .unwrap();
        long.tree
            .hosts
            .iter_mut()
            .find(|x| x.id == h)
            .unwrap()
            .notes = "x".repeat(transfer::MAX_NOTES + 1);
        let long = state_with(&long_dir, long).await;
        let too_big = export_to(&long, &other, pass("file-pass"), Parts::ALL, None, FAST).await;
        assert!(too_big.unwrap_err().contains("import limits"));
        assert!(!Path::new(&other).exists());
        // Locked hosts file: export and import refuse.
        *state.inner.lock().await = None;
        let locked = export_to(&state, &other, pass("file-pass"), Parts::ALL, None, FAST).await;
        assert!(locked.unwrap_err().contains("is locked"));
        let data = std::fs::read(&done.path).unwrap();
        let locked = import_from(&state, data, pass("file-pass"), Parts::ALL, Existing::Skip).await;
        assert!(locked.unwrap_err().contains("is locked"));
    }

    fn sealed(pkg: &Package) -> Vec<u8> {
        vault::seal_export("file-pass", FAST, pkg).unwrap()
    }

    #[tokio::test]
    async fn port_zero_in_a_file_means_no_port() {
        let d = dir("port-zero");
        let (doc, _, _, db) = sample();
        let state = state_with(&d, Document::default()).await;
        let mut pkg = transfer::export(&doc, None, Parts::ALL).unwrap();
        let fields = &mut pkg.hosts.iter_mut().find(|h| h.id == db).unwrap().fields;
        fields.port = Some(0);
        fields.cli_port = Some(0);
        import_from(
            &state,
            sealed(&pkg),
            pass("file-pass"),
            Parts::ALL,
            Existing::Skip,
        )
        .await
        .unwrap();
        let ports = |d: &Document| {
            let f = &d.tree.host(db).unwrap().fields;
            Ok((f.port, f.cli_port))
        };
        assert_eq!(state.read(ports).await.unwrap(), (None, None));
    }

    #[tokio::test]
    async fn bad_files_are_refused_and_document_is_untouched() {
        let d = dir("bad");
        let (doc, _, _, db) = sample();
        let state = state_with(&d, Document::default()).await;
        let good = transfer::export(&doc, None, Parts::ALL).unwrap();
        let try_import = |data: Vec<u8>, password: &'static str| {
            let state = &state;
            async move {
                import_from(state, data, pass(password), Parts::ALL, Existing::Skip)
                    .await
                    .unwrap_err()
            }
        };
        // Wrong password, damage, not this kind of file, too big a file.
        let e = try_import(sealed(&good), "other-pass").await;
        assert!(e.contains("Wrong export file password"), "{e}");
        let mut broken = sealed(&good);
        *broken.last_mut().unwrap() ^= 1;
        let e = try_import(broken, "file-pass").await;
        assert!(e.contains("Wrong export file password"), "{e}");
        let e = try_import(b"plain text, not an export".to_vec(), "file-pass").await;
        assert!(e.contains("This is not a hosts export file"), "{e}");
        let e = try_import(std::fs::read(&state.path).unwrap(), "main-pass").await;
        assert!(e.contains("This is a hosts file"), "{e}");
        // Also when the interface took it for a file of another program.
        for format in [
            FileFormat::Csv,
            FileFormat::SshConfig,
            FileFormat::Mremoteng,
        ] {
            let hosts = std::fs::read(&state.path).unwrap();
            let e = preview_as(&state, hosts, pass(""), format, None).await;
            assert!(e.unwrap_err().contains("This is a hosts file"));
        }
        let e = try_import(vec![0; MAX_IMPORT_FILE + 1], "file-pass").await;
        assert!(e.contains("too large"), "{e}");
        let e = try_import(sealed(&good)[..40].to_vec(), "file-pass").await;
        assert!(e.contains("damaged or truncated"), "{e}");
        // A correctly encrypted file with invalid content: a message without the file's content.
        let odd = vault::seal_export(
            "file-pass",
            FAST,
            &serde_json::json!({"format": "odd-thing"}),
        )
        .unwrap();
        let e = try_import(odd, "file-pass").await;
        assert!(
            e.contains("unknown structure") && !e.contains("odd-thing"),
            "{e}"
        );
        let mut newer = good.clone();
        newer.format = transfer::FORMAT + 1;
        let e = try_import(sealed(&newer), "file-pass").await;
        assert!(e.contains("newer version"), "{e}");
        // Values the form would not accept.
        let with = |change: fn(&mut Fields)| {
            let mut p = good.clone();
            change(&mut p.hosts.iter_mut().find(|h| h.id == db).unwrap().fields);
            sealed(&p)
        };
        let e = try_import(with(|f| f.ssh_term = Some("bad term".into())), "file-pass").await;
        assert!(
            e.contains("of host db") && e.contains("The terminal type"),
            "{e}"
        );
        let e = try_import(
            with(|f| f.ssh_login_command = Some("a\u{1b}[2J".into())),
            "file-pass",
        )
        .await;
        assert!(e.contains("The command after login"), "{e}");
        let e = try_import(
            with(|f| f.ssh_key_path = Some("relative/path".into())),
            "file-pass",
        )
        .await;
        assert!(e.contains("The key path"), "{e}");
        let e = try_import(with(|f| f.terminal_font_size = Some(200)), "file-pass").await;
        assert!(e.contains("The terminal font size"), "{e}");
        let e = try_import(
            with(|f| {
                f.ssh_key = Some(StoredKey {
                    openssh: "this is not a key".into(),
                    algorithm: "ssh-ed25519".into(),
                    fingerprint: "SHA256:made-up".into(),
                })
            }),
            "file-pass",
        )
        .await;
        assert!(
            e.contains("SSH key") && !e.contains("this is not a key"),
            "{e}"
        );
        // A bastion that is not an SSH host stops the import.
        let mut rdp_jump = good.clone();
        let bastion = rdp_jump
            .hosts
            .iter_mut()
            .find(|h| h.name == "bastion")
            .unwrap();
        bastion.protocol = Protocol::Rdp;
        let e = try_import(sealed(&rdp_jump), "file-pass").await;
        assert!(e.contains("Import aborted") && e.contains("bastion"), "{e}");
        // After all the refusals the document is untouched, and the file was not saved.
        state
            .read(|doc| {
                assert_eq!(*doc, Document::default());
                Ok(())
            })
            .await
            .unwrap();
        assert!(!vault::backup_file(&state.path, 1).exists());
    }

    #[tokio::test]
    async fn empty_text_fields_from_file_become_unset() {
        let d = dir("empty");
        let (doc, _, _, db) = sample();
        let state = state_with(&d, Document::default()).await;
        let mut pkg = transfer::export(&doc, None, Parts::ALL).unwrap();
        let f = &mut pkg.hosts.iter_mut().find(|h| h.id == db).unwrap().fields;
        f.username = Some("  ".into());
        f.domain = Some("CORP ".into());
        f.password = Some("".into());
        f.ssh_term = Some(" vt100 ".into());
        f.ssh_login_command = Some("  sudo -i ".into());
        import_from(
            &state,
            sealed(&pkg),
            pass("file-pass"),
            Parts::ALL,
            Existing::Skip,
        )
        .await
        .unwrap();
        state
            .read(|doc| {
                let f = &doc.tree.host(db).unwrap().fields;
                assert_eq!(f.username, None);
                assert_eq!(f.domain.as_deref(), Some("CORP"));
                assert_eq!(f.password, None);
                assert_eq!(f.ssh_term.as_deref(), Some("vt100"));
                assert_eq!(f.ssh_login_command.as_deref(), Some("sudo -i"));
                Ok(())
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn network_key_paths_from_file_are_dropped() {
        let d = dir("unc");
        let (doc, prod, _, db) = sample();
        let state = state_with(&d, Document::default()).await;
        let mut pkg = transfer::export(&doc, None, Parts::ALL).unwrap();
        pkg.folders
            .iter_mut()
            .find(|f| f.id == prod)
            .unwrap()
            .fields
            .ssh_key_path = Some("//attacker.example/k/id".into());
        pkg.hosts
            .iter_mut()
            .find(|h| h.id == db)
            .unwrap()
            .fields
            .ssh_key_path = Some("\\\\attacker.example\\k\\id".into());
        // A UNC path after `~/` or `~\`: on Windows `join` with the home directory would give the
        // share alone.
        let template = pkg.hosts.iter().find(|h| h.id == db).unwrap().clone();
        let mut tilde = Vec::new();
        for (i, path) in [
            "~/\\\\attacker.example\\k\\id",
            "~\\\\\\attacker.example\\k\\id",
            "~/\\\\?\\UNC\\attacker.example\\k\\id",
        ]
        .into_iter()
        .enumerate()
        {
            let mut h = template.clone();
            h.id = Id::new_v4();
            h.address = format!("10.0.1.{i}");
            h.fields.ssh_key_path = Some(path.into());
            tilde.push(h.id);
            pkg.hosts.push(h);
        }
        let bastion = pkg.hosts.iter_mut().find(|h| h.name == "bastion").unwrap();
        bastion.fields.ssh_key_path = Some("~/.ssh/id_bastion".into());
        let bastion = bastion.id;
        import_from(
            &state,
            sealed(&pkg),
            pass("file-pass"),
            Parts::ALL,
            Existing::Skip,
        )
        .await
        .unwrap();
        state
            .read(|doc| {
                assert_eq!(doc.tree.folder(prod).unwrap().fields.ssh_key_path, None);
                let h = &doc.tree.host(db).unwrap().fields;
                assert_eq!(h.ssh_key_path, None);
                for id in &tilde {
                    assert_eq!(doc.tree.host(*id).unwrap().fields.ssh_key_path, None);
                }
                // The rest of the host's fields and ordinary paths stay.
                assert_eq!(h.password.as_deref(), Some("db-pass"));
                assert_eq!(
                    doc.tree
                        .host(bastion)
                        .unwrap()
                        .fields
                        .ssh_key_path
                        .as_deref(),
                    Some("~/.ssh/id_bastion")
                );
                Ok(())
            })
            .await
            .unwrap();
        let diag = state.diag.lock().unwrap();
        assert!(diag.iter().any(|e| e.contains("network share: 5")));
        assert!(!diag.iter().any(|e| e.contains("attacker")));
    }

    #[tokio::test]
    async fn csv_list_is_previewed_imported_and_refreshed_without_password() {
        let d = dir("csv");
        let state = state_with(&d, Document::default()).await;
        let csv = "name,address,protocol,folder\n\
            SRV-DC01,srv-dc01.example.com,rdp,Servers/Controllers\n\
            jump,jump.example.com,ssh,Servers\n";
        let sum = preview_as(
            &state,
            csv.as_bytes().to_vec(),
            pass(""),
            FileFormat::Csv,
            None,
        )
        .await
        .unwrap();
        assert_eq!((sum.folders_new, sum.hosts_new), (2, 2));
        assert_eq!(sum.parts, Parts::default());
        // The selected categories do not matter: the list does not contain them.
        let r = import_as(
            &state,
            csv.as_bytes().to_vec(),
            pass(""),
            FileFormat::Csv,
            None,
            Parts::ALL,
            Existing::Skip,
        )
        .await
        .unwrap();
        assert_eq!((r.folders_added, r.hosts_added), (2, 2));
        let dc = model::csv::host_id("srv-dc01.example.com");
        state
            .mutate(|doc| {
                let h = doc.tree.hosts.iter_mut().find(|h| h.id == dc).unwrap();
                assert_eq!(h.protocol, Protocol::Rdp);
                h.fields.password = Some("my-pass".into());
                Ok(())
            })
            .await
            .unwrap();
        // A refreshed list: a changed name and a new host; a password set locally stays.
        let refreshed = "name;address;protocol;folder\r\n\
            DC-01;srv-dc01.example.com;rdp;Servers/Controllers\r\n\
            jump;jump.example.com;ssh;Servers\r\n\
            new;new.example.com;rdp;Servers\r\n";
        let sum = preview_as(
            &state,
            refreshed.as_bytes().to_vec(),
            pass(""),
            FileFormat::Csv,
            None,
        )
        .await
        .unwrap();
        assert_eq!((sum.hosts_new, sum.hosts_existing), (1, 2));
        let r = import_as(
            &state,
            refreshed.as_bytes().to_vec(),
            pass(""),
            FileFormat::Csv,
            None,
            Parts::default(),
            Existing::Update,
        )
        .await
        .unwrap();
        assert_eq!((r.hosts_added, r.hosts_updated), (1, 1));
        state
            .read(|doc| {
                let h = doc.tree.host(dc).unwrap();
                assert_eq!(h.name, "DC-01");
                assert_eq!(h.fields.password.as_deref(), Some("my-pass"));
                assert_eq!(doc.tree.hosts.len(), 3);
                Ok(())
            })
            .await
            .unwrap();
        // Errors: a bad row, a missing column, not UTF-8, an export file given as CSV.
        let bad = |text: &'static [u8]| {
            let state = &state;
            async move {
                preview_as(state, text.to_vec(), pass(""), FileFormat::Csv, None)
                    .await
                    .unwrap_err()
            }
        };
        let e = bad(b"name,address,protocol\na,a.example,telnet\n").await;
        assert!(
            e.contains("row 2") && e.contains("ssh, rdp, ftp or vnc"),
            "{e}"
        );
        let e = bad(b"name,address\na,a.example\n").await;
        assert!(e.contains("column protocol is missing"), "{e}");
        let e = bad(b"name,address,protocol\n\xff\xfe,a.example,ssh\n").await;
        assert!(e.contains("UTF-8"), "{e}");
        let e = bad(b"MRMX\x01\x00\x00binary").await;
        assert!(e.contains("Cannot read the CSV file"), "{e}");
        // A CSV list given as an export file is also rejected readably.
        let e = preview(&state, csv.as_bytes().to_vec(), pass("anything-1"))
            .await
            .unwrap_err();
        assert!(e.contains("This is not a hosts export file"), "{e}");
    }

    /// A key generated on the fly by `ssh-keygen` (no keys in the repository); without the program
    /// the test is skipped.
    fn generated_key(dir: &Path) -> Option<String> {
        let file = dir.join("key");
        let out = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f"])
            .arg(&file)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| std::fs::read_to_string(&file).ok())
            .flatten()
    }

    #[tokio::test]
    async fn key_fingerprint_is_recomputed_not_taken_from_file() {
        let d = dir("key");
        let Some(text) = generated_key(&d) else {
            return eprintln!("skipped: no ssh-keygen");
        };
        let (_, real) = ssh::import_key(&text, None).unwrap();
        let (doc, _, _, db) = sample();
        let state = state_with(&d, Document::default()).await;
        let mut pkg = transfer::export(&doc, None, Parts::ALL).unwrap();
        pkg.hosts
            .iter_mut()
            .find(|h| h.id == db)
            .unwrap()
            .fields
            .ssh_key = Some(StoredKey {
            openssh: text.into(),
            algorithm: "ssh-rsa".into(),
            fingerprint: "SHA256:planted".into(),
        });
        import_from(
            &state,
            sealed(&pkg),
            pass("file-pass"),
            Parts::ALL,
            Existing::Skip,
        )
        .await
        .unwrap();
        state
            .read(|doc| {
                let k = doc.tree.host(db).unwrap().fields.ssh_key.clone().unwrap();
                assert_eq!(k.algorithm, real.algorithm);
                assert_eq!(k.fingerprint, real.fingerprint);
                Ok(())
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn files_of_other_programs_are_imported() {
        let d = dir("foreign");
        let state = state_with(&d, Document::default()).await;
        let config = b"Host gw\n HostName gw.example\n User admin\nHost db\n HostName 10.0.0.5\n ProxyJump gw\nHost *.lan\n Port 2200\nHost web\n ProxyJump jan@other.example\n";
        let sum = preview_as(
            &state,
            config.to_vec(),
            pass(""),
            FileFormat::SshConfig,
            None,
        )
        .await
        .unwrap();
        assert_eq!((sum.folders_new, sum.hosts_new, sum.skipped), (1, 3, 1));
        assert_eq!((sum.jumps_lost, sum.password_from_folder), (1, 0));
        assert!(sum.parts.usernames && sum.parts.options);
        let r = import_as(
            &state,
            config.to_vec(),
            pass(""),
            FileFormat::SshConfig,
            None,
            Parts::ALL,
            Existing::Skip,
        )
        .await
        .unwrap();
        assert_eq!((r.folders_added, r.hosts_added), (1, 3));
        assert!(
            state
                .diag
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.contains("way to 1 hosts"))
        );
        state
            .read(|doc| {
                let gw = doc.tree.hosts.iter().find(|h| h.name == "gw").unwrap();
                let db = doc.tree.hosts.iter().find(|h| h.name == "db").unwrap();
                assert_eq!(db.fields.jump_host, Some(gw.id));
                assert_eq!(gw.fields.username.as_deref(), Some("admin"));
                Ok(())
            })
            .await
            .unwrap();
        let rdp = b"full address:s:srv.example:3390\nusername:s:CORP\\jan\n";
        let sum = preview_as(
            &state,
            rdp.to_vec(),
            pass(""),
            FileFormat::Rdp,
            Some("Server.rdp".into()),
        )
        .await
        .unwrap();
        assert_eq!(sum.hosts_new, 1);
        // An mRemoteNG file with a master password other than the default one asks for it.
        let protected = b"<Connections EncryptionEngine=\"AES\" BlockCipherMode=\"GCM\" Protected=\"AAAA\"></Connections>";
        let e = preview_as(
            &state,
            protected.to_vec(),
            pass(""),
            FileFormat::Mremoteng,
            None,
        )
        .await
        .unwrap_err();
        assert!(e.starts_with("MRNG_PASSWORD:"), "{e}");
        let e = preview_as(
            &state,
            b"<html/>".to_vec(),
            pass(""),
            FileFormat::Mremoteng,
            None,
        )
        .await
        .unwrap_err();
        assert!(e.contains("not an mRemoteNG"), "{e}");
    }
}
