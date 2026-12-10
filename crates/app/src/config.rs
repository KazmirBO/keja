//! Konfiguracja lokalna dla tej maszyny (poza zaszyfrowanym plikiem, który się synchronizuje).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    /// Folder synchronizacji pliku z hostami.
    #[serde(default)]
    pub sync_folder: Option<PathBuf>,
    /// Skrót pliku z ostatniej udanej synchronizacji.
    #[serde(default)]
    pub sync_base: Option<String>,
    /// Udostępnia schowek sesjom RDP (w obie strony). Domyślnie włączone.
    #[serde(default = "default_true")]
    pub rdp_clipboard: bool,
    /// Zapisuje wyjście sesji SSH do plików w katalogu danych (`logs/`).
    #[serde(default)]
    pub log_sessions: bool,
    /// Liczba kopii zapasowych pliku z hostami (`.bak1..N`) na tej maszynie.
    #[serde(default = "default_backup_count")]
    pub backup_count: usize,
    /// Interfejs po uruchomieniu pyta GitHuba o najnowsze wydanie. Domyślnie włączone.
    #[serde(default = "default_true")]
    pub check_updates: bool,
    /// Sprawdzanie wersji zgłasza także wydania wstępne (rc), choć używana wersja jest stabilna.
    /// Kto używa wydania wstępnego, i tak dostaje informację o kolejnych. Domyślnie wyłączone.
    #[serde(default)]
    pub prerelease_updates: bool,
    /// Język interfejsu wybrany na tej maszynie (`en` albo `pl`). Brak wyboru (`None`, także plik
    /// sprzed wyboru języka) oznacza język systemu, a gdy nie jest nim polski, angielski; rozstrzyga
    /// to interfejs. Leży tutaj, a nie w zaszyfrowanym pliku, bo ekran odblokowania musi go znać
    /// przed otwarciem pliku, a plik bywa wspólny dla kilku osób.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

/// Największa liczba kopii zapasowych `.bakN`: tyle numerów widzi i przywraca okno kopii.
pub const MAX_BACKUPS: usize = 20;

/// Języki interfejsu, które zna program. Angielski jest językiem głównym.
pub const LANGUAGES: [&str; 2] = ["en", "pl"];

fn default_backup_count() -> usize {
    vault::DEFAULT_BACKUPS
}

fn default_true() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            sync_folder: None,
            sync_base: None,
            rdp_clipboard: true,
            log_sessions: false,
            backup_count: vault::DEFAULT_BACKUPS,
            check_updates: true,
            prerelease_updates: false,
            language: None,
        }
    }
}

impl Config {
    /// Wczytuje konfigurację. Brak pliku daje wartości domyślne. Plik, który istnieje, ale nie da się
    /// go użyć (zły JSON, niepoprawny UTF-8, błąd odczytu), jest odkładany jako `config.json.bad`,
    /// żeby pierwszy zapis nie zatarł np. folderu synchronizacji, a drugi element wyniku opisuje
    /// problem do dziennika diagnostycznego.
    pub fn load(path: &Path) -> (Self, Option<String>) {
        // Odczyt bajtów, a nie tekstu: niepoprawny UTF-8 ma trafić do tej samej ścieżki co zły JSON.
        let problem = match std::fs::read(path) {
            Ok(bytes) => match serde_json::from_slice::<Self>(&bytes) {
                Ok(mut c) => {
                    let warning = c.sanitize();
                    return (c, warning);
                }
                Err(e) => format!("uszkodzona konfiguracja ({e})"),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Self::default(), None),
            Err(e) => format!("nie można odczytać konfiguracji ({e})"),
        };
        // Wolna nazwa (.bad, .bad-2, ...): kolejne uszkodzenie nie może zatrzeć wcześniej odłożonego pliku.
        let with_suffix = |suffix: &str| {
            let mut s = path.as_os_str().to_owned();
            s.push(suffix);
            PathBuf::from(s)
        };
        let bad = std::iter::once(with_suffix(".bad"))
            .chain((2..1000).map(|n| with_suffix(&format!(".bad-{n}"))))
            .find(|p| std::fs::symlink_metadata(p).is_err());
        let kept = bad.as_ref().filter(|b| std::fs::rename(path, b).is_ok());
        (
            Self::default(),
            Some(format!(
                "{problem}, użyto wartości domyślnych{}",
                match kept.and_then(|b| b.file_name()) {
                    Some(name) =>
                        format!("; poprzedni plik zachowano jako {}", name.to_string_lossy()),
                    None => String::new(),
                }
            )),
        )
    }

    /// Poprawia wartości, których komendy ustawień nie dopuszczają, a które mógł wpisać ktoś ręcznie
    /// w pliku. Zwraca opis zmian do dziennika diagnostycznego (bez ścieżek). Pliku nie zapisuje:
    /// poprawione wartości trafią do niego przy najbliższej zmianie ustawień.
    fn sanitize(&mut self) -> Option<String> {
        let mut notes = Vec::new();
        // Ścieżka względna zależałaby od katalogu, z którego uruchomiono program, więc wskazywałaby
        // raz ten, raz inny folder.
        if self.sync_folder.as_ref().is_some_and(|f| !f.is_absolute()) {
            self.sync_folder = None;
            self.sync_base = None;
            notes.push("pominięto folder synchronizacji podany jako ścieżka względna".to_string());
        }
        let count = self.backup_count.clamp(1, MAX_BACKUPS);
        if count != self.backup_count {
            notes.push(format!(
                "liczba kopii zapasowych {} poza zakresem 1..{MAX_BACKUPS}, użyto {count}",
                self.backup_count
            ));
            self.backup_count = count;
        }
        (!notes.is_empty()).then(|| format!("konfiguracja: {}", notes.join("; ")))
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_defaults_on_garbage() {
        let dir = std::env::temp_dir().join(format!("mrm-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        assert_eq!(Config::load(&p), (Config::default(), None));
        let c = Config {
            // Ścieżka bezwzględna na każdym systemie: na Windows `/x` jest względna i `load` ją pomija.
            sync_folder: Some(dir.join("folder")),
            sync_base: Some("abc".into()),
            rdp_clipboard: false,
            log_sessions: true,
            backup_count: 12,
            check_updates: false,
            prerelease_updates: true,
            language: Some("pl".into()),
        };
        assert!(
            Config::default().rdp_clipboard,
            "schowek jest domyślnie włączony"
        );
        c.save(&p).unwrap();
        assert_eq!(Config::load(&p), (c, None));
        std::fs::write(&p, b"{nie json").unwrap();
        let (loaded, warning) = Config::load(&p);
        assert_eq!(loaded, Config::default());
        assert!(warning.unwrap().contains("config.json.bad"));
        assert_eq!(
            std::fs::read(dir.join("config.json.bad")).unwrap(),
            b"{nie json"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn old_config_without_backup_count_gets_default() {
        let c: Config = serde_json::from_str(r#"{"log_sessions":true}"#).unwrap();
        assert_eq!(c.backup_count, 5);
        assert_eq!(c.backup_count, vault::DEFAULT_BACKUPS);
        // Plik sprzed wyboru języka: wyboru nie ma, więc interfejs bierze język systemu.
        assert_eq!(c.language, None);
        let pl: Config = serde_json::from_str(r#"{"language":"pl"}"#).unwrap();
        assert_eq!(pl.language.as_deref(), Some("pl"));
        // Brak wyboru nie trafia do pliku, więc zapis innego ustawienia nie utrwala języka.
        assert!(!serde_json::to_string(&c).unwrap().contains("language"));
    }

    #[test]
    fn out_of_range_values_are_corrected_on_load() {
        let dir = std::env::temp_dir().join(format!("mrm-cfg-range-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        std::fs::write(
            &p,
            br#"{"backup_count":1000000000000,"sync_folder":"Sync","sync_base":"abc"}"#,
        )
        .unwrap();
        let (c, warning) = Config::load(&p);
        assert_eq!(c.backup_count, MAX_BACKUPS);
        assert_eq!(c.sync_folder, None);
        assert_eq!(c.sync_base, None);
        let warning = warning.unwrap();
        assert!(warning.contains("kopii"));
        assert!(warning.contains("względna"));
        assert!(!warning.contains("Sync"), "bez ścieżek w dzienniku");
        std::fs::write(&p, br#"{"backup_count":0}"#).unwrap();
        assert_eq!(Config::load(&p).0.backup_count, 1);
        // Poprawne wartości nie dają ostrzeżenia.
        let abs = std::env::temp_dir().join("folder");
        let good = Config {
            sync_folder: Some(abs.clone()),
            backup_count: MAX_BACKUPS,
            ..Config::default()
        };
        good.save(&p).unwrap();
        assert_eq!(Config::load(&p), (good, None));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn second_broken_file_does_not_overwrite_first_backup() {
        let dir = std::env::temp_dir().join(format!("mrm-cfg-twice-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        std::fs::write(&p, b"{pierwszy").unwrap();
        let _ = Config::load(&p);
        std::fs::write(&p, b"{drugi").unwrap();
        let (_, warning) = Config::load(&p);
        assert!(warning.unwrap().contains("config.json.bad-2"));
        assert_eq!(
            std::fs::read(dir.join("config.json.bad")).unwrap(),
            b"{pierwszy"
        );
        assert_eq!(
            std::fs::read(dir.join("config.json.bad-2")).unwrap(),
            b"{drugi"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn file_that_is_not_utf8_is_kept_aside_too() {
        let dir = std::env::temp_dir().join(format!("mrm-cfg-utf8-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        let broken = [b'{', 0xff, 0xfe, b'}'];
        std::fs::write(&p, broken).unwrap();
        let (loaded, warning) = Config::load(&p);
        assert_eq!(loaded, Config::default());
        assert!(warning.unwrap().contains("config.json.bad"));
        assert_eq!(std::fs::read(dir.join("config.json.bad")).unwrap(), broken);
        // Zapis wartości domyślnych nie rusza odłożonego pliku.
        loaded.save(&p).unwrap();
        assert_eq!(std::fs::read(dir.join("config.json.bad")).unwrap(), broken);
        let _ = std::fs::remove_dir_all(dir);
    }
}
