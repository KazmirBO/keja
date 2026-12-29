//! Daily copies of the hosts file: the version from before the first save of a day.
//!
//! The numbered backups hold the last few saves, so an hour of editing pushes out every version
//! from before it. A daily copy stays for the last `DAYS` days on which the file was saved.

use std::io;
use std::path::{Path, PathBuf};
use std::{fs, time};

/// How many daily copies are kept.
pub const DAYS: usize = 7;

const SECS: u64 = 86_400;

/// Calendar day (UTC) with the given number since the start of the epoch, without extra libraries.
pub fn civil_date(day: u64) -> (i64, u32, u32) {
    let z = day as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Path of the copy from the day with the given number since the start of the epoch (UTC).
pub fn day_file(path: &Path, day: u64) -> PathBuf {
    let (y, m, d) = civil_date(day);
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".day-{y:04}-{m:02}-{d:02}"));
    PathBuf::from(name)
}

/// Number of the day in the name of a daily copy (`None` for any other name).
fn day_of(text: &str) -> Option<u64> {
    let mut parts = text.splitn(3, '-').map(str::parse::<i64>);
    let (y, m, d) = (
        parts.next()?.ok()?,
        parts.next()?.ok()?,
        parts.next()?.ok()?,
    );
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1 - 719_468;
    u64::try_from(days).ok()
}

/// Days that have a copy, from the newest.
pub fn day_files(path: &Path) -> Vec<u64> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return Vec::new();
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let prefix = format!("{name}.day-");
    let mut days: Vec<u64> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| day_of(e.ok()?.file_name().to_str()?.strip_prefix(&prefix)?))
        // The name must be exactly the one this module gives.
        .filter(|&day| day_file(path, day).exists())
        .collect();
    days.sort_unstable_by(|a, b| b.cmp(a));
    days.dedup();
    days
}

/// Keeps the current file as the copy of today when there is none yet, and removes the copies past
/// `DAYS`. Called before the file is replaced.
pub fn keep_day(path: &Path) -> io::Result<()> {
    let today = time::SystemTime::now()
        .duration_since(time::UNIX_EPOCH)
        .map(|d| d.as_secs() / SECS)
        .unwrap_or(0);
    keep_day_as(path, today)
}

/// Keeps the file at `path` also as `copy`. The file is always replaced through `rename`, never
/// written in place, so a hard link stays as it is. A file system without links gets a copy; one cut
/// by a full disk is removed, because it would pass for a backup.
pub(crate) fn link_or_copy(path: &Path, copy: &Path) -> io::Result<()> {
    if fs::hard_link(path, copy).is_err()
        && let Err(e) = fs::copy(path, copy)
    {
        let _ = fs::remove_file(copy);
        return Err(e);
    }
    Ok(())
}

fn keep_day_as(path: &Path, today: u64) -> io::Result<()> {
    let copy = day_file(path, today);
    if copy.exists() || !path.exists() {
        return Ok(());
    }
    link_or_copy(path, &copy)?;
    let mut days = day_files(path);
    // Days still to come are left by a clock that was set ahead. They go first, so that they do not
    // push out the copy just made.
    days.sort_by_key(|&day| day > today);
    for day in days.into_iter().skip(DAYS) {
        // A copy open in another program (Windows) goes away on another day: it is no reason to
        // refuse the save.
        let _ = fs::remove_file(day_file(path, day));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_match_known_days_in_both_directions() {
        for (day, date, text) in [
            (0, (1970, 1, 1), "1970-01-01"),
            (11_016, (2000, 2, 29), "2000-02-29"),
            (20_777, (2026, 11, 20), "2026-11-20"),
            (20_819, (2027, 1, 1), "2027-01-01"),
        ] {
            assert_eq!(civil_date(day), date);
            assert_eq!(day_of(text), Some(day));
        }
        for day in 0..40_000 {
            let (y, m, d) = civil_date(day);
            assert_eq!(day_of(&format!("{y:04}-{m:02}-{d:02}")), Some(day));
        }
        for bad in ["", "2026", "2026-13-01", "2026-01-00", "a-b-c", "1-1-1"] {
            assert_eq!(day_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_first_version_of_each_of_the_last_days_stays() {
        let dir = std::env::temp_dir().join(format!("keja-days-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        // Without the file there is nothing to keep.
        keep_day_as(&path, 20_000).unwrap();
        assert!(day_files(&path).is_empty());
        let replace = |text: String| {
            let tmp = dir.join("tmp");
            fs::write(&tmp, text).unwrap();
            fs::rename(&tmp, &path).unwrap();
        };
        fs::write(dir.join("hosts.mrm.day-2020-1-1"), b"not ours").unwrap();
        for day in 0..10 {
            replace(format!("{day} first"));
            keep_day_as(&path, 20_000 + day).unwrap();
            replace(format!("{day} second"));
            keep_day_as(&path, 20_000 + day).unwrap();
        }
        assert_eq!(
            day_files(&path),
            (20_003..20_010).rev().collect::<Vec<_>>(),
            "the last seven"
        );
        for day in 3..10 {
            assert_eq!(
                fs::read_to_string(day_file(&path, 20_000 + day)).unwrap(),
                format!("{day} first")
            );
        }
        assert!(dir.join("hosts.mrm.day-2020-1-1").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_copy_that_cannot_be_removed_does_not_fail_the_save() {
        let dir = std::env::temp_dir().join(format!("keja-days-busy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        fs::write(&path, b"now").unwrap();
        // A directory stands in for a copy open in another program: `remove_file` refuses it.
        fs::create_dir(day_file(&path, 9_000)).unwrap();
        for day in 19_993..20_000 {
            fs::write(day_file(&path, day), b"old").unwrap();
        }
        keep_day_as(&path, 20_000).unwrap();
        let mut expected: Vec<u64> = (19_994..=20_000).rev().collect();
        expected.push(9_000);
        assert_eq!(day_files(&path), expected);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_copy_cut_by_a_full_disk_does_not_stay() {
        let dir = std::env::temp_dir().join(format!("keja-days-full-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (path, copy) = (dir.join("hosts.mrm"), dir.join("hosts.mrm.bak1"));
        fs::write(&path, b"now").unwrap();
        // The link fails because the name is taken, and every write to the device says "disk full".
        std::os::unix::fs::symlink("/dev/full", &copy).unwrap();
        let e = link_or_copy(&path, &copy).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::StorageFull);
        assert!(fs::symlink_metadata(&copy).is_err(), "nothing left");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn copies_from_a_clock_set_ahead_do_not_push_out_today() {
        let dir = std::env::temp_dir().join(format!("keja-days-ahead-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        fs::write(&path, b"now").unwrap();
        for day in 30_000..30_007 {
            fs::write(day_file(&path, day), b"ahead").unwrap();
        }
        keep_day_as(&path, 20_000).unwrap();
        keep_day_as(&path, 20_001).unwrap();
        let days = day_files(&path);
        assert_eq!(days.len(), DAYS, "{days:?}");
        assert!(days.ends_with(&[20_001, 20_000]), "{days:?}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
