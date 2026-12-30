//! Changing files on the server over SFTP: a new directory, a new name and removal (also of a whole
//! directory tree). Used by the files panel.
//!
//! Nothing is overwritten: a new directory or a new name that is already taken gives
//! `Error::NameTaken`. Removal never follows symbolic links (a link is removed itself, its target
//! stays) and works in two steps: `plan_removal` counts what would go, the interface asks the user
//! with these numbers, and `remove` walks the tree again and removes only when it still has the
//! same number of items, so a directory that changed in the meantime is not removed blindly.
//! SFTP works on paths, so a directory swapped for a link after that second walk would lead the
//! removal to its target. Before the files of every directory the way to it is therefore checked
//! again; a swap in the middle of the files of one directory cannot be detected.

use russh_sftp::protocol::FileType;

use crate::fetch::{MAX_FETCH_DEPTH, MAX_FETCH_ITEMS};
use crate::sftp::{
    MAX_DIR_LEN, Sftp, describe, is_no_such_file, join, server_answered, valid_file_name,
};
use crate::{Error, Result};

/// The most directory entries read in one removal plan, including the skipped ones (names that
/// cannot be a name in a directory, which make the plan fail).
const MAX_PLAN_ENTRIES: usize = 4 * MAX_FETCH_ITEMS;

/// What a removal concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalKind {
    File,
    Dir,
    /// A symbolic link (removed itself, never its target).
    Link,
    /// A special file (pipe, socket, device).
    Other,
}

/// Result of `plan_removal`: what `remove` would remove.
#[derive(Debug, Clone)]
pub struct RemovalPlan {
    /// The path as given (not resolved, so that a link stays a link).
    pub path: String,
    pub name: String,
    pub kind: RemovalKind,
    /// Items other than directories (files, links, special files), the root included.
    pub files: usize,
    /// Directories, the root included.
    pub dirs: usize,
    /// Paths to remove in order: the contents of a directory before the directory itself
    /// (`true` marks a directory).
    items: Vec<(String, bool)>,
}

/// Checks a path from the interface: absolute, without control characters, without the components
/// `.` and `..` and not the root directory. Returns the path without trailing `/`.
fn checked_path(path: &str) -> Result<&str> {
    let bad = || {
        Error::Sftp(
            lang::pick(
                "invalid path on the server",
                "niepoprawna ścieżka na serwerze",
            )
            .into(),
        )
    };
    if !path.starts_with('/') || path.len() > MAX_DIR_LEN || path.chars().any(char::is_control) {
        return Err(bad());
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(Error::Sftp(
            lang::pick(
                "the root directory cannot be changed",
                "katalogu głównego nie można zmieniać",
            )
            .into(),
        ));
    }
    if trimmed
        .split('/')
        .skip(1)
        .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err(bad());
    }
    Ok(trimmed)
}

/// Splits a checked path into the parent directory and the last name.
fn split(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some(("", name)) => ("/", name),
        Some((dir, name)) => (dir, name),
        None => ("/", path),
    }
}

impl Sftp {
    /// Whether the path exists (without following a link at its end).
    async fn taken(&self, path: &str) -> Result<bool> {
        match self.inner.symlink_metadata(path).await {
            Ok(_) => Ok(true),
            Err(e) if is_no_such_file(&e) => Ok(false),
            Err(e) => Err(Error::Sftp(describe(&e))),
        }
    }

    /// Whether the directory has an entry with exactly this name. A listing that was cut gives an
    /// error, because the name may be in the rest.
    async fn listed(&self, dir: &str, name: &str) -> Result<bool> {
        let read = self
            .read_dir_limited(dir, MAX_PLAN_ENTRIES, MAX_PLAN_ENTRIES)
            .await
            .map_err(|e| {
                Error::Sftp(lang::tr!(
                    "reading the directory: {}",
                    "odczyt katalogu: {}",
                    describe(&e)
                ))
            })?;
        if read.items.iter().any(|i| i.name == name) {
            return Ok(true);
        }
        if read.truncated || read.extra > 0 {
            return Err(Error::Sftp(
                lang::pick(
                    "the directory is too large to check the name",
                    "katalog jest za duży, żeby sprawdzić nazwę",
                )
                .into(),
            ));
        }
        Ok(false)
    }

    /// Creates the directory `name` in the directory `dir` (an absolute path). Returns the path of
    /// the new directory.
    pub async fn make_dir(&self, dir: &str, name: &str) -> Result<String> {
        if !valid_file_name(name) {
            return Err(Error::InvalidFileName);
        }
        let dir = if dir.trim_end_matches('/').is_empty() && dir.starts_with('/') {
            "/"
        } else {
            checked_path(dir)?
        };
        let path = join(dir, name);
        if self.taken(&path).await? {
            return Err(Error::NameTaken(name.to_string()));
        }
        self.inner.create_dir(path.as_str()).await.map_err(|e| {
            Error::Sftp(lang::tr!(
                "new folder: {}",
                "nowy katalog: {}",
                describe(&e)
            ))
        })?;
        Ok(path)
    }

    /// Gives the file, directory or link `path` the name `new_name` in the same directory. A name
    /// that is already taken gives `Error::NameTaken` (SFTP version 3 does not say whether a rename
    /// replaces the target, so it is checked before). Returns the new path.
    ///
    /// A server that does not tell letter case apart (OpenSSH on Windows and macOS) finds the entry
    /// itself under a name that differs only in case, so there the listing of the directory decides.
    pub async fn rename_entry(&self, path: &str, new_name: &str) -> Result<String> {
        if !valid_file_name(new_name) {
            return Err(Error::InvalidFileName);
        }
        let path = checked_path(path)?;
        let (dir, name) = split(path);
        let target = join(dir, new_name);
        if name == new_name {
            return Ok(target);
        }
        let failed = |e| Error::Sftp(lang::tr!("rename: {}", "zmiana nazwy: {}", describe(&e)));
        let mut itself = false;
        if self.taken(&target).await? {
            itself = name.to_lowercase() == new_name.to_lowercase()
                && !self.listed(dir, new_name).await?;
            if !itself {
                return Err(Error::NameTaken(new_name.to_string()));
            }
        }
        match self.inner.rename(path, target.as_str()).await {
            Ok(()) => Ok(target),
            // OpenSSH renames a file through a hard link, which cannot be made under the name of the
            // file itself. The other rename replaces a file, but here there is no other file.
            Err(e) if itself && server_answered(&e) => {
                match self.inner.posix_rename(path, target.as_str()).await {
                    Ok(true) => Ok(target),
                    Ok(false) => Err(failed(e)),
                    Err(e) => Err(failed(e)),
                }
            }
            Err(e) => Err(failed(e)),
        }
    }

    /// Counts what removing `path` would remove. A directory is walked to the bottom (links inside
    /// are not followed and are removed as entries); a tree that is too big (`MAX_FETCH_ITEMS`,
    /// `MAX_FETCH_DEPTH`) or a subdirectory that cannot be read gives an error, because a half
    /// removed tree helps nobody.
    pub async fn plan_removal(&self, path: &str) -> Result<RemovalPlan> {
        let path = checked_path(path)?;
        let (_, name) = split(path);
        let meta = match self.inner.symlink_metadata(path).await {
            Ok(m) => m,
            Err(e) if is_no_such_file(&e) => {
                return Err(Error::Sftp(lang::tr!(
                    "{name}: no such file or directory",
                    "{name}: nie ma takiego pliku ani katalogu"
                )));
            }
            Err(e) => return Err(Error::Sftp(describe(&e))),
        };
        let kind = match meta.file_type() {
            FileType::Dir => RemovalKind::Dir,
            FileType::File => RemovalKind::File,
            FileType::Symlink => RemovalKind::Link,
            FileType::Other => RemovalKind::Other,
        };
        let mut plan = RemovalPlan {
            path: path.to_string(),
            name: name.to_string(),
            kind,
            files: 0,
            dirs: 0,
            items: Vec::new(),
        };
        if kind != RemovalKind::Dir {
            plan.files = 1;
            plan.items.push((path.to_string(), false));
            return Ok(plan);
        }
        let too_many = || {
            Error::Sftp(lang::tr!(
                "the directory has more than {MAX_FETCH_ITEMS} items",
                "katalog ma więcej niż {MAX_FETCH_ITEMS} elementów"
            ))
        };
        // Depth-first walk; every directory goes onto the list after its contents (post-order),
        // so removing in list order empties a directory before it is removed.
        let mut seen = 0usize;
        // (path, depth, whether its contents were already put on the stack)
        let mut stack: Vec<(String, usize, bool)> = vec![(path.to_string(), 0, false)];
        while let Some((dir, depth, expanded)) = stack.pop() {
            if expanded {
                plan.dirs += 1;
                plan.items.push((dir, true));
                continue;
            }
            let budget = MAX_PLAN_ENTRIES.saturating_sub(seen);
            let read = self
                .read_dir_limited(dir.as_str(), budget, budget)
                .await
                .map_err(|e| {
                    Error::Sftp(lang::tr!(
                        "reading the directory: {}",
                        "odczyt katalogu: {}",
                        describe(&e)
                    ))
                })?;
            if read.truncated || read.extra > 0 {
                return Err(too_many());
            }
            // A name outside UTF-8 comes with U+FFFD in place of its bytes: the server would not find
            // the file under it, and the directory would be left half emptied.
            if read.bad > 0 || read.items.iter().any(|i| i.name.contains('\u{FFFD}')) {
                return Err(Error::Sftp(
                    lang::pick(
                        "the directory has names that cannot be removed one by one",
                        "katalog ma nazwy, których nie da się usunąć pojedynczo",
                    )
                    .into(),
                ));
            }
            seen += read.items.len();
            stack.push((dir.clone(), depth, true));
            for item in read.items {
                let child = join(&dir, &item.name);
                let kind = match item.attrs.file_type() {
                    kind @ (FileType::File | FileType::Symlink) => kind,
                    // Some servers fill the READDIR attributes from stat (following a link) or
                    // leave out the permissions, so a directory is confirmed with lstat before the
                    // walk goes into it: a link to a directory must be removed itself.
                    _ => match self.inner.symlink_metadata(child.as_str()).await {
                        Ok(m) => m.file_type(),
                        // Gone in the meantime: `remove` compares the numbers again.
                        Err(e) if is_no_such_file(&e) => continue,
                        Err(e) => return Err(Error::Sftp(describe(&e))),
                    },
                };
                if kind == FileType::Dir {
                    if depth + 1 >= MAX_FETCH_DEPTH {
                        return Err(Error::Sftp(lang::tr!(
                            "the directory is nested deeper than {MAX_FETCH_DEPTH} levels",
                            "katalog jest zagnieżdżony głębiej niż {MAX_FETCH_DEPTH} poziomy"
                        )));
                    }
                    stack.push((child, depth + 1, false));
                } else {
                    plan.files += 1;
                    plan.items.push((child, false));
                }
            }
            if plan.files + plan.dirs + stack.len() > MAX_FETCH_ITEMS {
                return Err(too_many());
            }
        }
        Ok(plan)
    }

    /// Checks that `root` and every directory from it down to `dir` is still a directory and not a
    /// link. The error is the reason for the user.
    async fn check_way(&self, root: &str, dir: &str) -> std::result::Result<(), String> {
        let ends = dir.match_indices('/').map(|(i, _)| i);
        let ends = ends.filter(|&i| i >= root.len()).chain([dir.len()]);
        // All at once: a tree with many directories on a slow link pays one round trip for each.
        let mut asked = tokio::task::JoinSet::new();
        for end in ends {
            let (sftp, way) = (self.inner.clone(), dir[..end].to_string());
            asked.spawn(async move { (sftp.symlink_metadata(way.as_str()).await, way) });
        }
        while let Some(answer) = asked.join_next().await {
            match answer.map_err(|e| e.to_string())? {
                (Ok(m), _) if m.is_dir() => {}
                // Removed from outside, and its files with it.
                (Err(e), _) if is_no_such_file(&e) => {}
                (Ok(_), way) => {
                    return Err(lang::tr!(
                        "{way} is no longer a directory (a link?)",
                        "{way} nie jest już katalogiem (dowiązanie?)"
                    ));
                }
                (Err(e), _) => return Err(describe(&e)),
            }
        }
        Ok(())
    }

    /// Removes `path` when it still has `files` items other than directories and `dirs`
    /// directories (the numbers the user confirmed, from `plan_removal`). Stops at the first error
    /// and says how many items were removed before it.
    pub async fn remove(&self, path: &str, files: usize, dirs: usize) -> Result<RemovalPlan> {
        let plan = self.plan_removal(path).await?;
        if plan.files != files || plan.dirs != dirs {
            return Err(Error::Sftp(
                lang::pick(
                    "the contents changed after the question, nothing was removed; try again",
                    "zawartość zmieniła się po pytaniu, nic nie usunięto; spróbuj ponownie",
                )
                .into(),
            ));
        }
        let stopped = |done: usize, why: String| {
            Error::Sftp(lang::tr!(
                "removal stopped after {done} of {} items: {why}",
                "usuwanie przerwane po {done} z {} elementów: {why}",
                plan.items.len()
            ))
        };
        let mut checked = "";
        for (done, (item, is_dir)) in plan.items.iter().enumerate() {
            // Only for files: `rmdir` cannot take away anything but an empty directory.
            let dir = split(item).0;
            if plan.kind == RemovalKind::Dir && !is_dir && dir != checked {
                self.check_way(&plan.path, dir)
                    .await
                    .map_err(|why| stopped(done, why))?;
                checked = dir;
            }
            let res = if *is_dir {
                self.inner.remove_dir(item.as_str()).await
            } else {
                self.inner.remove_file(item.as_str()).await
            };
            match res {
                Ok(()) => {}
                // Already gone (removed from outside in the meantime): the goal is reached.
                Err(e) if is_no_such_file(&e) => {}
                Err(e) => {
                    return Err(stopped(done, describe(&e)));
                }
            }
        }
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_checked() {
        assert_eq!(checked_path("/home/a").unwrap(), "/home/a");
        assert_eq!(checked_path("/home/a/").unwrap(), "/home/a");
        assert_eq!(checked_path("/home/ a ").unwrap(), "/home/ a ");
        for bad in [
            "",
            "/",
            "//",
            "home/a",
            "/home/../etc",
            "/home/./a",
            "/home//a",
            "/a/..",
            "/a\n",
        ] {
            assert!(checked_path(bad).is_err(), "{bad:?}");
        }
        assert!(checked_path(&format!("/{}", "a".repeat(MAX_DIR_LEN))).is_err());
    }

    #[test]
    fn paths_split_into_parent_and_name() {
        assert_eq!(split("/a"), ("/", "a"));
        assert_eq!(split("/a/b c"), ("/a", "b c"));
    }
}
