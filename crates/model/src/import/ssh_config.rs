//! Hosts from an OpenSSH client configuration (`~/.ssh/config`).
//!
//! Every alias of a `Host` line without a pattern character (`*`, `?`, `!`) becomes a host. Its
//! values are resolved the way `ssh` does it: the blocks are read from the top, a block applies when
//! one of its patterns matches the alias and none of its negated patterns does, and the first value
//! obtained for a keyword wins (so `Host *` at the end gives defaults). Options before the first
//! `Host` apply to every host. `Match` blocks are skipped, because their conditions (the user, the
//! command, the network) cannot be evaluated here, and `Include` is skipped, because the program
//! gets only the content of one file.
//!
//! Taken: `HostName` (also with `%h`), `Port`, `User`, the first `IdentityFile` (absolute or from
//! the home directory, without tokens), `ProxyJump` (the last hop, when it is another host of the
//! same file) and the legacy algorithms (`+` added to `KexAlgorithms`, `HostKeyAlgorithms`,
//! `PubkeyAcceptedAlgorithms` or `Ciphers` turns on the legacy algorithms of the host). The hosts go
//! to one folder, `ssh_config`.

use std::collections::{HashMap, HashSet};

use super::{Converted, Error, clean_key_path, clean_name, clean_text, finish, folder, host, port};
use crate::Protocol;
use crate::csv::stable_id;
use crate::transfer::{MAX_ITEMS, MAX_NAME};

/// Name of the folder for the imported hosts.
pub const FOLDER: &str = "ssh_config";

/// Keywords the import reads (in lower case, as `ssh` compares them).
const KEYWORDS: &[&str] = &[
    "hostname",
    "port",
    "user",
    "identityfile",
    "proxyjump",
    "kexalgorithms",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "pubkeyacceptedkeytypes",
    "ciphers",
];

struct Block {
    /// `None` for a `Match` block, which never applies.
    patterns: Option<Vec<String>>,
    options: Vec<(String, Vec<String>)>,
}

/// Splits a line into the keyword and its arguments: `Keyword value`, `Keyword=value` or
/// `Keyword = value`; an argument in double quotes may contain spaces.
fn split_line(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let keyword = line[..end].to_ascii_lowercase();
    let mut rest = line[end..].trim_start();
    if let Some(r) = rest.strip_prefix('=') {
        rest = r.trim_start();
    }
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in rest.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    args.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        args.push(cur);
    }
    Some((keyword, args))
}

/// Pattern of `ssh_config` in lower case: `*` any text, `?` one character.
fn glob(p: &[char], t: &[char]) -> bool {
    // Iterative matching with a return point for the last `*`.
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

fn is_pattern(s: &str) -> bool {
    s.contains(['*', '?', '!'])
}

/// A pattern in lower case; a negated one with `true`.
type Pattern = (bool, Vec<char>);

/// Which blocks apply to an alias. Blocks with only plain names are found by the name; the others
/// are matched one by one.
struct Matcher {
    /// Name (lower case) -> blocks without patterns that hold it, in order.
    plain: HashMap<String, Vec<usize>>,
    /// Blocks with at least one pattern.
    patterns: Vec<(usize, Vec<Pattern>)>,
}

/// Most character comparisons for matching all the aliases of a file with its patterns. A real file
/// stays far below; one made to keep the program busy is refused.
const MAX_MATCHING: u64 = 2_000_000_000;

impl Matcher {
    fn new(blocks: &[Block]) -> Self {
        let mut m = Self {
            plain: HashMap::new(),
            patterns: Vec::new(),
        };
        for (i, b) in blocks.iter().enumerate() {
            let Some(names) = &b.patterns else {
                continue;
            };
            if names.iter().any(|p| is_pattern(p)) {
                let patterns = names
                    .iter()
                    .map(|p| {
                        let (neg, p) = p.strip_prefix('!').map_or((false, &p[..]), |p| (true, p));
                        (neg, p.to_lowercase().chars().collect())
                    })
                    .collect();
                m.patterns.push((i, patterns));
            } else {
                for name in names {
                    let at = m.plain.entry(name.to_lowercase()).or_default();
                    if at.last() != Some(&i) {
                        at.push(i);
                    }
                }
            }
        }
        m
    }

    /// Upper bound of the comparisons for aliases with `chars` characters in total.
    fn cost(&self, chars: usize) -> u64 {
        let patterns: usize = self
            .patterns
            .iter()
            .flat_map(|(_, p)| p)
            .map(|(_, p)| p.len() + 1)
            .sum();
        (patterns as u64).saturating_mul(chars as u64)
    }

    /// Blocks that apply to the alias (lower case), in the order of the file: a positive pattern
    /// matches and no negated one does.
    fn blocks(&self, alias: &str) -> Vec<usize> {
        let text: Vec<char> = alias.chars().collect();
        let mut out = self.plain.get(alias).cloned().unwrap_or_default();
        out.extend(
            self.patterns
                .iter()
                .filter(|(_, patterns)| {
                    let hit = |neg: bool| patterns.iter().any(|(n, p)| *n == neg && glob(p, &text));
                    hit(false) && !hit(true)
                })
                .map(|(i, _)| *i),
        );
        out.sort_unstable();
        out
    }
}

/// `HostName` with the tokens `%h` (the alias) and `%%`; another token makes the value unusable, and
/// so does a result longer than an address may be (a long alias repeated many times would otherwise
/// take gigabytes of memory).
fn expand_hostname(value: &str, alias: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        // `MAX_NAME` counts characters, of at most 4 bytes each.
        if out.len() > 4 * MAX_NAME {
            return None;
        }
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('h') => out.push_str(alias),
            Some('%') => out.push('%'),
            _ => return None,
        }
    }
    Some(out)
}

/// `[user@]host[:port]` of one `ProxyJump` hop: the host (without brackets of IPv6).
fn jump_target(hop: &str) -> &str {
    let hop = hop.rsplit_once('@').map_or(hop, |(_, h)| h);
    if let Some(rest) = hop.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match hop.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.parse::<u16>().is_ok() => h,
        _ => hop,
    }
}

/// Builds an import package from the text of `ssh_config`.
pub fn package(data: &[u8]) -> Result<Converted, Error> {
    let text = super::decode(data)?;
    let mut blocks = vec![Block {
        patterns: Some(vec!["*".into()]),
        options: Vec::new(),
    }];
    for line in text.lines() {
        let Some((keyword, args)) = split_line(line) else {
            continue;
        };
        match keyword.as_str() {
            "host" => blocks.push(Block {
                patterns: Some(args),
                options: Vec::new(),
            }),
            "match" => blocks.push(Block {
                patterns: None,
                options: Vec::new(),
            }),
            k if KEYWORDS.contains(&k) && !args.is_empty() => {
                let options = &mut blocks
                    .last_mut()
                    .expect("the first block is always there")
                    .options;
                // The first value wins, so the later ones of the same block are not kept.
                if !options.iter().any(|(k, _)| *k == keyword) {
                    options.push((keyword, args));
                }
            }
            _ => {}
        }
    }

    // Aliases in the order of their first appearance, without repetitions (case-insensitive, like
    // the matching).
    let mut aliases = Vec::new();
    let mut seen = HashSet::new();
    let mut skipped = 0usize;
    for b in &blocks[1..] {
        for p in b.patterns.iter().flatten() {
            if is_pattern(p) {
                continue;
            }
            if seen.insert(p.to_lowercase()) {
                aliases.push(p.clone());
            }
        }
    }
    let matcher = Matcher::new(&blocks);
    if aliases.len() > MAX_ITEMS
        || matcher.cost(aliases.iter().map(String::len).sum()) > MAX_MATCHING
    {
        return Err(Error::TooMany);
    }
    // Patterns that are not only `*` count as skipped entries, so the user sees that something in
    // the file was not imported.
    skipped += blocks[1..]
        .iter()
        .filter_map(|b| b.patterns.as_ref())
        .flatten()
        .filter(|p| is_pattern(p) && p.as_str() != "*")
        .count();
    skipped += blocks.iter().filter(|b| b.patterns.is_none()).count();

    let folder_id = stable_id("ssh-config-folder", FOLDER);
    let id_of = |alias: &str| stable_id("ssh-config-host", alias);
    let mut hosts = Vec::new();
    // Alias and host name (lower case) -> identifier, for `ProxyJump`.
    let mut by_name: HashMap<String, crate::Id> = HashMap::new();
    let mut jumps = Vec::new();
    for alias in &aliases {
        let mut values: HashMap<&str, &Vec<String>> = HashMap::new();
        for i in matcher.blocks(&alias.to_lowercase()) {
            for (k, v) in &blocks[i].options {
                values.entry(k.as_str()).or_insert(v);
            }
        }
        let first = |k: &str| values.get(k).and_then(|v| v.first()).map(String::as_str);
        let Some(name) = clean_name(alias) else {
            skipped += 1;
            continue;
        };
        let address = match first("hostname") {
            Some(h) => expand_hostname(h, alias),
            None => Some(alias.clone()),
        };
        let Some(address) = address.as_deref().and_then(clean_name) else {
            skipped += 1;
            continue;
        };
        let id = id_of(alias);
        let mut h = host(id, name, address.clone(), Protocol::Ssh);
        h.folder = Some(folder_id);
        h.fields.port = first("port").and_then(port).filter(|p| *p != 22);
        h.fields.username = first("user")
            .filter(|u| !u.contains('%'))
            .and_then(clean_text);
        h.fields.ssh_key_path = first("identityfile").and_then(clean_key_path);
        let legacy = [
            "kexalgorithms",
            "hostkeyalgorithms",
            "pubkeyacceptedalgorithms",
            "pubkeyacceptedkeytypes",
            "ciphers",
        ]
        .iter()
        .any(|k| first(k).is_some_and(|v| v.starts_with('+')));
        h.fields.ssh_legacy = legacy.then_some(true);
        if let Some(j) = first("proxyjump").filter(|j| !j.eq_ignore_ascii_case("none")) {
            let last = j.rsplit(',').next().unwrap_or(j);
            if last.len() <= 4 * MAX_NAME {
                jumps.push((hosts.len(), jump_target(last).to_lowercase()));
            }
        }
        by_name.entry(alias.to_lowercase()).or_insert(id);
        by_name.entry(address.to_lowercase()).or_insert(id);
        hosts.push(h);
    }
    for (i, target) in jumps {
        match by_name.get(&target) {
            Some(j) if *j != hosts[i].id => hosts[i].fields.jump_host = Some(*j),
            // A bastion outside the file: the host is imported without it.
            _ => {}
        }
    }
    let folders = if hosts.is_empty() {
        Vec::new()
    } else {
        vec![folder(folder_id, FOLDER.into(), None)]
    };
    finish(folders, hosts, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::Parts;

    const SAMPLE: &str = r#"
# Global options apply to every host.
User admin

Host bastion jump
    HostName bastion.example.com
    Port 2222
    IdentityFile ~/.ssh/id_ed25519

Host db-01
    HostName=10.0.5.21
    ProxyJump admin@bastion:2222

Host old-switch
    HostName %h.lan
    KexAlgorithms +diffie-hellman-group1-sha1
    User "net ops"
    IdentityFile id_rsa

Host *.internal !secret.internal
    Port 2200

Host web.internal
    User www

Match host foo
    User nobody

Host *
    IdentityFile ~/.ssh/id_rsa
    Port 22
"#;

    fn by_name<'a>(c: &'a Converted, name: &str) -> &'a crate::Host {
        c.package.hosts.iter().find(|h| h.name == name).unwrap()
    }

    #[test]
    fn resolves_hosts_like_ssh() {
        let c = package(SAMPLE.as_bytes()).unwrap();
        let names: Vec<&str> = c.package.hosts.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(
            names,
            ["bastion", "jump", "db-01", "old-switch", "web.internal"]
        );
        let folder = &c.package.folders[0];
        assert_eq!(folder.name, FOLDER);
        assert_eq!(c.package.root, Some(folder.id));
        assert!(c.package.hosts.iter().all(|h| h.folder == Some(folder.id)));

        let b = by_name(&c, "bastion");
        assert_eq!(b.address, "bastion.example.com");
        assert_eq!(b.fields.port, Some(2222));
        // The global option comes first, so `User` of `Host *` does not override it.
        assert_eq!(b.fields.username.as_deref(), Some("admin"));
        assert_eq!(b.fields.ssh_key_path.as_deref(), Some("~/.ssh/id_ed25519"));

        let db = by_name(&c, "db-01");
        assert_eq!(db.address, "10.0.5.21");
        assert_eq!(db.fields.port, None);
        assert_eq!(db.fields.jump_host, Some(b.id));
        // The first value wins: the default key from `Host *`.
        assert_eq!(db.fields.ssh_key_path.as_deref(), Some("~/.ssh/id_rsa"));

        let sw = by_name(&c, "old-switch");
        assert_eq!(sw.address, "old-switch.lan");
        assert_eq!(sw.fields.ssh_legacy, Some(true));
        assert_eq!(sw.fields.username.as_deref(), Some("admin"));
        // A relative key path is not taken, and the next value is not used either (ssh takes the
        // first one, so the host keeps no key).
        assert_eq!(sw.fields.ssh_key_path, None);

        let web = by_name(&c, "web.internal");
        assert_eq!(web.fields.port, Some(2200));
        assert_eq!(web.fields.username.as_deref(), Some("admin"));

        // Skipped: the pattern `*.internal`, the negated `!secret.internal` and the `Match` block.
        assert_eq!(c.skipped, 3);
        let p = c.package.parts;
        assert!(p.usernames && p.key_paths && p.options);
        assert!(!p.passwords && !p.notes && !p.ssh_keys && !p.trusted_keys);
    }

    #[test]
    fn identifiers_follow_the_alias() {
        let a = package(SAMPLE.as_bytes()).unwrap();
        let changed = SAMPLE.replace("10.0.5.21", "10.0.5.22");
        let b = package(changed.as_bytes()).unwrap();
        assert_eq!(by_name(&a, "db-01").id, by_name(&b, "db-01").id);
        assert_eq!(a.package.folders, b.package.folders);
        assert_ne!(by_name(&a, "bastion").id, by_name(&a, "jump").id);
    }

    #[test]
    fn bastion_outside_the_file_and_self_jump_are_dropped() {
        let c = package(
            b"Host a\n HostName a.example\n ProxyJump other.example\nHost b\n ProxyJump b\n",
        )
        .unwrap();
        assert_eq!(by_name(&c, "a").fields.jump_host, None);
        assert_eq!(by_name(&c, "b").fields.jump_host, None);
        // `ProxyJump` by the host name of another host and a chain (the last hop counts).
        let c = package(
            b"Host gw\n HostName gw.example\nHost x\n ProxyJump first.example,u@gw.example:22\n",
        )
        .unwrap();
        assert_eq!(
            by_name(&c, "x").fields.jump_host,
            Some(by_name(&c, "gw").id)
        );
    }

    #[test]
    fn helpers() {
        let glob = |p: &str, t: &str| {
            let lower = |s: &str| s.to_lowercase().chars().collect::<Vec<_>>();
            super::glob(&lower(p), &lower(t))
        };
        assert!(glob("*.internal", "web.INTERNAL"));
        assert!(glob("db-??", "db-01"));
        assert!(!glob("db-??", "db-1"));
        assert!(glob("*", ""));
        assert!(glob("a*b*c", "aXXbYYc"));
        assert!(!glob("a*b*c", "aXXbYY"));
        assert_eq!(
            split_line("  IdentityFile \"C:/My Keys/id\"  # no comment support here"),
            Some((
                "identityfile".into(),
                vec![
                    "C:/My Keys/id".into(),
                    "#".into(),
                    "no".into(),
                    "comment".into(),
                    "support".into(),
                    "here".into()
                ]
            ))
        );
        assert_eq!(
            split_line("Port=22"),
            Some(("port".into(), vec!["22".into()]))
        );
        assert_eq!(split_line("# comment"), None);
        assert_eq!(jump_target("user@[fe80::1]:22"), "fe80::1");
        assert_eq!(jump_target("host:2222"), "host");
        assert_eq!(jump_target("fe80::1"), "fe80::1");
        assert_eq!(expand_hostname("%h.lan", "sw"), Some("sw.lan".into()));
        assert_eq!(expand_hostname("%d.lan", "sw"), None);
    }

    #[test]
    fn empty_and_pattern_only_files_have_no_hosts() {
        assert_eq!(package(b"").err(), Some(Error::NoHosts));
        assert_eq!(package(b"Host *\n User a\n").err(), Some(Error::NoHosts));
        let c = package(b"Host a\n").unwrap();
        // The options are always there: the missing port means the default one.
        assert_eq!(
            c.package.parts,
            Parts {
                options: true,
                ..Parts::default()
            }
        );
    }

    #[test]
    fn a_long_host_name_from_tokens_is_refused_without_building_it() {
        let alias = "a".repeat(1000);
        // 200 000 tokens would give 200 MB.
        let text = format!("Host {alias}\nHostName {}\n", "%h".repeat(200_000));
        assert_eq!(package(text.as_bytes()).err(), Some(Error::NoHosts));
        assert_eq!(expand_hostname("%h.%%x", "web").as_deref(), Some("web.%x"));
        assert_eq!(expand_hostname(&"%h".repeat(6), &alias), None);
    }

    #[test]
    fn files_made_to_keep_the_program_busy_are_refused() {
        let hosts = |n: usize| (0..n).map(|i| format!("Host h{i}\n")).collect::<String>();
        assert_eq!(
            package(hosts(MAX_ITEMS + 1).as_bytes()).err(),
            Some(Error::TooMany)
        );
        // Ordinary blocks are found by name, so a list at the limit is quick.
        let c = package(hosts(MAX_ITEMS - 1).as_bytes()).unwrap();
        assert_eq!(c.package.hosts.len(), MAX_ITEMS - 1);
        let mut text = hosts(MAX_ITEMS - 1);
        for i in 0..MAX_ITEMS {
            text.push_str(&format!("Host *a*b*c{i}\n"));
        }
        assert_eq!(package(text.as_bytes()).err(), Some(Error::TooMany));
    }

    #[test]
    fn plain_and_pattern_blocks_apply_in_the_order_of_the_file() {
        let c = package(
            b"Host WEB web\nUser first\nUser again\nHost w* !web2\nUser second\nPort 2222\nHost web2 web\nPort 1\n",
        )
        .unwrap();
        let of = |name: &str| {
            let h = c.package.hosts.iter().find(|h| h.name == name).unwrap();
            (h.fields.username.clone(), h.fields.port)
        };
        assert_eq!(of("WEB"), (Some("first".into()), Some(2222)));
        assert_eq!(of("web2"), (None, Some(1)));
    }
}
