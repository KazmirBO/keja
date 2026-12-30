//! Hosts from an OpenSSH client configuration (`~/.ssh/config`).
//!
//! Every alias of a `Host` line without a pattern character (`*`, `?`, `!`) becomes a host. Its
//! values are resolved the way `ssh` does it: the blocks are read from the top, a block applies when
//! one of its patterns matches the alias and none of its negated patterns does, and the first value
//! obtained for a keyword wins (so `Host *` at the end gives defaults). Options before the first
//! `Host` apply to every host. Names and patterns are compared with the letter case, as in `ssh`.
//! `Match all` is the same as `Host *`; other `Match` blocks are skipped, because their conditions
//! (the user, the command, the network) cannot be evaluated here, and `Include` is skipped, because
//! the program gets only the content of one file; both are counted.
//!
//! Taken: `HostName` (also with `%h`), `Port`, `User`, the first `IdentityFile` (absolute or from
//! the home directory, without tokens), `ProxyJump` (the last hop, when it is another host of the
//! same file; a way that does not come over in full is counted in `Converted::jumps_lost`) and the legacy algorithms (`+` added to `KexAlgorithms`, `HostKeyAlgorithms`,
//! `PubkeyAcceptedAlgorithms` or `Ciphers` turns on the legacy algorithms of the host). The hosts go
//! to one folder, `ssh_config`.

use std::collections::{HashMap, HashSet};

use super::{Converted, Error, clean_key_path, clean_name, clean_text, finish, folder, host, port};
use crate::csv::stable_id;
use crate::transfer::{MAX_ITEMS, MAX_NAME};
use crate::{Host, Protocol};

/// Name of the folder for the imported hosts.
pub const FOLDER: &str = "ssh_config";

/// Keywords the import reads (in lower case, as `ssh` compares them).
const KEYWORDS: &[&str] = &[
    "hostname",
    "port",
    "user",
    "identityfile",
    "proxyjump",
    "proxycommand",
    "kexalgorithms",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "pubkeyacceptedkeytypes",
    "ciphers",
];

struct Block {
    /// `None` for a `Match` block that never applies.
    patterns: Option<Vec<String>>,
    options: Vec<(String, Vec<String>)>,
}

/// Splits a line into the keyword and its arguments: `Keyword value`, `Keyword=value` or
/// `Keyword = value`. The arguments are split like in `ssh`: one in double or single quotes may
/// contain spaces, a backslash takes the next quote, backslash or (outside quotes) space literally,
/// and an argument that starts with `#` outside quotes begins a comment.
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
    let mut quote = None;
    let mut any = false;
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '#' if quote.is_none() && !any => break,
            '\\' if chars.peek().is_some_and(|n| {
                matches!(n, '"' | '\'' | '\\') || (*n == ' ' && quote.is_none())
            }) =>
            {
                cur.extend(chars.next());
                any = true;
            }
            '"' | '\'' if quote.is_none() => {
                quote = Some(c);
                any = true;
            }
            c if quote == Some(c) => quote = None,
            c if c.is_whitespace() && quote.is_none() => {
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

/// Pattern of `ssh_config`: `*` any text, `?` one character.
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

/// A pattern; a negated one with `true`.
type Pattern = (bool, Vec<char>);

/// Which blocks apply to an alias. Blocks with only plain names are found by the name; the others
/// are matched one by one.
struct Matcher {
    /// Name -> blocks without patterns that hold it, in order.
    plain: HashMap<String, Vec<usize>>,
    /// Blocks with at least one pattern.
    patterns: Vec<(usize, Vec<Pattern>)>,
}

/// Most character comparisons for matching all the aliases of a file with its patterns. A real file
/// stays far below; one made to keep the program busy is refused.
const MAX_MATCHING: u64 = 2_000_000_000;
/// What taking the options of a matching block costs, in character comparisons. Without it a file
/// with a long list of `Host *` blocks would pass the check and still take a minute.
const VISIT: u64 = 64;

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
                        (neg, p.chars().collect())
                    })
                    .collect();
                m.patterns.push((i, patterns));
            } else {
                for name in names {
                    let at = m.plain.entry(name.clone()).or_default();
                    if at.last() != Some(&i) {
                        at.push(i);
                    }
                }
            }
        }
        m
    }

    /// Upper bound of the work for `aliases` names with `chars` characters in total.
    fn cost(&self, aliases: usize, chars: usize) -> u64 {
        let patterns: usize = self
            .patterns
            .iter()
            .flat_map(|(_, p)| p)
            .map(|(_, p)| p.len() + 1)
            .sum();
        let visits = (self.patterns.len() as u64).saturating_mul(aliases as u64);
        (patterns as u64)
            .saturating_mul(chars as u64)
            .saturating_add(visits.saturating_mul(VISIT))
    }

    /// Blocks that apply to the alias, in the order of the file: a positive pattern matches and no
    /// negated one does.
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

/// One hop of `ProxyJump`: `[user@]host[:port]`, also as `ssh://...`.
#[derive(Debug, PartialEq, Eq)]
struct Hop<'a> {
    user: Option<&'a str>,
    /// Without the brackets of IPv6.
    host: &'a str,
    port: Option<u16>,
}

impl<'a> Hop<'a> {
    fn new(hop: &'a str) -> Self {
        let hop = hop.trim();
        let hop = match hop.strip_prefix("ssh://") {
            Some(uri) => uri.trim_end_matches('/'),
            None => hop,
        };
        let (user, hop) = match hop.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, hop),
        };
        let (host, port) = if let Some(rest) = hop.strip_prefix('[') {
            let (h, tail) = rest.split_once(']').unwrap_or((rest, ""));
            (h, tail.strip_prefix(':').and_then(port))
        } else {
            match hop.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') && port(p).is_some() => (h, port(p)),
                _ => (hop, None),
            }
        };
        Self { user, host, port }
    }

    /// Whether the hop signs in to `h` the way `h` itself is saved.
    fn fits(&self, h: &Host) -> bool {
        self.port.is_none_or(|p| p == own_port(h))
            && self
                .user
                .is_none_or(|u| h.fields.username.as_deref() == Some(u))
    }
}

fn own_port(h: &Host) -> u16 {
    h.fields.port.unwrap_or(22)
}

/// Hosts of the file by what a `ProxyJump` hop may name (in lower case), as indexes. An alias wins
/// over an address, as in `ssh`, which looks for a `Host` block of the given name first.
#[derive(Default)]
struct Names {
    alias: HashMap<String, usize>,
    address: HashMap<String, usize>,
    address_port: HashMap<(String, u16), usize>,
}

impl Names {
    fn add(&mut self, i: usize, alias: &str, h: &Host) {
        let address = h.address.to_lowercase();
        self.alias.entry(alias.to_lowercase()).or_insert(i);
        self.address_port
            .entry((address.clone(), own_port(h)))
            .or_insert(i);
        self.address.entry(address).or_insert(i);
    }

    fn find(&self, hop: &Hop<'_>) -> Option<usize> {
        let name = hop.host.to_lowercase();
        self.alias
            .get(&name)
            .or_else(|| match hop.port {
                Some(p) => self.address_port.get(&(name, p)),
                None => self.address.get(&name),
            })
            .copied()
    }
}

fn is_none(args: &[String]) -> bool {
    args.first().is_some_and(|a| a.eq_ignore_ascii_case("none"))
}

/// Sets the bastions from the `ProxyJump` values (index of the host, value) and returns how many
/// hosts did not get their way in full.
fn set_jumps(hosts: &mut [Host], names: &Names, jumps: &[(usize, &str)]) -> usize {
    for &(i, jump) in jumps {
        let last = Hop::new(jump.rsplit(',').next().unwrap_or(jump));
        if let Some(b) = names.find(&last).filter(|b| *b != i) {
            hosts[i].fields.jump_host = Some(hosts[b].id);
        }
    }
    jumps
        .iter()
        .filter(|(i, jump)| !complete(hosts, names, *i, jump))
        .count()
}

/// Whether the saved bastions lead to the host `i` the way `jump` says: every hop is in the file,
/// signs in as its host does, and an earlier hop is the bastion of the next one. A jump through the
/// host itself (`ProxyJump` in a block that covers the bastion too) means no bastion.
fn complete(hosts: &[Host], names: &Names, i: usize, jump: &str) -> bool {
    let mut at = i;
    for hop in jump.rsplit(',').map(Hop::new) {
        match names.find(&hop) {
            Some(b) if b == i => return true,
            Some(b) if hosts[at].fields.jump_host == Some(hosts[b].id) && hop.fits(&hosts[b]) => {
                at = b;
            }
            _ => return false,
        }
    }
    true
}

/// Builds an import package from the text of `ssh_config`.
pub fn package(data: &[u8]) -> Result<Converted, Error> {
    let text = super::decode(data)?;
    let mut blocks = vec![Block {
        patterns: Some(vec!["*".into()]),
        options: Vec::new(),
    }];
    let mut includes = 0usize;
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
                patterns: matches!(&args[..], [a] if a.eq_ignore_ascii_case("all"))
                    .then(|| vec!["*".into()]),
                options: Vec::new(),
            }),
            "include" => includes += 1,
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
    // the identifiers).
    let mut aliases = Vec::new();
    let mut seen = HashSet::new();
    // The files an `Include` names are not read, so the user learns that something is missing.
    let mut skipped = includes;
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
        || matcher.cost(aliases.len(), aliases.iter().map(String::len).sum()) > MAX_MATCHING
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
    let mut names = Names::default();
    let mut jumps = Vec::new();
    let mut jumps_lost = 0usize;
    for alias in &aliases {
        let mut values: HashMap<&str, &Vec<String>> = HashMap::new();
        for i in matcher.blocks(alias) {
            for (k, v) in &blocks[i].options {
                // `ProxyJump` and `ProxyCommand` are one choice: the first of them in the file
                // wins (only `ProxyJump none` leaves a later `ProxyCommand` in force).
                let taken = match k.as_str() {
                    "proxyjump" => values.contains_key("proxycommand"),
                    "proxycommand" => values.get("proxyjump").is_some_and(|v| !is_none(v)),
                    _ => false,
                };
                if !taken {
                    values.entry(k.as_str()).or_insert(v);
                }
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
        let mut h = host(id, name, address, Protocol::Ssh);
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
        if let Some(jump) = first("proxyjump").filter(|j| !j.eq_ignore_ascii_case("none")) {
            if jump.len() <= 4 * MAX_NAME {
                jumps.push((hosts.len(), jump));
            } else {
                jumps_lost += 1;
            }
        }
        // The program does not run commands to reach a server.
        if values.get("proxycommand").is_some_and(|v| !is_none(v)) {
            jumps_lost += 1;
        }
        names.add(hosts.len(), alias, &h);
        hosts.push(h);
    }
    jumps_lost += set_jumps(&mut hosts, &names, &jumps);
    if hosts.is_empty() && includes > 0 {
        return Err(Error::OnlyIncludes);
    }
    let folders = if hosts.is_empty() {
        Vec::new()
    } else {
        vec![folder(folder_id, FOLDER.into(), None)]
    };
    let mut c = finish(folders, hosts, skipped)?;
    // The folder is made up here, so it says nothing about where a host belongs.
    c.package.no_structure = true;
    c.jumps_lost = jumps_lost;
    Ok(c)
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
    fn a_comment_after_a_value_makes_no_hosts() {
        let c = package(
            b"Host web # main server
 HostName 10.0.0.1 # office
",
        )
        .unwrap();
        let hosts: Vec<_> = c
            .package
            .hosts
            .iter()
            .map(|h| (&*h.name, &*h.address))
            .collect();
        assert_eq!(hosts, [("web", "10.0.0.1")]);
    }

    #[test]
    fn a_jump_names_an_alias_before_an_address() {
        let c = package(
            b"Host gw-root
 HostName gw.example
 User root
Host gw.example
 User jan
              Host web
 ProxyJump gw.example
",
        )
        .unwrap();
        assert_eq!(
            by_name(&c, "web").fields.jump_host,
            Some(by_name(&c, "gw.example").id)
        );
        // By address the port has to be the one of the hop.
        let c = package(
            b"Host gw
 HostName gw.example
Host gw2
 HostName gw.example
 Port 2222
              Host a
 ProxyJump jan@gw.example:2222
Host b
 ProxyJump gw.example:2200
",
        )
        .unwrap();
        assert_eq!(
            by_name(&c, "a").fields.jump_host,
            Some(by_name(&c, "gw2").id)
        );
        assert_eq!(by_name(&c, "b").fields.jump_host, None);
        // `a` signs in to the bastion as another user than `gw2` does, `b` has no bastion.
        assert_eq!(c.jumps_lost, 2);
    }

    #[test]
    fn a_way_that_does_not_come_over_is_counted() {
        let lost = |hosts: &str| {
            let gateways = "Host gw
 HostName gw.example
Host in
 ProxyJump gw
";
            let c = package(format!("{gateways}{hosts}").as_bytes()).unwrap();
            let jump = by_name(&c, "web").fields.jump_host;
            let name = c.package.hosts.iter().find(|h| Some(h.id) == jump);
            (c.jumps_lost, name.map(|h| h.name.clone()))
        };
        let gw = || Some("gw".to_owned());
        assert_eq!(
            lost(
                "Host web
 ProxyJump gw
"
            ),
            (0, gw())
        );
        assert_eq!(
            lost(
                "Host web
 ProxyJump none
"
            ),
            (0, None)
        );
        assert_eq!(
            lost(
                "Host web
 ProxyJump web
"
            ),
            (0, None)
        );
        assert_eq!(
            lost(
                "Host web
 ProxyJump jan@other.example
"
            ),
            (1, None)
        );
        assert_eq!(
            lost(
                "Host web
 ProxyJump gw:2222
"
            ),
            (1, gw())
        );
        // A chain is whole when the bastion of the file already goes through the earlier hop.
        assert_eq!(
            lost(
                "Host web
 ProxyJump gw,in
"
            ),
            (0, Some("in".into()))
        );
        assert_eq!(
            lost(
                "Host web
 ProxyJump in,gw
"
            ),
            (1, gw())
        );
        // The first of `ProxyJump` and `ProxyCommand` counts, as in `ssh`.
        let command = "ProxyCommand ssh -W %h:%p gw";
        assert_eq!(
            lost(&format!(
                "Host web
 {command}
 ProxyJump gw
"
            )),
            (1, None)
        );
        assert_eq!(
            lost(&format!(
                "Host web
 ProxyJump gw
 {command}
"
            )),
            (0, gw())
        );
        assert_eq!(
            lost(&format!(
                "Host web
 ProxyJump none
 {command}
"
            )),
            (1, None)
        );
        assert_eq!(
            lost(
                "Host web
 ProxyCommand none
 ProxyJump gw
"
            ),
            (0, None)
        );
    }

    #[test]
    fn an_include_is_reported() {
        let c = package(
            b"Include ~/.ssh/config.d/*
Host web
",
        )
        .unwrap();
        assert_eq!((c.package.hosts.len(), c.skipped), (1, 1));
        assert_eq!(
            package(
                b"Include ~/.ssh/config.d/*
"
            )
            .err(),
            Some(Error::OnlyIncludes)
        );
    }

    #[test]
    fn helpers() {
        let glob = |p: &str, t: &str| {
            let chars = |s: &str| s.chars().collect::<Vec<_>>();
            super::glob(&chars(p), &chars(t))
        };
        assert!(glob("*.internal", "web.internal"));
        assert!(!glob("*.internal", "web.INTERNAL"));
        assert!(glob("db-??", "db-01"));
        assert!(!glob("db-??", "db-1"));
        assert!(glob("*", ""));
        assert!(glob("a*b*c", "aXXbYYc"));
        assert!(!glob("a*b*c", "aXXbYY"));
        assert_eq!(
            split_line("  IdentityFile \"C:/My Keys/id\"  # a comment"),
            Some(("identityfile".into(), vec!["C:/My Keys/id".into()]))
        );
        // Checked with `ssh -G` of OpenSSH 9.6.
        let args = |line: &str| split_line(line).unwrap().1;
        assert_eq!(args("Host a#b '#c' # d"), ["a#b", "#c"]);
        assert_eq!(args("User # nobody"), Vec::<String>::new());
        assert_eq!(args("IdentityFile '~/.ssh/my key'"), ["~/.ssh/my key"]);
        assert_eq!(args(r#"User x"y z"'w "q'"#), [r#"xy zw "q"#]);
        assert_eq!(args(r"User CORP\\jan\ k"), [r"CORP\jan k"]);
        assert_eq!(
            args(r"IdentityFile C:\Users\jan\key"),
            [r"C:\Users\jan\key"]
        );
        assert_eq!(
            split_line("Port=22"),
            Some(("port".into(), vec!["22".into()]))
        );
        assert_eq!(split_line("# comment"), None);
        let hop = |user, host, port| Hop { user, host, port };
        assert_eq!(
            Hop::new("user@[fe80::1]:22"),
            hop(Some("user"), "fe80::1", Some(22))
        );
        assert_eq!(Hop::new("host:2222"), hop(None, "host", Some(2222)));
        assert_eq!(Hop::new("fe80::1"), hop(None, "fe80::1", None));
        assert_eq!(
            Hop::new("ssh://jan@gw:2222/"),
            hop(Some("jan"), "gw", Some(2222))
        );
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
        // Short patterns: here the options of the matching blocks take the time.
        let text = hosts(2000) + &"Host *\n User a\n".repeat(MAX_ITEMS);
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
        assert_eq!(of("WEB"), (Some("first".into()), None));
        assert_eq!(of("web2"), (None, Some(1)));
    }

    /// Checked with `ssh -G` of OpenSSH 9.6: names are compared with the letter case, and
    /// `Match all` covers every host.
    #[test]
    fn letter_case_and_match_all_work_like_in_ssh() {
        let c = package(
            b"Host Prod\nUser one\nHost prod\nUser two\nHost db.CORP DB\nMatch host db.CORP\nUser no\nMatch All\nPort 2222\nHost *.corp prod* db\nPort 23\nUser corp\n",
        )
        .unwrap();
        // The first spelling stands for both, because the identifier does not depend on the case.
        assert_eq!(c.package.hosts.len(), 3);
        for (name, user) in [("Prod", Some("one")), ("db.CORP", None), ("DB", None)] {
            let h = by_name(&c, name);
            assert_eq!(h.fields.username.as_deref(), user, "{name}");
            assert_eq!(h.fields.port, Some(2222), "{name}");
        }
        // Only the conditional block and the two patterns were left out.
        assert_eq!(c.skipped, 3);
    }
}
