//! List of hosts in a CSV file as an import package.
//!
//! The file has a header row and the columns `name`, `address`, `protocol` and optionally `folder`
//! (a path of folders separated with a slash, e.g. `Servers/Databases`); the Polish column names
//! written by versions up to 0.1.x (`nazwa`, `adres`, `protokol`, `katalog`) are read as well. The separator is a comma, a semicolon or a tab (recognised from the header),
//! fields may be in quotes. Such a list carries no passwords or options: the package has only
//! names, addresses, the protocol and the folder structure.
//!
//! The identifiers are computed from the host address and from the folder path, so importing a
//! refreshed list again updates the same hosts instead of duplicating them, also when the list was
//! made with another tool that computes the identifiers the same way.

use std::collections::{BTreeMap, HashSet};

use sha2::{Digest, Sha256};

use crate::transfer::{self, Package, Parts};
use crate::{Fields, Folder, Host, Id, Protocol};

/// Largest CSV text accepted (in bytes).
pub const MAX_CSV: usize = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("{}", lang::tr!("the file is too large", "plik jest za duży"))]
    TooLarge,
    #[error("{}", lang::tr!("the file is not UTF-8 text (save it as UTF-8)", "plik nie jest tekstem w kodowaniu UTF-8 (zapisz go jako UTF-8)"))]
    NotText,
    #[error("{}", lang::tr!("the file is empty or has no header row", "plik jest pusty albo nie ma wiersza nagłówka"))]
    Empty,
    #[error("{}", lang::tr!("column {0} is missing in the header (required: name, address, protocol; optional: folder)", "brak kolumny {0} w nagłówku (wymagane: name, address, protocol; opcjonalnie: folder)", .0))]
    MissingColumn(&'static str),
    #[error("{}", lang::tr!("row {row}: {reason}", "wiersz {row}: {reason}"))]
    Row { row: usize, reason: &'static str },
    #[error("{}", lang::tr!("the file contains no hosts", "plik nie zawiera żadnego hosta"))]
    NoHosts,
    #[error("{}", lang::tr!("the file contains too many hosts and folders", "plik zawiera za dużo hostów i katalogów"))]
    TooMany,
}

/// Fixed identifier from a kind and a key (case-insensitive).
pub(crate) fn stable_id(kind: &str, key: &str) -> Id {
    let digest = Sha256::digest(format!("mrm-import:{kind}:{}", key.to_lowercase()).as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    // Version and variant bits as in a UUID, so that the value is a valid identifier.
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    Id::from_bytes(b)
}

/// Identifier of a host from the list: it depends only on the address.
pub fn host_id(address: &str) -> Id {
    stable_id("host", address)
}

/// Identifier of a folder from the list: it depends on the full path of names.
pub fn folder_id(path: &[String]) -> Id {
    stable_id("folder", &path.join("/"))
}

/// Separator from the header row: the one of semicolon, comma and tab that occurs most often
/// outside quotes.
fn delimiter(header: &str) -> char {
    let mut counts = [(',', 0usize), (';', 0), ('\t', 0)];
    let mut quoted = false;
    for c in header.chars() {
        if c == '"' {
            quoted = !quoted;
        } else if !quoted {
            for (d, n) in &mut counts {
                if c == *d {
                    *n += 1;
                }
            }
        }
    }
    counts
        .iter()
        .rev()
        .max_by_key(|(_, n)| *n)
        .map(|(d, _)| *d)
        .unwrap_or(',')
}

/// Most records `records` returns: the header, `MAX_ITEMS` hosts and one more, so that a longer
/// file ends with `Error::TooMany` without collecting all of it.
const MAX_RECORDS: usize = transfer::MAX_ITEMS + 2;

/// Adds a record unless all its fields are blank (an empty line, a line of separators).
fn push_record(out: &mut Vec<(usize, Vec<String>)>, start: usize, fields: Vec<String>) {
    if fields.iter().any(|v| !v.trim().is_empty()) {
        out.push((start, fields));
    }
}

/// Splits the text into records and fields, skipping blank records and stopping after
/// `MAX_RECORDS`. A field in quotes may contain the separator, a line end and a doubled quote. Also
/// returns the number of the file line in which the record starts.
fn records(text: &str, delim: char) -> Result<Vec<(usize, Vec<String>)>, Error> {
    let mut out = Vec::new();
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut line = 1usize;
    let mut start = 1usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => quoted = false,
                '\n' => {
                    line += 1;
                    field.push(c);
                }
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => quoted = true,
            // Line end: LF, CRLF or CR alone (old exports from a Mac).
            '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                fields.push(std::mem::take(&mut field));
                push_record(&mut out, start, std::mem::take(&mut fields));
                if out.len() >= MAX_RECORDS {
                    return Ok(out);
                }
                line += 1;
                start = line;
            }
            c if c == delim => fields.push(std::mem::take(&mut field)),
            _ => field.push(c),
        }
    }
    if quoted {
        return Err(Error::Row {
            row: start,
            reason: lang::pick("unclosed quotation mark", "niezamknięty cudzysłów"),
        });
    }
    if !field.is_empty() || !fields.is_empty() {
        fields.push(field);
        push_record(&mut out, start, fields);
    }
    Ok(out)
}

/// Column name without case and Polish letters: `Protokół` is `protokol`.
fn column(name: &str) -> String {
    name.trim()
        .to_lowercase()
        .replace('ó', "o")
        .replace('ł', "l")
}

fn find(header: &[String], names: &[&str]) -> Option<usize> {
    header
        .iter()
        .position(|h| names.contains(&column(h).as_str()))
}

fn lower_path(path: &[String]) -> Vec<String> {
    path.iter().map(|p| p.to_lowercase()).collect()
}

// The message about the depth gives the bound directly (`Error::Row` carries a fixed text).
const _: () = assert!(transfer::MAX_DEPTH == 32);

/// Adds to the map the folders of a path that are not in it yet. It checks the prefixes from the
/// longest, so a path known in full costs one lookup, and every new folder is built once (without
/// copying all the prefixes for every row).
fn add_folders(folders: &mut BTreeMap<Vec<String>, (Vec<String>, Id)>, path: &[String]) {
    let lower = lower_path(path);
    let known = (1..=lower.len())
        .rev()
        .find(|&d| folders.contains_key(&lower[..d]))
        .unwrap_or(0);
    for depth in known + 1..=path.len() {
        let spelled = path[..depth].to_vec();
        let id = folder_id(&spelled);
        folders.insert(lower[..depth].to_vec(), (spelled, id));
    }
}

/// Builds an import package from CSV text.
pub fn package_from_csv(text: &str) -> Result<Package, Error> {
    if text.len() > MAX_CSV {
        return Err(Error::TooLarge);
    }
    let text = text.trim_start_matches('\u{feff}');
    // A null character means a binary file or UTF-16 read as bytes.
    if text.contains('\0') {
        return Err(Error::NotText);
    }
    let header_line = text
        .split(['\r', '\n'])
        .find(|l| !l.trim().is_empty())
        .ok_or(Error::Empty)?;
    let delim = delimiter(header_line);
    let mut rows = records(text, delim)?.into_iter();
    let (_, header) = rows.next().ok_or(Error::Empty)?;
    let name_col = find(&header, &["nazwa", "name"]).ok_or(Error::MissingColumn("name"))?;
    let addr_col =
        find(&header, &["adres", "address", "host"]).ok_or(Error::MissingColumn("address"))?;
    let proto_col =
        find(&header, &["protokol", "protocol"]).ok_or(Error::MissingColumn("protocol"))?;
    let folder_col = find(&header, &["katalog", "folder"]);

    // Folder path -> identifier; BTreeMap gives a fixed order (parent before child). The key is the
    // path in lower case (consistent with the identifier, which is case-insensitive); the value is
    // the spelling from the first occurrence and the identifier.
    let mut folders: BTreeMap<Vec<String>, (Vec<String>, Id)> = BTreeMap::new();
    let mut hosts = Vec::new();
    let mut seen = HashSet::new();
    for (row, fields) in rows {
        let get = |i: usize| fields.get(i).map(|v| v.trim()).unwrap_or("");
        let fail = |reason| Error::Row { row, reason };
        let name = get(name_col);
        let address = get(addr_col);
        if name.is_empty() {
            return Err(fail(lang::pick("the name is missing", "brak nazwy")));
        }
        if address.is_empty() {
            return Err(fail(lang::pick("the address is missing", "brak adresu")));
        }
        let protocol = match get(proto_col).to_lowercase().as_str() {
            "ssh" => Protocol::Ssh,
            "rdp" => Protocol::Rdp,
            "ftp" => Protocol::Ftp,
            "vnc" => Protocol::Vnc,
            _ => {
                return Err(fail(lang::pick(
                    "the protocol must be ssh, rdp, ftp or vnc",
                    "protokół musi być ssh, rdp, ftp albo vnc",
                )));
            }
        };
        if !seen.insert(address.to_lowercase()) {
            return Err(fail(lang::pick(
                "the address repeats an earlier row",
                "adres powtarza się we wcześniejszym wierszu",
            )));
        }
        let path: Vec<String> = folder_col
            .map(get)
            .unwrap_or("")
            .split('/')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
            .collect();
        // The limits are checked at the row, before the folders are created: a deep path or a huge
        // list must not take memory before `transfer::check` rejects the package.
        if path.len() > transfer::MAX_DEPTH {
            return Err(fail(lang::pick(
                "the folder path has too many levels (32 at most)",
                "ścieżka katalogu ma za dużo poziomów (najwyżej 32)",
            )));
        }
        add_folders(&mut folders, &path);
        if folders.len() + hosts.len() >= transfer::MAX_ITEMS {
            return Err(Error::TooMany);
        }
        hosts.push(Host {
            id: host_id(address),
            name: name.to_owned(),
            address: address.to_owned(),
            protocol,
            folder: folders.get(&lower_path(&path)).map(|(_, id)| *id),
            favorite: false,
            notes: String::new(),
            fields: Fields::default(),
            position: None,
            forwards: Vec::new(),
            unknown: Default::default(),
        });
    }
    if hosts.is_empty() {
        return Err(Error::NoHosts);
    }
    // A single top-level folder becomes the root folder of the package: if the recipient moved it
    // to another place in the tree, another import will not move it back.
    let mut tops = folders.keys().filter(|k| k.len() == 1);
    let root = match (tops.next(), tops.next()) {
        (Some(only), None) => folders.get(only).map(|(_, id)| *id),
        _ => None,
    };
    let pkg = Package {
        format: transfer::FORMAT,
        parts: Parts::default(),
        root,
        overlay: true,
        folders: folders
            .iter()
            .map(|(key, (path, id))| Folder {
                id: *id,
                name: path.last().expect("non-empty path").clone(),
                parent: (key.len() > 1).then(|| folders[&key[..key.len() - 1]].1),
                fields: Fields::default(),
                position: None,
                unknown: Default::default(),
            })
            .collect(),
        hosts,
        trusted_keys: Vec::new(),
    };
    Ok(pkg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Document;
    use crate::transfer::{Existing, check, import};

    const SAMPLE: &str = "name,address,protocol,folder\n\
        SRV-DC01,srv-dc01.example.com,rdp,Servers/Controllers\n\
        SRV-SQL01,srv-sql01.example.com,RDP,Servers/Databases/Production\n\
        jump,jump.example.com,ssh,Servers\n\
        loose,10.0.0.9,ssh,\n";

    fn folder<'a>(p: &'a Package, name: &str) -> &'a Folder {
        p.folders.iter().find(|f| f.name == name).unwrap()
    }

    fn host<'a>(p: &'a Package, name: &str) -> &'a Host {
        p.hosts.iter().find(|h| h.name == name).unwrap()
    }

    #[test]
    fn builds_hosts_and_folder_tree() {
        let p = package_from_csv(SAMPLE).unwrap();
        assert_eq!(check(&p), Ok(()));
        assert_eq!(p.parts, Parts::default());
        assert_eq!(p.hosts.len(), 4);
        let names: Vec<&str> = p.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Servers", "Controllers", "Databases", "Production"]);
        let servers = folder(&p, "Servers");
        assert_eq!(servers.parent, None);
        assert_eq!(folder(&p, "Databases").parent, Some(servers.id));
        assert_eq!(
            folder(&p, "Production").parent,
            Some(folder(&p, "Databases").id)
        );
        assert_eq!(folder(&p, "Controllers").parent, Some(servers.id));
        let dc = host(&p, "SRV-DC01");
        assert_eq!(dc.address, "srv-dc01.example.com");
        assert_eq!(dc.protocol, Protocol::Rdp);
        assert_eq!(dc.folder, Some(folder(&p, "Controllers").id));
        assert_eq!(host(&p, "SRV-SQL01").protocol, Protocol::Rdp);
        assert_eq!(host(&p, "jump").folder, Some(servers.id));
        assert_eq!(host(&p, "loose").folder, None);
        // A single top-level folder is the root folder of the package.
        assert_eq!(p.root, Some(servers.id));
        // Two top-level folders: no root folder.
        let two = package_from_csv(
            "name,address,protocol,folder\na,a.example,ssh,A\nb,b.example,ssh,B\n",
        )
        .unwrap();
        assert_eq!(two.root, None);
    }

    #[test]
    fn identifiers_are_stable_and_match_the_documented_scheme() {
        // Values computed independently (SHA-256 of "mrm-import:host:<address>" and
        // "mrm-import:folder:<path>", in lower case): the tool that made the first import files
        // computes them the same way, so a change of the scheme would duplicate hosts for the
        // users.
        assert_eq!(
            host_id("srv-01.example.com").to_string(),
            "64d3ae63-7615-8291-bd21-9f38ccba09e1"
        );
        assert_eq!(
            folder_id(&["Servers".into(), "Databases".into()]).to_string(),
            "29af0fc7-3143-8c04-a1ca-d52fc3720179"
        );
        // The case of the address and of the path does not change the identifier.
        assert_eq!(host_id("SRV-01.Example.COM"), host_id("srv-01.example.com"));
        assert_eq!(
            folder_id(&["SERVERS".into(), "databases".into()]),
            folder_id(&["Servers".into(), "Databases".into()])
        );
        // The same file gives the same identifiers, and the order of the rows does not matter.
        let a = package_from_csv(SAMPLE).unwrap();
        let reordered = "name,address,protocol,folder\n\
            loose,10.0.0.9,ssh,\n\
            SRV-DC01,srv-dc01.example.com,rdp,Servers/Controllers\n\
            jump,jump.example.com,ssh,Servers\n\
            SRV-SQL01,srv-sql01.example.com,RDP,Servers/Databases/Production\n";
        let b = package_from_csv(reordered).unwrap();
        assert_eq!(host(&a, "jump").id, host(&b, "jump").id);
        assert_eq!(a.folders, b.folders);
    }

    #[test]
    fn reimport_of_refreshed_list_updates_instead_of_duplicating() {
        let mut doc = Document::default();
        let first = package_from_csv(SAMPLE).unwrap();
        let r = import(&mut doc, &first, Parts::default(), Existing::Skip).unwrap();
        assert_eq!((r.hosts_added, r.folders_added), (4, 4));
        // The user set a login on the host and moved the root folder under their own folder.
        let dc = host(&first, "SRV-DC01").id;
        doc.tree
            .hosts
            .iter_mut()
            .find(|h| h.id == dc)
            .unwrap()
            .fields
            .username = Some("admin".into());
        let mine = doc.tree.add_folder("Mine", None).unwrap();
        doc.tree
            .move_folder(first.root.unwrap(), Some(mine))
            .unwrap();
        // A refreshed list: a new host, a changed name of one, one moved.
        let refreshed = "name;address;protocol;folder\r\n\
            DC-01;srv-dc01.example.com;rdp;Servers/Controllers\r\n\
            SRV-SQL01;srv-sql01.example.com;rdp;Servers/Databases\r\n\
            jump;jump.example.com;ssh;Servers\r\n\
            loose;10.0.0.9;ssh;\r\n\
            new;new.example.com;rdp;Servers/Controllers\r\n";
        let second = package_from_csv(refreshed).unwrap();
        let r = import(&mut doc, &second, Parts::default(), Existing::Update).unwrap();
        assert_eq!(r.hosts_added, 1);
        assert_eq!(r.hosts_updated, 2);
        assert_eq!(doc.tree.hosts.len(), 5);
        let h = doc.tree.host(dc).unwrap();
        assert_eq!(h.name, "DC-01");
        assert_eq!(h.fields.username.as_deref(), Some("admin"));
        // The root folder stayed where the user moved it.
        assert_eq!(
            doc.tree.folder(first.root.unwrap()).unwrap().parent,
            Some(mine)
        );
    }

    #[test]
    fn accepts_semicolons_tabs_quotes_bom_and_header_variants() {
        let semi = "\u{feff}Nazwa;Adres;Protokół;Katalog\r\n\"Serwer; główny\";srv.example.com;SSH;\"Dział \"\"A\"\"/Bazy\"\r\n";
        let p = package_from_csv(semi).unwrap();
        assert_eq!(p.hosts[0].name, "Serwer; główny");
        assert_eq!(p.hosts[0].protocol, Protocol::Ssh);
        let names: Vec<&str> = p.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Dział \"A\"", "Bazy"]);
        let tabs = "name\taddress\tprotocol\tfolder\nweb\tweb.example.com\tssh\t A / B \n";
        let p = package_from_csv(tabs).unwrap();
        assert_eq!(p.hosts[0].address, "web.example.com");
        let names: Vec<&str> = p.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["A", "B"]);
        // No folder column, a different order of columns, an extra column, empty rows, no line end
        // at the end.
        let loose =
            "address,note,protocol,name\n\n10.0.0.1,anything,rdp,pc\n ,, , \n10.0.0.2,,ssh,srv";
        let p = package_from_csv(loose).unwrap();
        assert_eq!(p.hosts.len(), 2);
        assert!(p.folders.is_empty());
        assert_eq!(p.root, None);
        assert_eq!(host(&p, "srv").address, "10.0.0.2");
    }

    #[test]
    fn reports_problems_with_row_numbers() {
        let err = |text: &str| package_from_csv(text).err().unwrap();
        assert_eq!(err(""), Error::Empty);
        assert_eq!(err("\n \n"), Error::Empty);
        assert_eq!(err("name,address,protocol\n"), Error::NoHosts);
        assert_eq!(err("name,address\na,b\n"), Error::MissingColumn("protocol"));
        assert_eq!(
            err("address,protocol\nb,ssh\n"),
            Error::MissingColumn("name")
        );
        assert_eq!(
            err("name,protocol\nb,ssh\n"),
            Error::MissingColumn("address")
        );
        assert_eq!(
            err("name,address,protocol\na,a.example,ssh\n,b.example,ssh\n"),
            Error::Row {
                row: 3,
                reason: "the name is missing"
            }
        );
        assert_eq!(
            err("name,address,protocol\na,,ssh\n"),
            Error::Row {
                row: 2,
                reason: "the address is missing"
            }
        );
        assert_eq!(
            err("name,address,protocol\na,a.example,telnet\n"),
            Error::Row {
                row: 2,
                reason: "the protocol must be ssh, rdp, ftp or vnc"
            }
        );
        assert_eq!(
            err("name,address,protocol\na,a.example,ssh\n\nb,A.EXAMPLE,rdp\n"),
            Error::Row {
                row: 4,
                reason: "the address repeats an earlier row"
            }
        );
        assert_eq!(
            err("name,address,protocol\n\"a,a.example,ssh\n"),
            Error::Row {
                row: 2,
                reason: "unclosed quotation mark"
            }
        );
        assert_eq!(err("n\0a\0z\0w\0a\0"), Error::NotText);
        assert_eq!(err(&"x".repeat(MAX_CSV + 1)), Error::TooLarge);
        // A row in quotes spread over two file lines: the number of the next one is right.
        assert_eq!(
            err("name,address,protocol\n\"a\nb\",a.example,ssh\nc,,ssh\n"),
            Error::Row {
                row: 4,
                reason: "the address is missing"
            }
        );
    }

    #[test]
    fn names_with_control_characters_fail_the_import_check() {
        // A control character in a name passes through CSV (a field in quotes), but not through the
        // package check that the import performs.
        let p = package_from_csv("name,address,protocol\n\"a\nb\",a.example,ssh\n").unwrap();
        assert_eq!(check(&p), Err(transfer::Error::BadName));
    }

    #[test]
    fn folders_differing_only_in_case_are_one_folder() {
        let p = package_from_csv(
            "name,address,protocol,folder\na,a.example,ssh,Servers\nb,b.example,ssh,servers\n",
        )
        .unwrap();
        assert_eq!(check(&p), Ok(()));
        assert_eq!(p.folders.len(), 1);
        assert_eq!(p.folders[0].name, "Servers");
        assert_eq!(host(&p, "a").folder, host(&p, "b").folder);
    }

    #[test]
    fn accepts_lone_cr_line_endings() {
        let p =
            package_from_csv("name;address;protocol\ra;a.example;ssh\rb;b.example;rdp\r").unwrap();
        assert_eq!(p.hosts.len(), 2);
        let err = package_from_csv("name,address,protocol\ra,a.example,ssh\rb,,ssh\r").err();
        assert_eq!(
            err,
            Some(Error::Row {
                row: 3,
                reason: "the address is missing"
            })
        );
    }

    #[test]
    fn deep_folder_path_is_rejected_before_building_folders() {
        let at_limit = vec!["a"; transfer::MAX_DEPTH].join("/");
        let p = package_from_csv(&format!(
            "name,address,protocol,folder\nx,x.example,ssh,{at_limit}\n"
        ))
        .unwrap();
        assert_eq!(p.folders.len(), transfer::MAX_DEPTH);
        assert_eq!(check(&p), Ok(()));
        // A path with tens of thousands of levels ends with an error right away, instead of
        // building quadratically many prefixes.
        let deep = vec!["a"; 50_000].join("/");
        let err = package_from_csv(&format!(
            "name,address,protocol,folder\nx,x.example,ssh,{deep}\n"
        ))
        .err();
        assert_eq!(
            err,
            Some(Error::Row {
                row: 2,
                reason: "the folder path has too many levels (32 at most)"
            })
        );
    }

    #[test]
    fn blank_records_are_skipped_and_reading_stops_after_the_limit() {
        let text = format!(
            "name,address,protocol\n{}x,x.example,ssh\n,,\n",
            "\n,,\n".repeat(1000)
        );
        let r = records(&text, ',').unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[1].0, 2002);
        let mut text = String::from("name,address,protocol\n");
        for i in 0..transfer::MAX_ITEMS + 10 {
            text.push_str(&format!("h{i},h{i}.example,ssh\n"));
        }
        assert_eq!(records(&text, ',').unwrap().len(), MAX_RECORDS);
        assert_eq!(package_from_csv(&text).err(), Some(Error::TooMany));
    }

    #[test]
    fn too_many_items_stop_the_parse() {
        let mut text = String::from("name,address,protocol,folder\n");
        for i in 0..transfer::MAX_ITEMS {
            text.push_str(&format!("h{i},h{i}.example,ssh,k{i}\n"));
        }
        assert_eq!(package_from_csv(&text).err(), Some(Error::TooMany));
        // At the bound: hosts and folders together fit in the import limit.
        let mut text = String::from("name,address,protocol,folder\n");
        for i in 0..transfer::MAX_ITEMS / 2 {
            text.push_str(&format!("h{i},h{i}.example,ssh,k{i}\n"));
        }
        let p = package_from_csv(&text).unwrap();
        assert_eq!(p.folders.len() + p.hosts.len(), transfer::MAX_ITEMS);
        assert_eq!(check(&p), Ok(()));
    }

    #[test]
    fn shared_prefixes_keep_first_spelling_and_parents() {
        let p = package_from_csv(
            "name,address,protocol,folder\n\
             a,a.example,ssh,Servers/Databases/Prod\n\
             b,b.example,ssh,SERVERS/databases/Test\n\
             c,c.example,ssh,servers\n",
        )
        .unwrap();
        let names: Vec<&str> = p.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Servers", "Databases", "Prod", "Test"]);
        assert_eq!(folder(&p, "Test").parent, Some(folder(&p, "Databases").id));
        assert_eq!(host(&p, "c").folder, Some(folder(&p, "Servers").id));
    }
}
