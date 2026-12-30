//! Parser of the links `ssh://[user@]host[:port]` and
//! `rdp://[user@]host[:port][?user=..&domain=..]`.
//!
//! A link never connects by itself: the application shows it to the user for confirmation.
//!
//! `web_address` checks an http or https address from the terminal before the system browser opens
//! it.

use crate::Protocol;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub protocol: Protocol,
    pub host: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub domain: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LinkError {
    #[error("{}", lang::tr!("unsupported scheme (expected ssh:// or rdp://)", "nieobsługiwany schemat (oczekiwano ssh:// albo rdp://)"))]
    Scheme,
    #[error("{}", lang::tr!("the host name is missing", "brak nazwy hosta"))]
    NoHost,
    #[error("{}", lang::tr!("invalid port", "nieprawidłowy port"))]
    Port,
    #[error("{}", lang::tr!("invalid IPv6 address", "nieprawidłowy adres IPv6"))]
    Ipv6,
    #[error("{}", lang::tr!("the link contains characters that are not allowed", "link zawiera niedozwolone znaki"))]
    Chars,
    #[error("{}", lang::tr!("only http:// and https:// addresses open in the browser", "w przeglądarce otwierają się tylko adresy http:// i https://"))]
    WebScheme,
}

fn percent_decode(s: &str) -> Result<String, LinkError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3).ok_or(LinkError::Chars)?;
            // `from_str_radix` also accepts a leading '+', and RFC 3986 allows only hexadecimal
            // digits.
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(LinkError::Chars);
            }
            out.push(u8::from_str_radix(hex, 16).map_err(|_| LinkError::Chars)?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| LinkError::Chars)
}

/// Invisible Unicode format characters (category Cf): text direction, zero-width characters, the
/// soft hyphen, BOM. With them an address in a confirmation window or a hint would read differently
/// from the one that opens.
pub(crate) fn is_format_char(c: char) -> bool {
    is_direction_char(c)
        || matches!(c, '\u{00AD}' | '\u{200B}'..='\u{200D}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}')
}

/// The format characters that change the direction of the text. Unlike the zero-width joiner, which
/// belongs to some emoji and scripts, they have no place in a name.
pub(crate) fn is_direction_char(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn valid_text(s: &str) -> bool {
    !s.chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_format_char(c))
}

pub fn parse_link(input: &str) -> Result<Link, LinkError> {
    let input = input.trim();
    let (protocol, rest) = if let Some(r) = strip_scheme(input, "ssh://") {
        (Protocol::Ssh, r)
    } else if let Some(r) = strip_scheme(input, "rdp://") {
        (Protocol::Rdp, r)
    } else {
        return Err(LinkError::Scheme);
    };
    if input.chars().any(|c| c.is_control()) {
        return Err(LinkError::Chars);
    }
    // The fragment (`#...`) is not part of the address.
    let rest = rest.split('#').next().unwrap_or("");
    let (authority_path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let authority = authority_path.split('/').next().unwrap_or("");
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    // Passwords in a link are ignored on purpose: we take only the user name.
    let mut username = userinfo
        .map(|u| u.split(':').next().unwrap_or(""))
        .filter(|u| !u.is_empty())
        .map(percent_decode)
        .transpose()?;

    let bracketed = hostport.starts_with('[');
    let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
        let (h, after) = r.split_once(']').ok_or(LinkError::Ipv6)?;
        if h.is_empty()
            || !h
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return Err(LinkError::Ipv6);
        }
        // After the bracket there may be only `:port` or nothing.
        let port = match after {
            "" => None,
            a => Some(a.strip_prefix(':').ok_or(LinkError::Ipv6)?),
        };
        (h.to_owned(), port)
    } else {
        match hostport.rsplit_once(':') {
            // A second colon means an IPv6 address without brackets (e.g. `fe80::1`), which cannot
            // be told apart from a port unambiguously.
            Some((h, _)) if h.contains(':') => return Err(LinkError::Ipv6),
            Some((h, p)) => (h.to_owned(), Some(p)),
            None => (hostport.to_owned(), None),
        }
    };
    let host = percent_decode(&host)?;
    if host.is_empty() {
        return Err(LinkError::NoHost);
    }
    // A host starting with '-' would look like an option to command line tools. After decoding, the
    // characters of the address structure (`%3A`, `%3F` etc.) stay forbidden too; a colon is
    // allowed only in an IPv6 address in brackets.
    if !valid_text(&host)
        || host.starts_with('-')
        || host.contains(['/', '\\', '@', '?', '#', '[', ']'])
        || (!bracketed && host.contains(':'))
    {
        return Err(LinkError::Chars);
    }
    let port = match port {
        None | Some("") => None,
        Some(p) => {
            // `parse` also accepts a leading '+', so we require ASCII digits only.
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(LinkError::Port);
            }
            let n: u16 = p.parse().map_err(|_| LinkError::Port)?;
            if n == 0 {
                return Err(LinkError::Port);
            }
            Some(n)
        }
    };

    let mut domain = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = percent_decode(v)?;
        match k {
            "user" | "username" if !v.is_empty() => username = Some(v),
            "domain" if !v.is_empty() => domain = Some(v),
            _ => {}
        }
    }
    // The same rule as for the host: a value starting with '-' would look like an option.
    let bad = |v: &str| !valid_text(v) || v.starts_with('-');
    if username.as_deref().is_some_and(bad) || domain.as_deref().is_some_and(bad) {
        return Err(LinkError::Chars);
    }
    Ok(Link {
        protocol,
        host,
        port,
        username,
        domain,
    })
}

fn strip_scheme<'a>(s: &'a str, scheme: &str) -> Option<&'a str> {
    s.get(..scheme.len())
        .filter(|p| p.eq_ignore_ascii_case(scheme))
        .map(|_| &s[scheme.len()..])
}

/// Longest web address that the program passes to the browser (in bytes).
pub const MAX_WEB_ADDRESS: usize = 8192;

/// Checks an address from the terminal output before it goes to the system browser and returns it in
/// the normalized form (characters outside the URL syntax percent-encoded), which is what the
/// browser gets. Only `http` and `https` with a host name are accepted. Whitespace and control
/// characters (also the invisible ones that change the direction of text) are refused instead of being dropped, because the URL parser silently removes tabs
/// and line breaks, and the user would open something other than what the hint showed.
pub fn web_address(input: &str) -> Result<String, LinkError> {
    if input.is_empty() || input.len() > MAX_WEB_ADDRESS {
        return Err(LinkError::Chars);
    }
    if input
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_format_char(c))
    {
        return Err(LinkError::Chars);
    }
    let url = url::Url::parse(input).map_err(|_| LinkError::Chars)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(LinkError::WebScheme);
    }
    match url.host_str() {
        Some(h) if !h.is_empty() => {}
        _ => return Err(LinkError::NoHost),
    }
    Ok(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> Link {
        parse_link(s).unwrap()
    }

    #[test]
    fn parses_ssh_variants() {
        assert_eq!(
            ok("ssh://host"),
            Link {
                protocol: Protocol::Ssh,
                host: "host".into(),
                port: None,
                username: None,
                domain: None
            }
        );
        let l = ok("ssh://admin@db-01.corp.example:2222/");
        assert_eq!(
            (l.username.as_deref(), l.host.as_str(), l.port),
            (Some("admin"), "db-01.corp.example", Some(2222))
        );
        assert_eq!(ok("SSH://Host").host, "Host");
    }

    #[test]
    fn parses_rdp_with_query_and_encoding() {
        let l = ok("rdp://dc01:3390?user=john%40corp&domain=CORP");
        assert_eq!(l.protocol, Protocol::Rdp);
        assert_eq!(
            (l.username.as_deref(), l.domain.as_deref(), l.port),
            (Some("john@corp"), Some("CORP"), Some(3390))
        );
    }

    #[test]
    fn parses_ipv6_and_ignores_password() {
        let l = ok(&format!("ssh://root:{}@[fe80::1]:22", "ignored"));
        assert_eq!(
            (l.host.as_str(), l.port, l.username.as_deref()),
            ("fe80::1", Some(22), Some("root"))
        );
        assert_eq!(ok("ssh://[::1]").host, "::1");
    }

    #[test]
    fn rejects_bad_links() {
        assert_eq!(parse_link("http://x"), Err(LinkError::Scheme));
        assert_eq!(parse_link("ssh://"), Err(LinkError::NoHost));
        assert_eq!(parse_link("ssh://host:99999"), Err(LinkError::Port));
        assert_eq!(parse_link("ssh://host:0"), Err(LinkError::Port));
        assert_eq!(parse_link("ssh://[zz]:22"), Err(LinkError::Ipv6));
        assert_eq!(parse_link("ssh://ho st"), Err(LinkError::Chars));
        assert_eq!(parse_link("ssh://host%00"), Err(LinkError::Chars));
        assert_eq!(
            parse_link("ssh://host\n--oProxyCommand=x"),
            Err(LinkError::Chars)
        );
        assert_eq!(
            parse_link("ssh://-oProxyCommand=evil"),
            Err(LinkError::Chars)
        );
    }

    #[test]
    fn rejects_encoded_structure_and_format_chars() {
        assert_eq!(parse_link("ssh://a%3Ab"), Err(LinkError::Chars));
        assert_eq!(parse_link("ssh://h%3Fx"), Err(LinkError::Chars));
        assert_eq!(parse_link("ssh://h%23x"), Err(LinkError::Chars));
        assert_eq!(parse_link("ssh://h%5Bx"), Err(LinkError::Chars));
        assert_eq!(parse_link("ssh://a\u{202e}b"), Err(LinkError::Chars));
        assert_eq!(parse_link("ssh://a%E2%80%AEb"), Err(LinkError::Chars));
        assert_eq!(parse_link("ssh://a\u{200b}b@host"), Err(LinkError::Chars));
        for c in ['\u{61c}', '\u{ad}', '\u{2060}', '\u{2069}', '\u{feff}'] {
            assert_eq!(parse_link(&format!("ssh://a{c}b")), Err(LinkError::Chars));
            let web = web_address(&format!("https://a.com/{c}x"));
            assert_eq!(web, Err(LinkError::Chars));
        }
        assert_eq!(
            parse_link("rdp://host?domain=a%E2%80%AEb"),
            Err(LinkError::Chars)
        );
        // IPv6 in brackets still works, and so do names with Polish letters (IDN).
        assert_eq!(ok("ssh://[fe80::1]").host, "fe80::1");
        assert_eq!(ok("ssh://zażółć.example").host, "zażółć.example");
    }

    #[test]
    fn rejects_plus_in_percent_escape_and_port() {
        assert_eq!(parse_link("ssh://host%+1"), Err(LinkError::Chars));
        assert_eq!(parse_link("rdp://host?user=a%+1"), Err(LinkError::Chars));
        assert_eq!(parse_link("ssh://host:+80"), Err(LinkError::Port));
        assert_eq!(ok("ssh://host:80").port, Some(80));
    }

    #[test]
    fn rejects_ambiguous_ipv6_garbage_and_option_like_users() {
        // IPv6 without brackets used to give the host "fe80:" and the port 1.
        assert_eq!(parse_link("ssh://fe80::1"), Err(LinkError::Ipv6));
        assert_eq!(parse_link("ssh://::1"), Err(LinkError::Ipv6));
        assert_eq!(parse_link("ssh://[::1]junk"), Err(LinkError::Ipv6));
        assert_eq!(parse_link("ssh://[::1]:x"), Err(LinkError::Port));
        assert_eq!(
            parse_link("ssh://-oProxyCommand=x@host"),
            Err(LinkError::Chars)
        );
        assert_eq!(parse_link("rdp://host?domain=-x"), Err(LinkError::Chars));
        // The fragment is cut off.
        let l = ok("ssh://host:2200#anchor");
        assert_eq!((l.host.as_str(), l.port), ("host", Some(2200)));
        assert_eq!(ok("ssh://[::1]:2222").port, Some(2222));
    }

    #[test]
    fn web_address_accepts_http_and_https_only() {
        assert_eq!(
            web_address("https://example.com/a?b=1#c").as_deref(),
            Ok("https://example.com/a?b=1#c")
        );
        assert_eq!(
            web_address("HTTP://Example.COM").as_deref(),
            Ok("http://example.com/")
        );
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://host/x",
            "ssh://host",
            "mailto:a@b",
            "\\\\server\\share",
            "C:\\Windows\\notepad.exe",
        ] {
            assert!(web_address(bad).is_err(), "{bad}");
        }
        assert_eq!(web_address("ms-settings:"), Err(LinkError::WebScheme));
    }

    #[test]
    fn web_address_refuses_whitespace_control_and_empty_host() {
        assert_eq!(web_address(""), Err(LinkError::Chars));
        assert_eq!(web_address("https://a.com/\tx"), Err(LinkError::Chars));
        assert_eq!(web_address("https://a.com/\nx"), Err(LinkError::Chars));
        assert_eq!(web_address("https://a.com/ x"), Err(LinkError::Chars));
        assert_eq!(
            web_address("https://a.com/\u{202e}x"),
            Err(LinkError::Chars)
        );
        assert!(web_address("https://").is_err());
        let long = format!("https://a.com/{}", "x".repeat(MAX_WEB_ADDRESS));
        assert_eq!(web_address(&long), Err(LinkError::Chars));
    }

    #[test]
    fn web_address_percent_encodes_quotes() {
        assert_eq!(
            web_address("https://a.com/\"x\"").as_deref(),
            Ok("https://a.com/%22x%22")
        );
    }
}
