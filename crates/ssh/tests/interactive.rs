//! Server questions in keyboard-interactive that the program has no answer for (a one-time code),
//! and chained login (a key, then questions). The server is `russh::server` in the same process;
//! keys are made by `ssh-keygen` (without it the tests are skipped).
#![cfg(unix)]

use std::borrow::Cow;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::server::{Auth as ServerAuth, Config, Handler, Response};
use russh::{MethodKind, MethodSet};
use ssh::{
    Auth, AuthUsed, Error, Hop, HostKeyVerifier, KbdField, KbdQuestion, KbdResponder, KeyOrigin,
    Session,
};
use zeroize::Zeroizing;

const USER: &str = "admin";
const CODE: &str = "492 817";

/// Password of the test server, random on every run (see `password_server.rs`).
fn test_password() -> &'static str {
    static P: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        format!("i{}-{nanos:x}", std::process::id())
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Keyboard-interactive only: a round with the password, then a round with the code (both
    /// fields hidden).
    PasswordThenCode,
    /// The key gives a partial success, then keyboard-interactive with the code alone.
    KeyThenCode,
    /// A question with more fields than the program shows.
    TooManyFields,
}

struct Srv {
    mode: Mode,
    /// Number of the keyboard-interactive round.
    round: usize,
    password_ok: bool,
    key_ok: bool,
}

fn ask(name: &'static str, fields: Vec<&'static str>) -> ServerAuth {
    ServerAuth::Partial {
        name: Cow::Borrowed(name),
        instructions: Cow::Borrowed("Enter the login data"),
        prompts: Cow::Owned(
            fields
                .into_iter()
                .map(|f| (Cow::Borrowed(f), false))
                .collect(),
        ),
    }
}

impl Handler for Srv {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        _key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<ServerAuth, Self::Error> {
        if self.mode != Mode::KeyThenCode || user != USER {
            return Ok(ServerAuth::reject());
        }
        self.key_ok = true;
        Ok(ServerAuth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[MethodKind::KeyboardInteractive][..])),
            partial_success: true,
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<ServerAuth, Self::Error> {
        let answer = response.and_then(|mut r| r.next());
        let answered = |expected: &str| answer.as_deref() == Some(expected.as_bytes());
        self.round += 1;
        let done = |ok: bool| {
            if ok && user == USER {
                ServerAuth::Accept
            } else {
                ServerAuth::reject()
            }
        };
        Ok(match (self.mode, self.round) {
            (Mode::PasswordThenCode, 1) => ask("", vec!["Password: "]),
            (Mode::PasswordThenCode, 2) => {
                self.password_ok = answered(test_password());
                ask("Code", vec!["Verification code: "])
            }
            (Mode::PasswordThenCode, _) => {
                self.round = 0;
                done(self.password_ok && answered(CODE))
            }
            (Mode::KeyThenCode, 1) if self.key_ok => ask("Code", vec!["Verification code: "]),
            (Mode::KeyThenCode, _) => {
                self.round = 0;
                done(self.key_ok && answered(CODE))
            }
            (Mode::TooManyFields, 1) => ask("", vec!["field"; ssh::MAX_KBD_FIELDS + 1]),
            (Mode::TooManyFields, _) => {
                self.round = 0;
                ServerAuth::reject()
            }
        })
    }
}

/// Directory with keys, removed after the test.
struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("keja-interactive-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

/// An Ed25519 key without a passphrase (OpenSSH text); `None` without `ssh-keygen`.
fn keygen(dir: &Dir, name: &str) -> Option<String> {
    let path = dir.0.join(name);
    let ok = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .status()
        .ok()?
        .success();
    ok.then(|| std::fs::read_to_string(&path).ok()).flatten()
}

/// Starts the server in the given mode; returns the port.
async fn server(dir: &Dir, mode: Mode) -> Option<u16> {
    let host = russh::keys::decode_secret_key(&keygen(dir, "host")?, None).ok()?;
    let methods: &[MethodKind] = match mode {
        Mode::KeyThenCode => &[MethodKind::PublicKey],
        _ => &[MethodKind::KeyboardInteractive],
    };
    let config = Arc::new(Config {
        methods: MethodSet::from(methods),
        max_auth_attempts: 3,
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![host],
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.ok()?;
    let port = listener.local_addr().ok()?.port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            let handler = Srv {
                mode,
                round: 0,
                password_ok: false,
                key_ok: false,
            };
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    Some(port)
}

fn accept_all() -> HostKeyVerifier {
    Arc::new(|_| Box::pin(async { true }))
}

fn hop(port: u16, methods: Vec<Auth>) -> Hop {
    Hop {
        host: "127.0.0.1".into(),
        port,
        username: USER.into(),
        methods,
        legacy: false,
        keepalive: None,
    }
}

fn password(p: &str) -> Auth {
    Auth::Password(Arc::new(Zeroizing::new(p.to_owned())))
}

type Seen = Arc<Mutex<Vec<KbdQuestion>>>;

/// Answers the questions with the `answer` function (one answer per field) and records the
/// questions.
fn responder(
    seen: &Seen,
    answer: impl Fn(&KbdField) -> Option<&'static str> + Send + Sync + 'static,
) -> KbdResponder {
    let seen = seen.clone();
    Arc::new(move |q| {
        let answers = q
            .fields
            .iter()
            .map(|f| answer(f).map(|a| Zeroizing::new(a.to_owned())))
            .collect::<Option<Vec<_>>>();
        seen.lock().unwrap().push(q);
        Box::pin(async move { answers })
    })
}

fn code_field() -> KbdField {
    KbdField {
        prompt: "Verification code: ".into(),
        echo: false,
    }
}

#[tokio::test]
async fn stored_password_answers_first_round_and_user_gets_the_code_question() {
    let dir = temp_dir("pw-code");
    let Some(port) = server(&dir, Mode::PasswordThenCode).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
    let hops = [hop(port, vec![password(test_password())])];

    // Without asking the user the login fails (as before), and asking for the password makes sense.
    let err = Session::connect(&hops, accept_all()).await.err().unwrap();
    assert!(matches!(err, Error::AuthFailed { .. }), "{err:?}");
    assert!(err.password_may_help());

    let seen = Seen::default();
    let session =
        Session::connect_interactive(&hops, accept_all(), responder(&seen, |_| Some(CODE)))
            .await
            .unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::Password]));
    session.disconnect().await;
    // The password went by itself, the user only got the question about the code with the hop data.
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].fields, [code_field()]);
    assert_eq!(seen[0].name, "Code");
    assert_eq!(seen[0].instructions, "Enter the login data");
    assert_eq!(
        (
            seen[0].host.as_str(),
            seen[0].port,
            seen[0].username.as_str()
        ),
        ("127.0.0.1", port, USER)
    );
}

#[tokio::test]
async fn without_a_password_every_question_goes_to_the_user() {
    let dir = temp_dir("all");
    let Some(port) = server(&dir, Mode::PasswordThenCode).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
    // The agent is not tried, because the server does not accept keys.
    let hops = [hop(port, vec![Auth::Agent])];
    let seen = Seen::default();
    let answers = responder(&seen, |f| {
        Some(if f.prompt.starts_with("Password") {
            test_password()
        } else {
            CODE
        })
    });
    let session = Session::connect_interactive(&hops, accept_all(), answers)
        .await
        .unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::Interactive]));
    session.disconnect().await;
    assert_eq!(seen.lock().unwrap().len(), 2);

    // Wrong code: failed login without asking for the password (the user has already answered the
    // server), and the answers do not end up in the message.
    let wrong = responder(&Seen::default(), |f| {
        Some(if f.prompt.starts_with("Password") {
            test_password()
        } else {
            "000 000"
        })
    });
    let err = Session::connect_interactive(&hops, accept_all(), wrong)
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::AuthFailed { .. }), "{err:?}");
    assert!(!err.password_may_help());
    let text = err.to_string();
    assert!(text.contains("server questions"), "{text}");
    assert!(
        !text.contains(test_password()) && !text.contains("000 000"),
        "{text}"
    );
}

#[tokio::test]
async fn key_then_code_asks_the_user_and_skips_the_stored_password() {
    let dir = temp_dir("key-code");
    let Some(port) = server(&dir, Mode::KeyThenCode).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
    let key = Auth::Key {
        key: ssh::parse_key(&keygen(&dir, "client").unwrap(), None).unwrap(),
        origin: KeyOrigin::Stored,
    };
    // The saved password must not land in the code field: after a partial success the user is
    // asked. The value is created during the test, because secret scanners take literal passwords
    // for real ones.
    let stored = format!("{}-saved", test_password());
    let hops = [hop(port, vec![key, password(&stored)])];

    let err = Session::connect(&hops, accept_all()).await.err().unwrap();
    assert!(matches!(err, Error::AuthFailed { .. }), "{err:?}");

    let seen = Seen::default();
    let session =
        Session::connect_interactive(&hops, accept_all(), responder(&seen, |_| Some(CODE)))
            .await
            .unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::Interactive]));
    session.disconnect().await;
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].fields, [code_field()]);
}

#[tokio::test]
async fn cancelled_question_ends_the_login_without_a_password_prompt() {
    let dir = temp_dir("cancel");
    let Some(port) = server(&dir, Mode::PasswordThenCode).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
    let hops = [hop(port, vec![password(test_password())])];
    let seen = Seen::default();
    let err = Session::connect_interactive(&hops, accept_all(), responder(&seen, |_| None))
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::PromptCancelled(_)), "{err:?}");
    assert!(!err.password_may_help());
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn question_with_too_many_fields_is_not_shown() {
    let dir = temp_dir("fields");
    let Some(port) = server(&dir, Mode::TooManyFields).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
    let seen = Seen::default();
    let err = Session::connect_interactive(
        &[hop(port, vec![Auth::Agent])],
        accept_all(),
        responder(&seen, |_| Some("x")),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, Error::AuthFailed { .. }), "{err:?}");
    assert!(seen.lock().unwrap().is_empty());
}
