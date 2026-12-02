//! Proces bez aplikacji: po końcu stdin kończy się sam, także w fazie łączenia, która nie czyta
//! poleceń (serwer milczy, a odczyt z sieci ma limit 30 s).

use std::io::BufReader;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rdp_proto::{ConnectParams, FromWorker, Message, ToWorker};

#[test]
fn exits_after_stdin_closes_while_connecting() {
    // Serwer przyjmuje połączenie i nic nie odpowiada: proces stoi w negocjacji X.224.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_rdp-worker"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let Some(Message::Json(hello)) = rdp_proto::read_message(&mut stdout).unwrap() else {
        panic!("brak powitania");
    };
    assert!(matches!(
        rdp_proto::parse_json::<FromWorker>(&hello).unwrap(),
        FromWorker::Hello { .. }
    ));
    let mut stdin = child.stdin.take().unwrap();
    let params = ConnectParams {
        host: "127.0.0.1".into(),
        port,
        username: "u".into(),
        domain: None,
        password: String::new(),
        kerberos: false,
        kdc: None,
        width: 800,
        height: 600,
        profile: Default::default(),
        webauthn: false,
        smartcard: Default::default(),
    };
    rdp_proto::write_json(&mut stdin, &ToWorker::Connect(params)).unwrap();
    let (_conn, _) = listener.accept().unwrap();
    // Chwila na wysłanie żądania X.224 i wejście w odczyt odpowiedzi.
    std::thread::sleep(Duration::from_millis(300));
    drop(stdin);
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if start.elapsed() > Duration::from_secs(15) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("proces działa dalej po zamknięciu stdin");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
