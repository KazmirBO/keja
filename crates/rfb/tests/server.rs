//! The client against a stand-in RFB 3.8 server in the test process.

use std::time::Duration;

use rfb::{Client, Credentials, Error, Input, Progress, Update};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

/// Greeting and security up to the security type the client picks; returns the stream.
async fn greet(server: &mut DuplexStream, types: &[u8]) -> u8 {
    server.write_all(b"RFB 003.008\n").await.unwrap();
    let mut version = [0u8; 12];
    server.read_exact(&mut version).await.unwrap();
    assert_eq!(&version, b"RFB 003.008\n");
    let mut list = vec![types.len() as u8];
    list.extend_from_slice(types);
    server.write_all(&list).await.unwrap();
    let mut chosen = [0u8; 1];
    server.read_exact(&mut chosen).await.unwrap();
    chosen[0]
}

/// ServerInit for a `width` x `height` desktop, after the client's shared flag.
async fn init(server: &mut DuplexStream, width: u16, height: u16) {
    let mut shared = [0u8; 1];
    server.read_exact(&mut shared).await.unwrap();
    server.write_u16(width).await.unwrap();
    server.write_u16(height).await.unwrap();
    // 32 bits per pixel, depth 24, little endian, true color, 8 bits per color.
    server
        .write_all(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0])
        .await
        .unwrap();
    let name = b"test desktop\x1b[0m";
    server.write_u32(name.len() as u32).await.unwrap();
    server.write_all(name).await.unwrap();
}

/// Reads one client message and returns its type (the rest is skipped).
async fn client_message(server: &mut DuplexStream) -> u8 {
    let kind = server.read_u8().await.unwrap();
    let skip = match kind {
        0 => 19,
        2 => {
            server.read_u8().await.unwrap();
            usize::from(server.read_u16().await.unwrap()) * 4
        }
        3 => 9,
        4 => 7,
        5 => 5,
        other => panic!("unexpected client message {other}"),
    };
    let mut rest = vec![0u8; skip];
    server.read_exact(&mut rest).await.unwrap();
    kind
}

fn rect(x: u16, y: u16, w: u16, h: u16, encoding: i32) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [x, y, w, h] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&encoding.to_be_bytes());
    out
}

/// Waits for the end of the next update and returns whether it changed anything.
async fn answer(client: &mut Client) -> bool {
    let wait = async {
        loop {
            if let Progress::Answered { changed } = client.next().await.unwrap() {
                return changed;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .unwrap()
}

/// Waits for the end of the session.
async fn failure(client: &mut Client) -> Error {
    let wait = async {
        loop {
            if let Err(e) = client.next().await {
                return e;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .unwrap()
}

#[tokio::test]
async fn updates_are_collected_into_one_change() {
    let (stream, mut server) = duplex(1 << 16);
    let server_task = tokio::spawn(async move {
        assert_eq!(greet(&mut server, &[1]).await, 1);
        server.write_u32(0).await.unwrap();
        init(&mut server, 4, 2).await;
        // SetPixelFormat, SetEncodings and the first full update request.
        assert_eq!(client_message(&mut server).await, 0);
        assert_eq!(client_message(&mut server).await, 2);
        assert_eq!(client_message(&mut server).await, 3);
        // One update: two raw pixels, the same two copied to the right, and a cursor.
        let mut msg = vec![0, 0, 0, 3];
        msg.extend(rect(0, 0, 2, 1, 0));
        msg.extend([10, 20, 30, 0, 40, 50, 60, 0]);
        msg.extend(rect(2, 0, 2, 1, 1));
        msg.extend([0, 0, 0, 0]);
        msg.extend(rect(1, 0, 2, 1, -239));
        msg.extend([1, 2, 3, 0, 4, 5, 6, 0, 0b1000_0000]);
        server.write_all(&msg).await.unwrap();
        // An input event and an incremental request.
        assert_eq!(client_message(&mut server).await, 4);
        assert_eq!(client_message(&mut server).await, 3);
        // A new desktop size.
        let mut msg = vec![0, 0, 0, 1];
        msg.extend(rect(0, 0, 8, 6, -223));
        server.write_all(&msg).await.unwrap();
        server
    });

    let mut client = Client::connect(stream, Credentials::default())
        .await
        .unwrap();
    assert_eq!(client.size(), (4, 2));
    assert_eq!(client.name(), "test desktop[0m");
    assert!(!client.has_updates());
    answer(&mut client).await;
    assert!(client.has_updates());
    let mut image = [10, 20, 30, 255, 40, 50, 60, 255].repeat(2);
    image.extend([0; 16]);
    assert_eq!(
        client.take_updates(),
        vec![
            Update::Image {
                x: 0,
                y: 0,
                width: 4,
                height: 2,
                rgba: image,
            },
            Update::Cursor {
                hot_x: 1,
                hot_y: 0,
                width: 2,
                height: 1,
                rgba: vec![1, 2, 3, 255, 4, 5, 6, 0]
            },
        ]
    );
    assert!(!client.has_updates());
    client
        .input(Input::Key {
            keysym: 0x61,
            down: true,
        })
        .unwrap();
    client.input(Input::Refresh).unwrap();
    answer(&mut client).await;
    assert_eq!(
        client.take_updates(),
        vec![Update::Resized {
            width: 8,
            height: 6
        }]
    );
    assert_eq!(client.size(), (8, 6));
    let mut server = server_task.await.unwrap();
    // The connection ends: the client reports it as closed.
    server.shutdown().await.unwrap();
    drop(server);
    assert!(matches!(failure(&mut client).await, Error::Closed));
}

/// A connected client and the server side after the first update request.
async fn connected(width: u16, height: u16) -> (Client, DuplexStream) {
    let (stream, mut server) = duplex(1 << 16);
    let server_task = tokio::spawn(async move {
        assert_eq!(greet(&mut server, &[1]).await, 1);
        server.write_u32(0).await.unwrap();
        init(&mut server, width, height).await;
        for kind in [0, 2, 3] {
            assert_eq!(client_message(&mut server).await, kind);
        }
        server
    });
    let client = Client::connect(stream, Credentials::default())
        .await
        .unwrap();
    (client, server_task.await.unwrap())
}

#[tokio::test]
async fn an_update_without_an_image_is_an_answer_too() {
    let (mut client, mut server) = connected(4, 2).await;
    // Cursor shapes alone, the last one hidden, as TigerVNC and x11vnc send them.
    let mut msg = vec![0, 0, 0, 2];
    msg.extend(rect(0, 0, 1, 1, -239));
    msg.extend([1, 2, 3, 0, 0b1000_0000]);
    msg.extend(rect(0, 0, 0, 0, -239));
    server.write_all(&msg).await.unwrap();
    answer(&mut client).await;
    // Only the last shape matters.
    assert_eq!(client.take_updates(), vec![Update::CursorDefault]);
    // The layout with an unchanged size.
    let mut msg = vec![0, 0, 0, 1];
    msg.extend(rect(0, 0, 4, 2, -308));
    msg.extend([1, 0, 0, 0]);
    msg.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0, 0, 0]);
    server.write_all(&msg).await.unwrap();
    assert!(!answer(&mut client).await);
    assert!(!client.has_updates());
    // The bell, colors of a palette and a clipboard come on their own and answer nothing; the next
    // update is read after them.
    let mut msg = vec![2, 1, 0, 0, 0, 0, 2];
    msg.extend([9; 12]);
    msg.extend([3, 0, 0, 0, 0, 0, 0, 5]);
    msg.extend(b"hello");
    server.write_all(&msg).await.unwrap();
    let nothing = tokio::time::timeout(Duration::from_millis(50), client.next()).await;
    assert!(nothing.is_err());
    server.write_all(&[0, 0, 0, 0]).await.unwrap();
    answer(&mut client).await;
    assert!(!client.has_updates());
}

#[tokio::test]
async fn a_server_that_sends_without_being_asked_is_stopped() {
    let (mut client, mut server) = connected(64, 64).await;
    let mut update = vec![0, 0, 0, 1];
    update.extend(rect(0, 0, 64, 64, 0));
    update.extend([5; 64 * 64 * 4]);
    let mut sent = 0;
    while tokio::time::timeout(Duration::from_millis(200), server.write_all(&update))
        .await
        .is_ok()
    {
        sent += 1;
        assert!(sent < 100, "the client reads without a limit");
    }
    // Reading goes on after the updates are reported.
    for _ in 0..3 {
        answer(&mut client).await;
    }
}

#[tokio::test]
async fn a_large_update_is_shown_piece_by_piece() {
    let (mut client, mut server) = connected(4, 2).await;
    let mut msg = vec![0, 0, 0, 2];
    msg.extend(rect(0, 0, 1, 1, 0));
    msg.extend([1, 2, 3, 0]);
    server.write_all(&msg).await.unwrap();
    assert_eq!(client.next().await.unwrap(), Progress::Started);
    assert_eq!(client.take_updates().len(), 1);
    let mut msg = rect(0, 1, 1, 1, 0);
    msg.extend([4, 5, 6, 0]);
    server.write_all(&msg).await.unwrap();
    assert!(answer(&mut client).await);
    assert_eq!(client.take_updates().len(), 1);
    // Nothing is left to report.
    let nothing = tokio::time::timeout(Duration::from_millis(50), client.next()).await;
    assert!(nothing.is_err());
}

#[tokio::test]
async fn a_long_update_already_received_leaves_time_for_others() {
    let (mut client, mut server) = connected(4, 2).await;
    // Copies take few bytes and as much work as the server likes, so the reader must not do all of
    // them in one go: the session could not even be closed meanwhile.
    let count = 180u16;
    let mut msg = vec![0, 0];
    msg.extend(count.to_be_bytes());
    for _ in 0..count {
        msg.extend(rect(0, 0, 4, 1, 1));
        msg.extend([0, 0, 0, 1]);
    }
    server.write_all(&msg).await.unwrap();
    assert_eq!(client.next().await.unwrap(), Progress::Started);
    assert!(answer(&mut client).await);
}

#[tokio::test]
async fn an_update_counts_as_changed_also_after_its_pixels_were_taken() {
    let (mut client, mut server) = connected(4, 2).await;
    let mut msg = vec![0, 0, 0, 2];
    msg.extend(rect(0, 0, 1, 1, 0));
    msg.extend([1, 2, 3, 0]);
    server.write_all(&msg).await.unwrap();
    assert_eq!(client.next().await.unwrap(), Progress::Started);
    assert_eq!(client.take_updates().len(), 1);
    // The rest of the update, the layout with an unchanged size, comes later.
    let mut layout = rect(0, 0, 4, 2, -308);
    layout.extend([0; 4]);
    server.write_all(&layout).await.unwrap();
    assert!(answer(&mut client).await);
    assert!(!client.has_updates());
    // The next one is counted on its own.
    server
        .write_all(&[vec![0, 0, 0, 1], layout].concat())
        .await
        .unwrap();
    assert!(!answer(&mut client).await);
}

#[tokio::test]
async fn closing_releases_the_pressed_keys_and_buttons() {
    let (client, mut server) = connected(4, 2).await;
    let key = |keysym, down| client.input(Input::Key { keysym, down }).unwrap();
    // Ctrl, Shift with a repeat, and a letter already released.
    key(0xffe3, true);
    key(0xffe1, true);
    key(0xffe1, true);
    key(0x61, true);
    key(0x61, false);
    client
        .input(Input::Pointer {
            x: 2,
            y: 1,
            buttons: 1,
        })
        .unwrap();
    client.close().await;
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    // Five keys of 8 bytes and the pointer of 6 came before.
    let released = [
        [4, 0, 0, 0, 0, 0, 0xff, 0xe3].as_slice(),
        &[4, 0, 0, 0, 0, 0, 0xff, 0xe1],
        &[5, 0, 0, 2, 0, 1],
    ];
    assert_eq!(got[46..], released.concat());

    // With nothing pressed there is nothing to send.
    let (client, mut server) = connected(4, 2).await;
    client.close().await;
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert!(got.is_empty(), "{got:?}");
}

#[tokio::test]
async fn a_new_size_is_followed_by_a_request_for_the_whole_image() {
    let (mut client, mut server) = connected(4, 2).await;
    let mut msg = vec![0, 0, 0, 1];
    // A refused request of another kind first: the size stays.
    msg.extend(rect(1, 3, 100, 100, -308));
    msg.extend([0; 4]);
    server.write_all(&msg).await.unwrap();
    answer(&mut client).await;
    assert_eq!(client.size(), (4, 2));
    let mut msg = vec![0, 0, 0, 1];
    msg.extend(rect(0, 0, 5120, 2880, -308));
    msg.extend([0; 4]);
    server.write_all(&msg).await.unwrap();
    answer(&mut client).await;
    client.input(Input::Refresh).unwrap();
    client.input(Input::Refresh).unwrap();
    client
        .input(Input::Pointer {
            x: u16::MAX,
            y: 3,
            buttons: 1,
        })
        .unwrap();
    let mut got = [0; 26];
    server.read_exact(&mut got).await.unwrap();
    // 5120 x 2880, not incremental only once, and the pointer inside the desktop.
    assert_eq!(got[..10], [3, 0, 0, 0, 0, 0, 20, 0, 11, 64]);
    assert_eq!(got[10..20], [3, 1, 0, 0, 0, 0, 20, 0, 11, 64]);
    assert_eq!(got[20..], [5, 1, 19, 255, 0, 3]);
    client.close().await;
    // The button is released at the same place.
    let mut last = Vec::new();
    server.read_to_end(&mut last).await.unwrap();
    assert_eq!(last, [5, 0, 19, 255, 0, 3]);
}

#[tokio::test]
async fn wrong_rectangles_end_the_session() {
    for msg in [
        rect(3, 0, 2, 1, 0),
        [rect(0, 0, 2, 1, 1), vec![0, 3, 0, 0]].concat(),
        rect(0, 0, 1, 1, 7),
    ] {
        let (mut client, mut server) = connected(4, 2).await;
        server
            .write_all(&[vec![0, 0, 0, 1], msg].concat())
            .await
            .unwrap();
        let err = failure(&mut client).await;
        assert!(matches!(err, Error::Protocol(_)), "{err}");
        assert!(matches!(failure(&mut client).await, Error::Closed));
    }
}

#[tokio::test]
async fn a_desktop_above_the_limit_is_named() {
    let (stream, mut server) = duplex(1 << 16);
    let server_task = tokio::spawn(async move {
        assert_eq!(greet(&mut server, &[1]).await, 1);
        server.write_u32(0).await.unwrap();
        init(&mut server, 7680, 4400).await;
        server
    });
    let err = Client::connect(stream, Credentials::default())
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("7680x4400"), "{err}");
    drop(server_task.await.unwrap());

    // A monitor attached during the session.
    let (mut client, mut server) = connected(4, 2).await;
    let mut msg = vec![0, 0, 0, 1];
    msg.extend(rect(0, 0, 10240, 5760, -223));
    server.write_all(&msg).await.unwrap();
    let err = failure(&mut client).await;
    assert!(err.to_string().contains("10240x5760"), "{err}");
}

#[tokio::test]
async fn an_incomplete_account_is_asked_for() {
    // Apple Remote Desktop only, as macOS without a VNC password.
    let err = refused(b"RFB 003.889\n", &[30], None, Some("jan")).await;
    assert!(matches!(err, Error::NeedsPassword), "{err}");
    for password in [None, Some("x")] {
        let err = refused(b"RFB 003.889\n", &[30], password, None).await;
        assert!(matches!(err, Error::NeedsAccount), "{err}");
        assert!(!err.password_may_help());
    }
}

/// The error of a login to a server that lists only security types the client cannot use.
async fn refused(
    version: &'static [u8; 12],
    types: &[u8],
    password: Option<&str>,
    username: Option<&str>,
) -> Error {
    let (stream, mut server) = duplex(4096);
    let mut list = vec![types.len() as u8];
    list.extend(types);
    let server_task = tokio::spawn(async move {
        server.write_all(version).await.unwrap();
        let mut answer = [0u8; 12];
        server.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"RFB 003.008\n");
        server.write_all(&list).await.unwrap();
        server
    });
    let creds = Credentials {
        password: password.map(|p| p.to_owned().into()),
        username: username.map(str::to_owned),
    };
    let err = Client::connect(stream, creds).await.err().unwrap();
    drop(server_task.await.unwrap());
    err
}

#[tokio::test]
async fn a_password_is_asked_for_when_none_is_saved() {
    let (stream, mut server) = duplex(4096);
    let server_task = tokio::spawn(async move {
        assert_eq!(greet(&mut server, &[2]).await, 2);
        server
    });
    let err = Client::connect(stream, Credentials::default())
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::NeedsPassword), "{err}");
    assert!(err.password_may_help());
    drop(server_task.await.unwrap());
}

#[tokio::test]
async fn a_rejected_password_keeps_the_server_reason() {
    let (stream, mut server) = duplex(4096);
    let server_task = tokio::spawn(async move {
        assert_eq!(greet(&mut server, &[2]).await, 2);
        server.write_all(&[7u8; 16]).await.unwrap();
        let mut response = [0u8; 16];
        server.read_exact(&mut response).await.unwrap();
        server.write_u32(1).await.unwrap();
        let reason = b"Authentication failed\x07";
        server.write_u32(reason.len() as u32).await.unwrap();
        server.write_all(reason).await.unwrap();
        server
    });
    let creds = Credentials {
        password: Some(format!("secret-{}", 1).into()),
        username: None,
    };
    let err = Client::connect(stream, creds).await.err().unwrap();
    assert!(err.password_may_help());
    match err {
        Error::WrongPassword(Some(reason)) => assert_eq!(reason, "Authentication failed"),
        other => panic!("{other}"),
    }
    drop(server_task.await.unwrap());
}

#[tokio::test]
async fn a_refusal_without_a_password_is_not_a_wrong_password() {
    let (stream, mut server) = duplex(4096);
    let server_task = tokio::spawn(async move {
        assert_eq!(greet(&mut server, &[1]).await, 1);
        server.write_u32(1).await.unwrap();
        let reason = b"Too many clients";
        server.write_u32(reason.len() as u32).await.unwrap();
        server.write_all(reason).await.unwrap();
        server
    });
    let creds = Credentials {
        password: Some(format!("secret-{}", 2).into()),
        username: None,
    };
    let err = Client::connect(stream, creds).await.err().unwrap();
    assert!(!err.password_may_help());
    match err {
        Error::Refused(reason) => assert_eq!(reason, "Too many clients"),
        other => panic!("{other}"),
    }
    drop(server_task.await.unwrap());
}

#[tokio::test]
async fn only_unsupported_security_is_reported_as_such() {
    // VeNCrypt only; a user name without a password must not ask for one first.
    for username in [None, Some("jan")] {
        let err = refused(b"RFB 003.008\n", &[19], None, username).await;
        assert!(matches!(err, Error::Unsupported), "{err}");
    }
}

#[tokio::test]
async fn a_rejection_without_a_reason_is_still_a_wrong_password() {
    let (stream, mut server) = duplex(4096);
    let server_task = tokio::spawn(async move {
        assert_eq!(greet(&mut server, &[2]).await, 2);
        server.write_all(&[7u8; 16]).await.unwrap();
        let mut response = [0u8; 16];
        server.read_exact(&mut response).await.unwrap();
        server.write_u32(1).await.unwrap();
        // No reason, and the connection stays open.
        server
    });
    let creds = Credentials {
        password: Some(format!("secret-{}", 3).into()),
        username: None,
    };
    let err = Client::connect(stream, creds).await.err().unwrap();
    assert!(matches!(err, Error::WrongPassword(None)), "{err}");
    drop(server_task.await.unwrap());
}
