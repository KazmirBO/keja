//! The client against a stand-in RFB 3.8 server in the test process.

use std::time::Duration;

use rfb::{Client, Credentials, Error, Input, Update};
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
    for _ in 0..3 {
        assert!(client.next().await.unwrap());
    }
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
        .await
        .unwrap();
    client.input(Input::Refresh).await.unwrap();
    let answered = tokio::time::timeout(Duration::from_secs(5), client.next())
        .await
        .unwrap()
        .unwrap();
    assert!(answered);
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
    let end = tokio::time::timeout(Duration::from_secs(5), client.next())
        .await
        .unwrap();
    assert!(end.is_err());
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
    assert!(client.next().await.unwrap());
    assert!(client.next().await.unwrap());
    // Only the last shape matters.
    assert_eq!(client.take_updates(), vec![Update::CursorDefault]);
    // The layout with an unchanged size.
    let mut msg = vec![0, 0, 0, 1];
    msg.extend(rect(0, 0, 4, 2, -308));
    msg.extend([1, 0, 0, 0]);
    msg.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0, 0, 0]);
    server.write_all(&msg).await.unwrap();
    assert!(client.next().await.unwrap());
    assert!(!client.has_updates());
    // The bell comes on its own and answers nothing.
    server.write_all(&[2]).await.unwrap();
    assert!(!client.next().await.unwrap());
    assert!(!client.has_updates());
}

#[tokio::test]
async fn a_desktop_above_the_limit_is_named() {
    let (stream, mut server) = duplex(1 << 16);
    let server_task = tokio::spawn(async move {
        assert_eq!(greet(&mut server, &[1]).await, 1);
        server.write_u32(0).await.unwrap();
        init(&mut server, 3840, 2400).await;
        server
    });
    let err = Client::connect(stream, Credentials::default())
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::TooLarge), "{err}");
    drop(server_task.await.unwrap());

    // A monitor attached during the session.
    let (mut client, mut server) = connected(4, 2).await;
    let mut msg = vec![0, 0, 0, 1];
    msg.extend(rect(0, 0, 5120, 2880, -223));
    server.write_all(&msg).await.unwrap();
    let err = client.next().await.unwrap_err();
    assert!(matches!(err, Error::BadImage), "{err}");
}

#[tokio::test]
async fn an_account_without_a_password_asks_for_one() {
    let (stream, mut server) = duplex(4096);
    let server_task = tokio::spawn(async move {
        server.write_all(b"RFB 003.008\n").await.unwrap();
        let mut version = [0u8; 12];
        server.read_exact(&mut version).await.unwrap();
        // Apple Remote Desktop only.
        server.write_all(&[1, 30]).await.unwrap();
        server
    });
    let creds = Credentials {
        password: None,
        username: Some("jan".into()),
    };
    let err = Client::connect(stream, creds).await.err().unwrap();
    assert!(matches!(err, Error::NeedsPassword), "{err}");
    drop(server_task.await.unwrap());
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
    let (stream, mut server) = duplex(4096);
    let server_task = tokio::spawn(async move {
        server.write_all(b"RFB 003.008\n").await.unwrap();
        let mut version = [0u8; 12];
        server.read_exact(&mut version).await.unwrap();
        // VeNCrypt only.
        server.write_all(&[1, 19]).await.unwrap();
        server
    });
    let err = Client::connect(stream, Credentials::default())
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::Unsupported), "{err}");
    drop(server_task.await.unwrap());
}
