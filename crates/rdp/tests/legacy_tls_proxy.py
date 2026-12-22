#!/usr/bin/env python3
"""Proxy for the `shadow` test: an RDP server that knows only old cipher suites in TLS.

It stands between the RDP process and `freerdp-shadow-cli`. It passes the negotiation before TLS
(X.224) on unchanged, then terminates TLS on the client side itself: TLS 1.2 at most and only suites
that rustls does not know (like Windows Server 2012 R2 with an RSA certificate). It uses the
certificate and key of the test server, so CredSSP (the binding to the public key of the server)
goes through unchanged.

Usage: legacy_tls_proxy.py SERVER_PORT CERT KEY
It prints to stdout the number of the port it listens on.
"""
import select
import socket
import ssl
import sys
import threading

LEGACY_CIPHERS = "ECDHE-RSA-AES256-SHA384:AES256-GCM-SHA384"


def read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("end of stream")
        data += chunk
    return data


def read_tpkt(sock):
    header = read_exact(sock, 4)
    length = int.from_bytes(header[2:4], "big")
    return header + read_exact(sock, length - 4)


def send_all(sock, data):
    view = memoryview(data)
    while view:
        try:
            view = view[sock.send(view):]
        except ssl.SSLWantWriteError:
            select.select([], [sock], [])
        except ssl.SSLWantReadError:
            select.select([sock], [], [])


def relay(left, right):
    """Passes data both ways in one thread: a TLS socket must not be read and written by two threads
    at the same time, and some Python versions block on it."""
    peers = {left: right, right: left}
    for sock in peers:
        sock.setblocking(False)
    try:
        while True:
            select.select(list(peers), [], [])
            for src, dst in peers.items():
                # Until the source has nothing more: decrypted data can wait inside the TLS object,
                # where select does not see it.
                while True:
                    try:
                        data = src.recv(65536)
                    except ssl.SSLWantReadError:
                        break
                    if not data:
                        return
                    send_all(dst, data)
    except (OSError, ssl.SSLError):
        pass
    finally:
        for sock in peers:
            sock.close()


def handle(client, upstream_port, server_ctx, client_ctx):
    upstream = None
    try:
        upstream = socket.create_connection(("127.0.0.1", upstream_port))
        upstream.sendall(read_tpkt(client))
        client.sendall(read_tpkt(upstream))
        tls_client = server_ctx.wrap_socket(client, server_side=True)
        tls_upstream = client_ctx.wrap_socket(upstream)
    except (OSError, ssl.SSLError, ConnectionError):
        for sock in (client, upstream):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        return
    relay(tls_client, tls_upstream)


def main():
    upstream_port, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.set_ciphers(LEGACY_CIPHERS)
    server_ctx.load_cert_chain(cert, key)
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.check_hostname = False
    client_ctx.verify_mode = ssl.CERT_NONE

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    print(listener.getsockname()[1], flush=True)
    while True:
        client, _ = listener.accept()
        threading.Thread(
            target=handle, args=(client, upstream_port, server_ctx, client_ctx), daemon=True
        ).start()


if __name__ == "__main__":
    main()
