#!/usr/bin/env python3
"""Pośrednik do testu `shadow`: serwer RDP, który w TLS zna tylko stare zestawy szyfrów.

Stoi między procesem RDP a `freerdp-shadow-cli`. Negocjację przed TLS (X.224) przekazuje bez zmian,
potem sam kończy TLS po stronie klienta: najwyżej TLS 1.2 i tylko zestawy, których rustls nie zna
(jak Windows Server 2012 R2 z certyfikatem RSA). Używa certyfikatu i klucza serwera testowego,
więc CredSSP (wiązanie z kluczem publicznym serwera) przechodzi dalej bez zmian.

Użycie: legacy_tls_proxy.py PORT_SERWERA CERT KLUCZ
Na stdout wypisuje numer portu, na którym słucha.
"""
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
            raise ConnectionError("koniec strumienia")
        data += chunk
    return data


def read_tpkt(sock):
    header = read_exact(sock, 4)
    length = int.from_bytes(header[2:4], "big")
    return header + read_exact(sock, length - 4)


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except (OSError, ssl.SSLError):
        pass
    finally:
        for sock in (src, dst):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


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
    threading.Thread(target=pump, args=(tls_client, tls_upstream), daemon=True).start()
    pump(tls_upstream, tls_client)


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
