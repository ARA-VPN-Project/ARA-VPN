"""HTTPS on the Exit loopback. Exercise the same Hysteria2 session across routes."""
import http.client
import http.server
import json
import os
import socket
import ssl
import struct

PORT = 21803
SIZE = 256 * 1024


def https_echo(root):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "cert.pem", root / "key.pem")

    class Handler(http.server.BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(6)
            # Handshake on the worker thread so one stalled connection cannot
            # block the listener for an independent test.
            self.request = tls.wrap_socket(self.request, server_side=True)
            self.request.settimeout(6)
            super().setup()

        def finish(self):
            try:
                super().finish()
            finally:
                self.request.close()

        def do_POST(self):
            if self.path != "/echo" or self.headers.get("Content-Length") != str(SIZE):
                self.send_error(400)
                return
            data = self.rfile.read(SIZE)
            if len(data) != SIZE:
                self.send_error(400)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(SIZE))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    return Handler


def read_exact(conn, length):
    buf = bytearray()
    while len(buf) < length:
        part = conn.recv(length - len(buf))
        if not part:
            raise EOFError("short SOCKS5 reply")
        buf.extend(part)
    return bytes(buf)


def check_hysteria(root):
    # The preference order and the actual listener order can differ. Always
    # select the rendered QUIC adapter. Falling back to TCP would hide a bug.
    files = (root / "control" / "staged" / "edge").glob("*.json")
    adapters = [json.loads(f.read_text()) for f in files]
    (listener,) = (a["inbounds"][0] for a in adapters if a["outbounds"][0]["type"] == "hysteria2")
    assert listener["type"] == "socks" and listener["listen"] == "127.0.0.1"
    tls = ssl.create_default_context(cafile=str(root / "cert.pem"))
    body = os.urandom(SIZE)
    with socket.create_connection(("127.0.0.1", listener["listen_port"]), timeout=6) as conn:
        conn.sendall(b"\x05\x01\x00")
        assert read_exact(conn, 2) == b"\x05\x00"
        conn.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", PORT))
        reply = read_exact(conn, 4)
        assert reply[:3] == b"\x05\x00\x00"
        n = read_exact(conn, 1)[0] if reply[3] == 3 else {1: 4, 4: 16}[reply[3]]
        read_exact(conn, n + 2)
        with tls.wrap_socket(conn, server_hostname="exit.example") as stream:
            stream.sendall(b"POST /echo HTTP/1.0\r\nHost: exit.example\r\nContent-Length: " +
                           str(SIZE).encode() + b"\r\n\r\n" + body)
            with http.client.HTTPResponse(stream) as response:
                response.begin()
                assert response.status == 200 and response.length == SIZE
                assert response.read() == body
    print("PASS Hysteria2 HTTPS verified 256 KiB in each direction")
