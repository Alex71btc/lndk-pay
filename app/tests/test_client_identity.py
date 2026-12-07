import http.client
import json
import socket
import threading
import time
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import uvicorn
from starlette.requests import Request
from backend.client_identity import client_ip, parse_trusted_proxies, transport_peer


def request(peer, *xff):
    return Request({"type": "http", "client": (peer, 12345) if peer else None,
                    "headers": [(b"x-forwarded-for", v.encode()) for v in xff]})


@contextmanager
def live_uvicorn(app):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, proxy_headers=False, lifespan="off", log_level="critical"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 5
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(.01)
        if not server.started:
            raise RuntimeError("test Uvicorn did not start")
        yield port
    finally:
        server.should_exit = True
        thread.join(5)
        sock.close()
        if thread.is_alive():
            raise RuntimeError("test Uvicorn did not stop")


class ClientIdentityTests(unittest.TestCase):
    def test_default_and_untrusted_peer_ignore_all_forwarding(self):
        for value in ("", "198.51.100.10", "garbage", "198.51.100.20, 127.0.0.1"):
            self.assertEqual(client_ip(request("127.0.0.1", value), frozenset()), "127.0.0.1")
            self.assertEqual(client_ip(request("192.0.2.1", value), frozenset({"127.0.0.1"})), "192.0.2.1")
        self.assertEqual(client_ip(request(None, "198.51.100.1"), frozenset()), "unknown")

    def test_exact_trust_and_normalization(self):
        self.assertEqual(parse_trusted_proxies(" 127.0.0.2, ::ffff:192.0.2.1, 2001:0db8::1 "),
                         {"127.0.0.2", "192.0.2.1", "2001:db8::1"})
        for invalid in ("*", "0.0.0.0/0", "10.0.0.0/8", "::/0", "localhost", "127.0.0.1,", "fe80::1%eth0", "0.0.0.0", "::"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                parse_trusted_proxies(invalid)
        self.assertEqual(transport_peer(request("::ffff:192.0.2.1")), "192.0.2.1")

    def test_trusted_suffix_and_duplicate_field_order(self):
        trusted = parse_trusted_proxies("127.0.0.2,192.0.2.10")
        for req in (request("127.0.0.2", "garbage, 198.51.100.7, 192.0.2.10"),
                    request("127.0.0.2", "203.0.113.1", "198.51.100.7,192.0.2.10"),
                    request("::ffff:127.0.0.2", "198.51.100.7,::ffff:192.0.2.10")):
            self.assertEqual(client_ip(req, trusted), "198.51.100.7")
        self.assertEqual(client_ip(request("127.0.0.2", "2001:0db8::2"), trusted), "2001:db8::2")

    def test_missing_invalid_all_trusted_and_oversized_suffix(self):
        trusted = parse_trusted_proxies("127.0.0.2,192.0.2.10")
        for value in ("", "198.51.100.7, invalid", "198.51.100.7,", "192.0.2.10", "198.51.100.7:123", "fe80::1%eth0", "x"*2049, ",".join(["192.0.2.10"]*17)):
            with self.subTest(value=value[:60]):
                self.assertEqual(client_ip(request("127.0.0.2", value), trusted), "127.0.0.2")

    def test_real_socket_and_appending_proxy(self):
        trusted = parse_trusted_proxies("127.0.0.2")

        async def app(scope, receive, send):
            req = Request(scope)
            body = json.dumps([transport_peer(req), client_ip(req, trusted), scope["scheme"]]).encode()
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": body})

        with live_uvicorn(app) as port:
            class Proxy(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    upstream = http.client.HTTPConnection("127.0.0.1", port, timeout=3, source_address=("127.0.0.2", 0))
                    try:
                        # A controlled proxy appends its real peer, preserving
                        # all incoming XFF fields in order.
                        xff = ",".join([*(self.headers.get_all("X-Forwarded-For") or []), self.client_address[0]])
                        upstream.request("GET", "/", headers={"X-Forwarded-For": xff, "X-Forwarded-Proto": "https"})
                        resp = upstream.getresponse()
                        body = resp.read()
                        self.send_response(resp.status)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    finally:
                        upstream.close()

            proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
            thread = threading.Thread(target=proxy.serve_forever, daemon=True)
            thread.start()
            try:
                for target, expected in ((port, ["127.0.0.1", "127.0.0.1", "http"]),
                                         (proxy.server_port, ["127.0.0.2", "127.0.0.1", "http"])):
                    conn = http.client.HTTPConnection("127.0.0.1", target, timeout=3)
                    try:
                        conn.putrequest("GET", "/")
                        conn.putheader("X-Forwarded-For", "198.51.100.9")
                        conn.putheader("X-Forwarded-For", "203.0.113.8")
                        conn.putheader("X-Forwarded-Proto", "https")
                        conn.endheaders()
                        self.assertEqual(json.loads(conn.getresponse().read()), expected)
                    finally:
                        conn.close()
            finally:
                proxy.shutdown()
                proxy.server_close()
                thread.join(5)
