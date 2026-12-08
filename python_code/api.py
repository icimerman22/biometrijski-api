import json
import secrets
from contextlib import closing, contextmanager
from hashlib import sha256
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Empty
from socket import create_connection
from ssl import SSLError
from threading import Thread
from time import time

from .security import BASELINE_API, CHALLENGE_API, MTLS_API, TIMESTAMP_API, Reply, json_bytes, reject
from .tls import HOST


MAX_BODY = 8192
TIMEOUT = 5
MTLS_ROUTES = {
    "/match": (MTLS_API, "match"),
    "/challenge": (CHALLENGE_API, "issue"),
    "/verify": (CHALLENGE_API, "verify"),
    "/verify-timestamp": (TIMESTAMP_API, "verify_timestamp"),
}
HTTP_ROUTES = {"/match": (BASELINE_API, "match")}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, _format, *_args):
        # Aplikacijski zapis koristi vlastite strukturirane događaje.
        return

    def do_POST(self):
        reply = self._dispatch()
        if reply.status >= 400:
            self.close_connection = True
        self._send(reply)

    def _dispatch(self):
        if self.path not in self.server.routes:
            return reject(self.server.transport, "http", 404, "unknown_route")
        variant, method = self.server.routes[self.path]
        route = self.path[1:]
        lengths = self.headers.get_all("Content-Length", [])
        if (
            self.headers.get("Transfer-Encoding") is not None
            or len(lengths) != 1
            or not lengths[0].isascii()
            or not lengths[0].isdecimal()
            or len(lengths[0]) > 8
        ):
            return reject(variant, route, 400, "invalid_content_length")
        length = int(lengths[0])
        if length > MAX_BODY:
            return reject(variant, route, 413, "body_too_large")
        try:
            payload = self.rfile.read(length)
        except TimeoutError:
            return reject(variant, route, 408, "read_timeout")
        if len(payload) != length:
            return reject(variant, route, 400, "invalid_content_length")
        if self.headers.get_content_type() != "application/json":
            return reject(variant, route, 415, "invalid_content_type")

        try:
            data = json.loads(payload)
        except (ValueError, RecursionError):
            data = None
        client = None
        if self.server.tls_context is not None:
            certificate = self.connection.getpeercert(binary_form=True)
            client = sha256(certificate).hexdigest()
        return getattr(self.server.service, method)(data, client)

    def _send(self, reply):
        payload = json_bytes(reply.body)
        self.send_response(reply.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)


class LocalServer(ThreadingHTTPServer):
    allow_reuse_address = False
    allow_reuse_port = False

    def __init__(self, service, tls_context, handshake_failures):
        self.service = service
        self.tls_context = tls_context
        self.handshake_failures = handshake_failures
        self.routes = HTTP_ROUTES if tls_context is None else MTLS_ROUTES
        self.transport = BASELINE_API if tls_context is None else MTLS_API
        super().__init__((HOST, 0), Handler)

    def finish_request(self, request, client_address):
        request.settimeout(TIMEOUT)
        if self.tls_context is None:
            super().finish_request(request, client_address)
            return
        try:
            connection = self.tls_context.wrap_socket(request, server_side=True)
        except SSLError as error:
            reason = (
                "client_certificate_required" if error.reason == "PEER_DID_NOT_RETURN_A_CERTIFICATE"
                else "tls_handshake_failed"
            )
            reject(MTLS_API, "transport", None, reason)
            if self.handshake_failures is not None:
                self.handshake_failures.put(reason)
            return
        except OSError:
            return
        with connection:
            super().finish_request(connection, client_address)


@contextmanager
def temporary_server(service, context=None, *, handshake_failures=None):
    """Pokreće privremeni lokalni API na portu koji dodijeli operacijski sustav."""
    with LocalServer(service, context, handshake_failures) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def _post(connection, route, payload):
    connection.request(
        "POST", route, body=payload,
        headers={"Content-Type": "application/json"},
    )
    response = connection.getresponse()
    return Reply(response.status, json.loads(response.read()))


def login(variant, port, context, person, features):
    if variant == BASELINE_API:
        connection = HTTPConnection(HOST, port, timeout=TIMEOUT)
    elif variant in MTLS_ROUTES_VARIANTS and context is not None:
        connection = HTTPSConnection(HOST, port, timeout=TIMEOUT, context=context)
    else:
        raise ValueError("Za ovu varijantu potreban je odgovarajući TLS kontekst.")

    data = {"person": person, "features": features}
    with closing(connection):
        if variant == CHALLENGE_API:
            challenge = _post(connection, "/challenge", json_bytes({"person": person}))
            if challenge.status != 200:
                return challenge
            data["nonce"] = challenge.body["nonce"]
            return _post(connection, "/verify", json_bytes(data))
        if variant == TIMESTAMP_API:
            data.update(nonce=secrets.token_hex(16), timestamp=int(time()))
            return _post(connection, "/verify-timestamp", json_bytes(data))
        return _post(connection, "/match", json_bytes(data))


MTLS_ROUTES_VARIANTS = {variant for variant, _ in MTLS_ROUTES.values()}


def check_client_auth(port, context, handshake_failures):
    """Čita poslužiteljski ishod rukovanja bez slanja HTTP zahtjeva."""
    try:
        with create_connection((HOST, port), timeout=TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=HOST) as connection:
                # TLS 1.3 klijentu može javiti odbijanje tek pri prvom čitanju.
                connection.recv(1)
    except (SSLError, TimeoutError, ConnectionError):
        # Klijent na Windowsu može dobiti reset veze prije čitanja TLS upozorenja.
        pass
    try:
        reason = handshake_failures.get(timeout=TIMEOUT)
    except Empty:
        reason = "tls_rejection_unconfirmed"
    return Reply(None, {"accepted": False, "reason": reason})
