"""Small TLS-only lab target. This is a measured service, never a GT producer."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
from http.cookies import SimpleCookie, CookieError
import ipaddress
import json
from pathlib import Path
import re
import secrets
import ssl
import time
import uuid
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler, make_server


SENSOR = "internal-api"
MAX_BODY = 4096
SESSION_TTL = 1800
USERNAME = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")


class Journal:
    def __init__(self, directory):
        self.directory = Path(directory)

    def append(self, name, event):
        # The service account owns this private directory; no stdout access log.
        path = self.directory / name
        with path.open("a", encoding="utf-8") as out:
            out.write(json.dumps(event, separators=(",", ":"), allow_nan=False) + "\n")
            out.flush()


class PostgresStore:
    def __init__(self, dsn):
        self.dsn = dsn

    @contextmanager
    def _connect(self):
        import psycopg2
        db = psycopg2.connect(self.dsn, connect_timeout=3)
        try:
            with db:
                yield db
        finally:
            db.close()

    def session(self, cookie, now):
        token = cookie if re.fullmatch(r"[a-zA-Z0-9_-]{43}", cookie or "") else secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self._connect() as db:
            with db.cursor() as cursor:
                cursor.execute("DELETE FROM sessions WHERE expires_epoch <= %s", (now,))
                cursor.execute("SELECT session_id, principal_id FROM sessions WHERE cookie_hash=%s AND expires_epoch>%s", (digest, now))
                row = cursor.fetchone()
                if row is None:
                    # Unknown client cookie never becomes an asserted session ID.
                    token = secrets.token_urlsafe(32)
                    digest = hashlib.sha256(token.encode()).hexdigest()
                    row = (str(uuid.uuid4()), None)
                    cursor.execute("INSERT INTO sessions VALUES (%s,%s,NULL,%s)", (digest, row[0], now + SESSION_TTL))
                return token, row[0], row[1]

    def authenticate_session(self, old_token, principal, now):
        # Rotate the bearer token and correlation ID after authentication.
        token = secrets.token_urlsafe(32)
        identifier = str(uuid.uuid4())
        with self._connect() as db:
            with db.cursor() as cursor:
                cursor.execute("DELETE FROM sessions WHERE cookie_hash=%s", (hashlib.sha256(old_token.encode()).hexdigest(),))
                cursor.execute("INSERT INTO sessions VALUES (%s,%s,%s,%s)",
                               (hashlib.sha256(token.encode()).hexdigest(), identifier, principal, now + SESSION_TTL))
        return token, identifier, principal

    def items(self, principal, identifier=None):
        with self._connect() as db:
            with db.cursor() as cursor:
                if identifier is None:
                    cursor.execute("SELECT item_id,title FROM items WHERE owner=%s ORDER BY item_id", (principal,))
                else:
                    cursor.execute("SELECT item_id,title FROM items WHERE owner=%s AND item_id=%s", (principal, identifier))
                return [{"id": row[0], "title": row[1]} for row in cursor.fetchall()]


def ldap_authenticate(username, password):
    if not USERNAME.fullmatch(username) or not isinstance(password, str) or not 1 <= len(password) <= 256:
        return False
    import ldap3
    # LDAP is loopback-only on the same INTERNAL guest. No password crosses a
    # routed LDAP connection. HTTP credentials arrive through mutual TLS.
    server = ldap3.Server("127.0.0.1", port=389, connect_timeout=3)
    connection = ldap3.Connection(server, user=f"uid={username},ou=people,dc=lab,dc=test",
                                  password=password, raise_exceptions=False,
                                  receive_timeout=3, auto_bind=False)
    try:
        return bool(connection.bind())
    finally:
        connection.unbind()


def make_app(store, journal, authenticate=ldap_authenticate, clock=time.time):
    def app(environ, start_response):
        now = clock()
        request_id = str(uuid.uuid4())
        path = environ.get("PATH_INFO", "/")
        method = environ.get("REQUEST_METHOD", "GET")
        peer = environ.get("REMOTE_ADDR", "unknown")
        # The listener also requires a trusted client certificate. Only the
        # designated DMZ peer may supply a single client-address assertion.
        forwarded = None
        if peer == "10.10.10.10":
            try:
                forwarded = str(ipaddress.ip_address(environ.get("HTTP_X_FORWARDED_FOR", "")))
            except ValueError:
                pass
        route = path if path in {"/healthz", "/api/session", "/api/login", "/api/items"} else (
            ("/api/unmatched/" if path.startswith("/api/") else "/unmatched/") + hashlib.sha256(path.encode()).hexdigest()[:24])
        item_match = re.fullmatch(r"/api/items/([1-9][0-9]{0,8})", path)
        if item_match:
            # Numeric resource IDs retain observable enumeration diversity;
            # arbitrary path bytes, queries, bodies and secrets are not logged.
            route = path
        status, result, payload = 404, "not_found", {"error": "not_found"}
        token = session_id = principal = None
        auth_attempt = None
        try:
            if peer != "10.10.10.10":
                status, result, payload = 403, "denied", {"error": "proxy_required"}
            elif path == "/healthz" and method == "GET":
                status, result, payload = 200, "success", {"status": "process_running"}
            else:
                cookie = SimpleCookie()
                try:
                    cookie.load(environ.get("HTTP_COOKIE", ""))
                except CookieError:
                    cookie = SimpleCookie()
                supplied = cookie.get("lab02_session")
                token, session_id, principal = store.session(supplied.value if supplied else None, now)
                if path == "/api/session" and method == "GET":
                    status, result, payload = 200, "success", {"authenticated": principal is not None}
                elif path == "/api/login" and method == "POST":
                    length = int(environ.get("CONTENT_LENGTH") or "0")
                    if not 0 < length <= MAX_BODY:
                        raise ValueError("body length")
                    if environ.get("CONTENT_TYPE", "").split(";", 1)[0] != "application/json":
                        raise ValueError("content type")
                    body = json.loads(environ["wsgi.input"].read(length))
                    if not isinstance(body, dict) or set(body) != {"username", "password"}:
                        raise ValueError("login fields")
                    username, password = body["username"], body["password"]
                    if not isinstance(username, str) or not USERNAME.fullmatch(username):
                        raise ValueError("username")
                    success = authenticate(username, password)
                    auth_attempt = (username, bool(success))
                    if success:
                        token, session_id, principal = store.authenticate_session(token, username, now)
                        status, result, payload = 200, "success", {"authenticated": True}
                    else:
                        status, result, payload = 401, "failure", {"error": "invalid_credentials"}
                elif method == "GET" and (path == "/api/items" or item_match):
                    if principal is None:
                        status, result, payload = 401, "denied", {"error": "authentication_required"}
                    else:
                        items = store.items(principal, int(item_match[1]) if item_match else None)
                        status = 404 if item_match and not items else 200
                        result, payload = ("success" if status == 200 else "not_found"), {"items": items}
        except (ValueError, TypeError, json.JSONDecodeError):
            status, result, payload = 400, "invalid_request", {"error": "invalid_request"}
        except Exception:
            # Database/LDAP errors never turn into an authentication success.
            # Exception details can contain service credentials; omit them.
            status, result, payload = 503, "unavailable", {"error": "service_unavailable"}
        encoded = json.dumps(payload, separators=(",", ":")).encode()
        completed = clock()
        event = {"time": now, "remote_addr": peer, "sensor_id": SENSOR,
                 "host": "api-backend.lab.test", "request_id": request_id,
                 "uri": route, "request_method": method, "status": status,
                 "body_bytes_sent": len(encoded), "request_time": max(0, completed - now)}
        if forwarded is not None:
            event["http_x_forwarded_for"] = forwarded
        journal.append("api-access.jsonl", event)
        if session_id:
            binding = {"verified": True, "authority": "application", "namespace": "lab.test",
                       "valid_from_epoch": now, "valid_until_epoch": max(now + .001, completed + .001),
                       "selector": {"sensor_id": SENSOR, "request_id": request_id}}
            if principal:
                binding.update(principal_id=principal, source_context={"identity_verified": True})
            else:
                binding.update(entity_kind="server_session", issuer_sensor_id=SENSOR,
                               server_session_id=session_id)
            journal.append("api-bindings.jsonl", binding)
        if auth_attempt:
            journal.append("iam-observations.jsonl", {"timestamp": now, "sensor_id": SENSOR,
                           "request_id": request_id, "session_id": session_id,
                           "principal_id": auth_attempt[0], "operation": "auth_attempt",
                           "result": "success" if auth_attempt[1] else "failure"})
        names = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 503: "Service Unavailable"}
        headers = [("Content-Type", "application/json"), ("Content-Length", str(len(encoded))),
                   ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")]
        if token:
            headers.append(("Set-Cookie", f"lab02_session={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}"))
        start_response(f"{status} {names[status]}", headers)
        return [encoded]
    return app


class QuietHandler(WSGIRequestHandler):
    def log_message(self, format, *args):
        pass


class TLSLabServer(WSGIServer):
    def get_request(self):
        connection, address = self.socket.accept()
        connection.settimeout(5)
        try:
            return self.tls_context.wrap_socket(connection, server_side=True), address
        except Exception:
            connection.close()
            raise


def main():
    app = make_app(PostgresStore("dbname=lab02_app user=lab02api host=/run/lab02-db port=55432"),
                   Journal("/var/log/lab02-api"))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/etc/lab02-api/server.crt", "/etc/lab02-api/server.key")
    context.load_verify_locations("/etc/lab02-api/ca.crt")
    context.verify_mode = ssl.CERT_REQUIRED
    server = make_server("10.10.30.10", 8443, app, handler_class=QuietHandler, server_class=TLSLabServer)
    server.tls_context = context
    server.serve_forever()


if __name__ == "__main__":
    main()
