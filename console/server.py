"""Local web server for the AgentWatch console. Loopback only, standard library only.

Run from the project root (Windows PowerShell):

    py -3.11 -B console\\server.py --open

GET requests only read. Nothing runs until the page POSTs an explicit run, comparison or audit
action, and every POST must be JSON, come from this page's origin, and name this server's host.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import traceback
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
if __package__ in (None, ""):  # run as a script: make the project importable
    sys.path.insert(0, str(ROOT))

from console.engine import ConflictError, InputError, NotFound, Session  # noqa: E402

STATIC = Path(__file__).resolve().parent / "static"
FILES = {  # the only files served; no path from a request ever reaches the file system
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
MAX_BODY = 256 * 1024
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")  # fmt: skip
_RUN = re.compile(r"^/api/runs/([A-Za-z0-9-]{1,64})(?:/(verify|replay|tamper))?$")


def _strict_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("numbers must be finite")
    return value


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def parse_json(body: bytes) -> Any:
    """Strict JSON: UTF-8, finite numbers only, no NaN or Infinity."""
    return json.loads(body.decode("utf-8"), parse_float=_strict_float, parse_constant=_no_constant)


class Handler(BaseHTTPRequestHandler):
    server_version = "AgentWatchConsole"
    sys_version = ""
    timeout = 30  # drop idle or slow connections

    # Responses.

    def _headers(self, status: int, content_type: str, length: int) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _json(self, status: int, value: Any) -> None:
        body = json.dumps(value, ensure_ascii=True, allow_nan=False).encode("ascii")
        self._headers(status, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    def _error(self, status: HTTPStatus, message: str) -> None:
        self._json(status, {"error": status.phrase, "message": message})

    # Request checks.

    def _host_ok(self) -> bool:
        if self.headers.get("Host") in self.server.allowed_hosts:  # type: ignore[attr-defined]
            return True
        self._error(HTTPStatus.FORBIDDEN, "This console only answers requests addressed to 127.0.0.1 or localhost.")
        return False

    def _post_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.server.allowed_origins:  # type: ignore[attr-defined]
            self._error(HTTPStatus.FORBIDDEN, "Requests from other origins are refused.")
            return False
        if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
            self._error(HTTPStatus.FORBIDDEN, "Cross-site requests are refused.")
            return False
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Send JSON (Content-Type: application/json).")
            return False
        return True

    def _body(self) -> Any:
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._error(HTTPStatus.LENGTH_REQUIRED, "Content-Length is required.")
            return _NO_BODY
        if length < 0 or length > MAX_BODY:
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"Requests are limited to {MAX_BODY} bytes.")
            return _NO_BODY
        try:
            return parse_json(self.rfile.read(length))
        except (ValueError, RecursionError):
            self._error(HTTPStatus.BAD_REQUEST, "The request body is not valid JSON.")
            return _NO_BODY

    # Methods.

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        if not self._host_ok():
            return
        path = urlsplit(self.path).path
        session: Session = self.server.session  # type: ignore[attr-defined]
        if path in FILES:
            name, content_type = FILES[path]
            body = (STATIC / name).read_bytes()
            self._headers(HTTPStatus.OK, content_type, len(body))
            self.wfile.write(body)
            return
        self._dispatch(path, "GET", {
            "/api/meta": session.meta,
            "/api/session": session.summary,
            "/api/runs": lambda: {"runs": session.list_runs()},
        })  # fmt: skip

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        if not self._host_ok() or not self._post_ok():
            return
        body = self._body()
        if body is _NO_BODY:
            return
        path = urlsplit(self.path).path
        session: Session = self.server.session  # type: ignore[attr-defined]
        self._dispatch(path, "POST", {
            "/api/run": lambda: session.run(body),
            "/api/compare": lambda: session.compare(body),
        }, body)  # fmt: skip

    def _dispatch(self, path: str, method: str, routes: dict[str, Any], body: Any = None) -> None:
        """Route a request. Each route is a function, so nothing runs before its path matches."""
        session: Session = self.server.session  # type: ignore[attr-defined]
        handler = routes.get(path)
        match = _RUN.match(path)
        if handler is None and match:
            run_id, action = match.groups()
            if method == "GET" and action is None:
                handler = lambda: session.run_detail(run_id)  # noqa: E731
            elif method == "POST" and action == "verify":
                handler = lambda: session.verify(run_id)  # noqa: E731
            elif method == "POST" and action == "replay":
                handler = lambda: session.replay(run_id)  # noqa: E731
            elif method == "POST" and action == "tamper":
                handler = lambda: session.tamper(run_id, body)  # noqa: E731
            else:
                self._error(HTTPStatus.METHOD_NOT_ALLOWED, "That action needs a different method.")
                return
        if handler is None:
            other = "POST" if method == "GET" else "GET"
            known = path in {"/api/run", "/api/compare"} if method == "GET" else path in {"/api/meta", "/api/session", "/api/runs"}
            if known:
                self._error(HTTPStatus.METHOD_NOT_ALLOWED, f"Use {other} for {path}.")
            else:
                self._error(HTTPStatus.NOT_FOUND, "Not found.")
            return
        try:
            self._json(HTTPStatus.OK, handler())
        except ConflictError as error:
            self._error(HTTPStatus.CONFLICT, str(error))
        except InputError as error:
            self._error(HTTPStatus.BAD_REQUEST, str(error))
        except NotFound:
            self._error(HTTPStatus.NOT_FOUND, "No such run in this session.")
        except Exception:  # noqa: BLE001 - never leak internals to the page
            traceback.print_exc()
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "The console hit an unexpected error. See the terminal.")

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - http.server signature
        sys.stderr.write(("%s %s\n" % (self.log_date_time_string(), format % args)).encode("ascii", "replace").decode())


_NO_BODY = object()


def make_server(session: Session, port: int = 8765) -> ThreadingHTTPServer:
    """Bind to 127.0.0.1 only. Port 0 picks a free port."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    bound = server.server_address[1]
    server.session = session  # type: ignore[attr-defined]
    server.allowed_hosts = {f"127.0.0.1:{bound}", f"localhost:{bound}"}  # type: ignore[attr-defined]
    server.allowed_origins = {f"http://127.0.0.1:{bound}", f"http://localhost:{bound}"}  # type: ignore[attr-defined]
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AgentWatch security console (local, loopback only).")
    parser.add_argument("--port", type=int, default=8765, help="port on 127.0.0.1 (default 8765)")
    parser.add_argument("--open", action="store_true", help="open the console in the default browser")
    parser.add_argument("--keep-logs", action="store_true", help="keep this session's event logs after exit")
    args = parser.parse_args(argv)
    session = Session(keep=args.keep_logs)
    try:
        server = make_server(session, args.port)
    except OSError as error:
        session.close()
        print(f"Could not listen on 127.0.0.1:{args.port} ({error.strerror}). Try --port {args.port + 1}.")
        return 1
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    # flush: when output goes to a pipe or a file, Python would otherwise hold these lines back
    print(f"AgentWatch console: {url}  (loopback only; press Ctrl+C to stop)", flush=True)
    print(f"Session event logs: {session.root}  ({'kept' if args.keep_logs else 'removed'} on exit)", flush=True)
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopping.")
    finally:
        server.server_close()
        session.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
