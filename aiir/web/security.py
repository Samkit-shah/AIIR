"""Request-level protection: sign-in, cross-site requests, body size and response headers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import threading
import time
from collections.abc import Awaitable, Callable
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..config import LOOPBACK_HOSTS, Settings

COOKIE = "aiir_session"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
UPLOAD_FILES_PER_REQUEST = 5  # an upload may carry several files, each up to the per-file limit

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; "
        "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}


def is_ingest(path: str) -> bool:
    """OTLP endpoints, which authenticate with a project's ingest token instead of the password."""
    return path.startswith(("/otlp/", "/v1/"))


def is_machine(path: str) -> bool:
    return is_ingest(path) or path.startswith("/api/")


def is_public(path: str) -> bool:
    return is_ingest(path) or path.startswith("/static/") or path in ("/healthz", "/login")


class LoginThrottle:
    """Slows password guessing: a client gets ``limit`` failures per ``window_s`` seconds."""

    def __init__(self, limit: int = 10, window_s: float = 300, clock: Callable[[], float] = time.monotonic) -> None:
        self._limit = limit
        self._window = window_s
        self._clock = clock
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def blocked(self, client: str) -> bool:
        with self._lock:
            return len(self._recent(client)) >= self._limit

    def record_failure(self, client: str) -> None:
        with self._lock:
            if len(self._failures) > 10_000:  # bound memory under a distributed attack
                self._failures.clear()
            self._failures[client] = [*self._recent(client), self._clock()]

    def _recent(self, client: str) -> list[float]:
        cutoff = self._clock() - self._window
        recent = [t for t in self._failures.get(client, []) if t > cutoff]
        if not recent:
            self._failures.pop(client, None)
        return recent


class Authenticator:
    """One shared password. Browsers get a signed, expiring cookie; scripts use HTTP basic auth."""

    def __init__(self, settings: Settings, secret_key: bytes) -> None:
        self._password = settings.admin_password
        self._ttl = settings.session_hours * 3600
        self._secure = settings.https
        # The password is part of the key, so changing it signs everyone out.
        self._key = hmac.new(secret_key, (self._password or "").encode(), hashlib.sha256).digest()
        self.throttle = LoginThrottle()

    @property
    def enabled(self) -> bool:
        return self._password is not None

    def check_password(self, candidate: str) -> bool:
        return self._password is not None and hmac.compare_digest(candidate.encode(), self._password.encode())

    def is_signed_in(self, request: Request) -> bool:
        expires, _, signature = request.cookies.get(COOKIE, "").partition(".")
        if not expires.isdecimal() or not hmac.compare_digest(signature.encode(), self._sign(expires).encode()):
            return False
        return int(expires) > time.time()

    def sign_in(self, response: Response) -> None:
        expires = str(int(time.time()) + self._ttl)
        response.set_cookie(COOKIE, f"{expires}.{self._sign(expires)}", max_age=self._ttl, httponly=True,
                            secure=self._secure, samesite="lax")

    def sign_out(self, response: Response) -> None:
        response.delete_cookie(COOKIE, httponly=True, secure=self._secure, samesite="lax")

    def _sign(self, expires: str) -> str:
        return hmac.new(self._key, expires.encode(), hashlib.sha256).hexdigest()

    def check_basic(self, request: Request) -> bool:
        """Basic auth, throttled like the login form."""
        scheme, _, encoded = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "basic":
            return False
        client = client_address(request)
        if self.throttle.blocked(client):
            raise HTTPException(429, "Too many failed sign-ins. Try again in a few minutes.", {"Retry-After": "300"})
        try:
            _, _, password = base64.b64decode(encoded).decode().partition(":")
        except ValueError:  # not base64, or not text
            return False
        if self.check_password(password):
            return True
        self.throttle.record_failure(client)
        return False


def client_address(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def safe_next(target: str | None) -> str:
    """Only ever redirect to a path on this site after signing in."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target and target.isprintable():
        return target
    return "/"


def is_cross_site(request: Request) -> bool:
    """True for a browser request that another site made. Scripts send neither header and pass."""
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site:
        return fetch_site not in ("same-origin", "none")
    origin = request.headers.get("origin")
    return bool(origin) and urlsplit(origin).netloc != request.headers.get("host")


def _refusal(path: str, status: int, reason: str) -> Response:
    if is_machine(path):
        return JSONResponse({"detail": reason}, status_code=status)
    return PlainTextResponse(reason, status_code=status)


class BodyLimit:
    """Stops reading a request once it passes the size limit, even without a Content-Length."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self._app = app
        self._max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        limit = self._max_bytes * (UPLOAD_FILES_PER_REQUEST if scope["path"].endswith("/upload") else 1)
        declared = dict(scope["headers"]).get(b"content-length", b"")
        if declared.isdigit() and int(declared) > limit:
            await _refusal(scope["path"], 413, "Request body is too large.")(scope, receive, send)
            return
        seen = 0

        async def counted() -> Message:
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > limit:
                raise HTTPException(413, "Request body is too large.")
            return message

        await self._app(scope, counted, send)


def install(app: FastAPI, settings: Settings, auth: Authenticator) -> None:
    # Added first so it sits inside ``protect``: its 413 then reaches the app's own error handlers.
    app.add_middleware(BodyLimit, max_bytes=settings.max_upload_bytes)

    def refuse(request: Request) -> Response | None:
        path = request.url.path
        if is_ingest(path):
            return None
        if request.method not in SAFE_METHODS and is_cross_site(request):
            return _refusal(path, 403, "This request came from another site and was blocked.")
        if is_public(path):
            return None
        if auth.enabled:
            if auth.is_signed_in(request) or auth.check_basic(request):
                return None
            if path.startswith("/api/"):
                return JSONResponse({"detail": "Authentication required"}, status_code=401,
                                    headers={"WWW-Authenticate": 'Basic realm="AIIR"'})
            query = f"?{request.url.query}" if request.url.query else ""
            target = path + query if request.method in SAFE_METHODS else "/"
            return RedirectResponse(f"/login?next={quote(target, safe='/')}", status_code=303)
        # Without a password only this machine may use the UI. The check also stops DNS rebinding,
        # and a tunnel opened for telemetry from exposing the recorded sessions.
        if not settings.allow_no_auth and request.url.hostname not in LOOPBACK_HOSTS:
            return _refusal(path, 403, "AIIR has no password set, so it only answers on localhost. "
                                       "Set AIIR_ADMIN_PASSWORD to use it from other addresses.")
        return None

    @app.middleware("http")
    async def protect(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        try:
            response = refuse(request)
        except HTTPException as exc:
            response = JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
        if response is None:
            response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if settings.https:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        if not request.url.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
