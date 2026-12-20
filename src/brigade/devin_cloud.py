"""Devin Cloud (API v3) session adapter.

Uses only the Python standard library (``http.client`` and ``urllib``)
against the organization-scoped v3 session endpoints. Credentials come
from ``DEVIN_API_KEY`` and ``DEVIN_ORG_ID``; the base URL may be overridden
with ``DEVIN_API_BASE_URL`` for tests and local proxies. Exceptions are
sanitized: they never include the key, the Authorization header, a response
body, the prompt, a message, or a URL taken from a provider response.
"""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

from .cloud_observation import ProviderObservation

PROVIDER = "devin-cloud"
DEFAULT_BASE_URL = "https://api.devin.ai"
ENV_API_KEY = "DEVIN_API_KEY"
ENV_ORG_ID = "DEVIN_ORG_ID"
ENV_BASE_URL = "DEVIN_API_BASE_URL"
DEFAULT_DEADLINE = 10.0
OBSERVE_BUDGET_SECONDS = 20.0
MAX_RESPONSE_BYTES = 256 * 1024
_READ_CHUNK_BYTES = 16 * 1024
MAX_PROMPT_BYTES = 64 * 1024
MAX_MESSAGE_BYTES = 16 * 1024
MAX_TITLE_CHARS = 120
MAX_TAGS = 10
MAX_USER_TAGS = MAX_TAGS - 1  # One slot is reserved for the brigade-launch-* tag.
MAX_ACU_LIMIT = 10_000
MAX_OBSERVED_SESSIONS = 100
MAX_PULL_REQUESTS = 10
LAUNCH_TAG_PREFIX = "brigade-launch-"

_ORG_ID_RE = re.compile(r"^org-[A-Za-z0-9_-]{1,128}$")
_SESSION_BARE_RE = re.compile(r"^[0-9a-z]{6,64}$")
_SESSION_URL_RE = re.compile(r"^https://app\.devin\.ai/sessions/(?:devin-)?([0-9a-z]{6,64})/?$")
_REPO_PART = r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,99})"
_REPO_SLUG_RE = re.compile(rf"^({_REPO_PART})/({_REPO_PART})$")
_REPO_URL_RE = re.compile(rf"^https://github\.com/({_REPO_PART})/({_REPO_PART})/?$")
_PR_URL_RE = re.compile(rf"^https://github\.com/({_REPO_PART})/({_REPO_PART})/pull/([1-9][0-9]{{0,9}})$")
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}$")
_WORD_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_LOOPBACK_HOSTS = frozenset({"localhost"})

# Brigade tracker vocabulary for Devin ``status`` / ``status_detail`` pairs.
_STATUS_STATES = {
    "new": "creating",
    "claimed": "claimed",
    "resuming": "running",
    "running": "running",
    "exit": "finished",
    "error": "error",
    "suspended": "interrupted",
}
_FAILED_SUSPENSIONS = frozenset(
    {
        "usage_limit_exceeded",
        "out_of_credits",
        "out_of_quota",
        "no_quota_allocation",
        "payment_declined",
        "org_usage_limit_exceeded",
        "user_usage_limit_exceeded",
        "total_session_limit_exceeded",
        "contract_expired",
    }
)
_ACTIVE_STATES = frozenset({"creating", "claimed", "running"})
_TERMINAL_STATES = frozenset({"finished", "error", "failed", "interrupted"})


class DevinCloudError(RuntimeError):
    """Raised on Devin Cloud failures; message carries no secrets or bodies."""

    def __init__(self, message: str, *, reason: str = "provider-error") -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class DevinConfig:
    """Resolved Devin credentials. ``repr`` never shows the key."""

    api_key: str = field(repr=False)
    org_id: str
    base_url: str = DEFAULT_BASE_URL


@dataclass(frozen=True)
class LaunchResult:
    """Public launch outcome. ``agent_id`` is the Devin session id."""

    ok: bool
    agent_id: str | None = None
    run_id: str | None = None
    reason: str | None = None
    session_url: str | None = None
    launch_tag: str | None = None


def normalize_org_id(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped if _ORG_ID_RE.fullmatch(stripped) else None


def normalize_session_id(value: object) -> str | None:
    """Return the canonical ``devin-<id>`` form, or None for unsafe input.

    Accepts ``devin-<id>``, a bare ``<id>``, or an ``https://app.devin.ai/sessions/<id>`` URL.
    """
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    url = _SESSION_URL_RE.fullmatch(stripped)
    if url:
        return f"devin-{url.group(1)}"
    bare = stripped.removeprefix("devin-")
    return f"devin-{bare}" if _SESSION_BARE_RE.fullmatch(bare) else None


def session_url(session_id: str) -> str:
    """Return the canonical web URL for a validated session id."""
    canonical = normalize_session_id(session_id)
    if canonical is None:
        raise ValueError("invalid Devin session id")
    return f"https://app.devin.ai/sessions/{canonical.removeprefix('devin-')}"


def normalize_repo(repo: object) -> str | None:
    """Return ``owner/repo`` for ``owner/repo`` or a canonical GitHub URL, else None."""
    if not isinstance(repo, str):
        return None
    stripped = repo.strip()
    match = _REPO_URL_RE.fullmatch(stripped) or _REPO_SLUG_RE.fullmatch(stripped)
    if not match:
        return None
    owner, name = match.group(1), match.group(2)
    if name.endswith(".git") or ".." in owner or ".." in name:
        return None
    return f"{owner}/{name}"


def safe_pr_url(value: object, *, repo: str | None = None) -> str | None:
    """Return a canonical GitHub pull URL, optionally bound to ``repo``, else None."""
    if not isinstance(value, str):
        return None
    match = _PR_URL_RE.fullmatch(value.strip())
    if not match:
        return None
    slug = normalize_repo(f"{match.group(1)}/{match.group(2)}")
    if slug is None or (repo is not None and slug.lower() != repo.lower()):
        return None
    return f"https://github.com/{slug}/pull/{match.group(3)}"


def _safe_session_url(value: object, session_id: str) -> str | None:
    if not isinstance(value, str):
        return None
    match = _SESSION_URL_RE.fullmatch(value.strip())
    if not match or f"devin-{match.group(1)}" != session_id:
        return None
    return session_url(session_id)


def _safe_word(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    word = value.strip().lower()
    return word if _WORD_RE.fullmatch(word) else None


def normalize_state(status: object, status_detail: object = None) -> str | None:
    """Map a Devin ``status``/``status_detail`` pair onto tracker states, or None."""
    word = _safe_word(status)
    detail = _safe_word(status_detail)
    if word is None or word not in _STATUS_STATES:
        return None
    if word == "running" and detail == "finished":
        return "finished"
    if word == "suspended" and detail in _FAILED_SUSPENSIONS:
        return "failed"
    if word == "suspended" and detail == "error":
        return "error"
    return _STATUS_STATES[word]


def is_active_state(state: str | None) -> bool:
    """True for normalized states that should hold capacity."""
    return state in _ACTIVE_STATES


def is_terminal_state(state: str | None) -> bool:
    """True for normalized states that are finished, failed, or suspended."""
    return state in _TERMINAL_STATES


def normalize_base_url(value: object) -> str | None:
    """Accept ``https://host[:port]`` or loopback ``http://`` with no path, query, or userinfo."""
    if not isinstance(value, str):
        return None
    try:
        split = urllib.parse.urlsplit(value.strip())
        port = split.port
    except ValueError:
        return None
    host = (split.hostname or "").lower()
    if not host or split.username or split.password or split.query or split.fragment:
        return None
    if split.path not in ("", "/"):
        return None
    if split.scheme == "http":
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host in _LOOPBACK_HOSTS
        if not loopback:
            return None
    elif split.scheme != "https":
        return None
    netloc = f"[{host}]" if ":" in host else host
    return f"{split.scheme}://{netloc}" + (f":{port}" if port is not None else "")


def load_config(environ: Mapping[str, str] | None = None) -> DevinConfig | None:
    """Return config from the environment, None when unset, or raise on malformed values."""
    env = os.environ if environ is None else environ
    api_key = env.get(ENV_API_KEY, "").strip()
    raw_org = env.get(ENV_ORG_ID, "").strip()
    if not api_key or not raw_org:
        return None
    if any(ch.isspace() or ord(ch) < 33 or ord(ch) > 126 for ch in api_key) or len(api_key) > 512:
        raise DevinCloudError(f"{ENV_API_KEY} is malformed", reason="bad-config")
    org_id = normalize_org_id(raw_org)
    if org_id is None:
        raise DevinCloudError(f"{ENV_ORG_ID} must look like org-<id>", reason="bad-config")
    raw_base = env.get(ENV_BASE_URL, "").strip() or DEFAULT_BASE_URL
    base_url = normalize_base_url(raw_base)
    if base_url is None:
        raise DevinCloudError(f"{ENV_BASE_URL} must be an https origin or a loopback http origin", reason="bad-config")
    return DevinConfig(api_key=api_key, org_id=org_id, base_url=base_url)


def configured(environ: Mapping[str, str] | None = None) -> bool:
    """True when both credentials are present, without validating them."""
    env = os.environ if environ is None else environ
    return bool(env.get(ENV_API_KEY, "").strip() and env.get(ENV_ORG_ID, "").strip())


def _origin(url: str) -> tuple[str, str, int | None]:
    split = urllib.parse.urlsplit(url)
    try:
        port = split.port
    except ValueError:
        port = -1
    scheme = split.scheme.lower()
    return scheme, (split.hostname or "").lower(), {"http": 80, "https": 443}.get(scheme) if port is None else port


_MAX_REDIRECTS = 10
_MAX_REDIRECT_REPEATS = 4
_REDIRECT_CODES = (301, 302, 303, 307, 308)
_RESOLVER_SLOTS = threading.BoundedSemaphore(8)


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("Devin Cloud request deadline exceeded")
    return left


def _lookup(host: str, port: int, deadline: float) -> list[Any]:
    """Resolve inside the overall deadline; a worker waits only for the time left."""
    if not _RESOLVER_SLOTS.acquire(blocking=False):
        raise TimeoutError("Devin Cloud resolver busy")
    outcome: list[Any] = []
    done = threading.Event()

    def work() -> None:
        try:
            outcome.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except BaseException as error:  # noqa: BLE001 - handed to the waiting caller
            outcome.append(error)
        finally:
            _RESOLVER_SLOTS.release()
            done.set()

    try:
        threading.Thread(target=work, name="devin-cloud-resolver", daemon=True).start()
    except BaseException:
        _RESOLVER_SLOTS.release()
        raise
    if not done.wait(_remaining(deadline)):
        raise TimeoutError("Devin Cloud request deadline exceeded")
    if isinstance(outcome[0], BaseException):
        raise outcome[0]
    return outcome[0]


class _DeadlineTransport:
    """Own the live socket and abort it when the absolute deadline expires."""

    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self.expired = threading.Event()
        self._lock = threading.Lock()
        self._connection: Any = None
        self._socket: Any = None
        self._timer = threading.Timer(max(deadline - time.monotonic(), 0.0), self._abort)
        self._timer.daemon = True
        self._timer.start()

    def attach(self, connection: Any, sock: Any) -> None:
        with self._lock:
            self._connection = connection
            self._socket = sock
        if self.expired.is_set():
            self._shutdown(sock)

    @staticmethod
    def _shutdown(sock: Any) -> None:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)

    def _abort(self) -> None:
        self.expired.set()
        with self._lock:
            sock = self._socket
        if sock is not None:
            self._shutdown(sock)

    def set_timeout(self, seconds: float) -> None:
        with self._lock:
            sock = self._socket
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.settimeout(seconds)

    def release(self) -> None:
        """Close the current connection/socket, keeping the timer armed between redirects."""
        with self._lock:
            connection, sock = self._connection, self._socket
            self._connection = self._socket = None
        if connection is not None:
            with contextlib.suppress(OSError):
                connection.close()
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()

    def close(self) -> None:
        self._timer.cancel()
        self._timer.join()
        self.release()


def _connect_socket(host: str, port: int, transport: _DeadlineTransport, ssl_context: ssl.SSLContext | None) -> Any:
    last_error: OSError | None = None
    for family, socktype, proto, _, address in _lookup(host, port, transport.deadline):
        _remaining(transport.deadline)
        active: Any = None
        try:
            sock = socket.socket(family, socktype, proto)
            active = sock
            # Publish the socket before connect/TLS so the watchdog can interrupt either.
            transport.attach(None, sock)
            sock.settimeout(_remaining(transport.deadline))
            sock.connect(address)
            if ssl_context is None:
                return sock
            wrapped = ssl_context.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
            active = wrapped
            transport.attach(None, wrapped)
            wrapped.settimeout(_remaining(transport.deadline))
            wrapped.do_handshake()
            return wrapped
        except OSError as exc:
            last_error = exc
            if active is not None:
                with contextlib.suppress(OSError):
                    active.close()
            if transport.expired.is_set() or time.monotonic() >= transport.deadline:
                raise TimeoutError("Devin Cloud request deadline exceeded") from exc
    if last_error is not None:
        raise last_error
    raise OSError("no addresses for Devin Cloud host")


class _DeadlineConnection(http.client.HTTPConnection):
    """HTTP(S) connection whose socket is published to the absolute-deadline watchdog."""

    def __init__(
        self, host: str, port: int, *, transport: _DeadlineTransport, ssl_context: ssl.SSLContext | None = None
    ) -> None:
        self._transport = transport
        self._ssl_context = ssl_context
        self.default_port = 443 if ssl_context is not None else 80
        super().__init__(host, port, timeout=_remaining(transport.deadline))

    def connect(self) -> None:
        sock = _connect_socket(self.host, self.port, self._transport, self._ssl_context)
        self.sock = sock
        self._transport.attach(self, sock)


class _DeadlineResponse:
    """Bounded single-receive body reader with the transport watchdog still armed."""

    def __init__(self, response: http.client.HTTPResponse, transport: _DeadlineTransport, url: str) -> None:
        self._response = response
        self._transport = transport
        self.url = url
        self.status = response.status
        self.code = response.status
        self.reason = response.reason
        self.headers = response.headers

    def set_timeout(self, seconds: float) -> None:
        if not self._response.isclosed():
            self._transport.set_timeout(seconds)

    def read1(self, size: int) -> bytes:
        try:
            chunk = self._response.read1(size)
        except (OSError, http.client.HTTPException) as exc:
            if self._transport.expired.is_set():
                raise TimeoutError("Devin Cloud request deadline exceeded") from exc
            raise
        if self._transport.expired.is_set():
            raise TimeoutError("Devin Cloud request deadline exceeded")
        return chunk

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._response.close()
        self._transport.close()


def _default_opener(request: urllib.request.Request, timeout: float | None = None):
    """Perform one bounded HTTP(S) exchange, following only same-origin redirects."""
    deadline = getattr(request, "_brigade_deadline", None)
    if not isinstance(deadline, (int, float)):
        deadline = time.monotonic() + (DEFAULT_DEADLINE if timeout is None else timeout)
    method = request.get_method()
    url = request.full_url
    data = request.data
    headers = {
        name: value
        for name, value in request.header_items()
        if name.lower() not in ("host", "content-length", "accept-encoding", "connection")
    }
    visited: dict[str, int] = {}
    transport = _DeadlineTransport(deadline)
    context: ssl.SSLContext | None = None
    response: http.client.HTTPResponse | None = None
    connection: _DeadlineConnection | None = None
    try:
        for _ in range(_MAX_REDIRECTS + 1):
            _remaining(deadline)
            parts = urllib.parse.urlsplit(url)
            scheme = parts.scheme.lower()
            if scheme not in ("http", "https") or not parts.hostname:
                raise urllib.error.URLError("unsupported Devin Cloud URL")
            try:
                port = parts.port
            except ValueError as exc:
                raise urllib.error.URLError("invalid Devin Cloud URL") from exc
            if port is None:
                port = 443 if scheme == "https" else 80
            target = parts.path or "/"
            if parts.query:
                target += f"?{parts.query}"
            ssl_context: ssl.SSLContext | None = None
            if scheme == "https":
                if context is None:
                    context = ssl.create_default_context()
                ssl_context = context
            connection = _DeadlineConnection(parts.hostname, port, transport=transport, ssl_context=ssl_context)
            connection.connect()
            transport.set_timeout(_remaining(deadline))
            connection.request(method, target, body=data, headers={**headers, "Connection": "close"})
            transport.set_timeout(_remaining(deadline))
            response = connection.getresponse()
            if transport.expired.is_set() or time.monotonic() >= deadline:
                raise TimeoutError("Devin Cloud request deadline exceeded")
            status = response.status
            location = response.getheader("Location") or response.getheader("URI")
            if status in _REDIRECT_CODES and location:
                newurl = urllib.parse.urljoin(url, location.strip())
                if _origin(url) != _origin(newurl):
                    raise urllib.error.HTTPError(url, status, response.reason, response.headers, None)
                if not (method in ("GET", "HEAD") or (method == "POST" and status in (301, 302, 303))):
                    raise urllib.error.HTTPError(url, status, response.reason, response.headers, None)
                repeats = visited.get(newurl, 0)
                if repeats >= _MAX_REDIRECT_REPEATS or len(visited) >= _MAX_REDIRECTS:
                    raise urllib.error.HTTPError(url, status, response.reason, response.headers, None)
                visited[newurl] = repeats + 1
                with contextlib.suppress(Exception):
                    response.close()
                with contextlib.suppress(OSError):
                    connection.close()
                transport.release()
                response = None
                connection = None
                url = newurl
                if method not in ("GET", "HEAD"):
                    method = "GET"
                    data = None
                headers = {
                    name: value
                    for name, value in headers.items()
                    if name.lower() not in ("content-length", "content-type")
                }
                continue
            if not 200 <= status < 300:
                raise urllib.error.HTTPError(url, status, response.reason, response.headers, None)
            return _DeadlineResponse(response, transport, url)
        raise TimeoutError("Devin Cloud request deadline exceeded")
    except BaseException:
        if response is not None:
            with contextlib.suppress(Exception):
                response.close()
        if connection is not None:
            with contextlib.suppress(OSError):
                connection.close()
        transport.close()
        raise


def _url(config: DevinConfig, *parts: str, query: Mapping[str, Any] | None = None) -> str:
    path = "/".join(urllib.parse.quote(part, safe="") for part in ("v3", "organizations", config.org_id, *parts))
    url = f"{config.base_url}/{path}"
    if query:
        url += "?" + urllib.parse.urlencode(query, doseq=True)
    return url


def _request(config: DevinConfig, url: str, *, body: dict[str, Any] | None = None) -> urllib.request.Request:
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(url, method="GET" if body is None else "POST", data=data)
    request.add_header("Authorization", f"Bearer {config.api_key}")
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    return request


def _read_body(response: Any, expires: float) -> bytes:
    chunks: list[bytes] = []
    size = 0
    single_receive = isinstance(response, (_DeadlineResponse, http.client.HTTPResponse))
    read = response.read1 if single_receive else response.read
    while True:
        remaining = expires - time.monotonic()
        if remaining <= 0:
            raise DevinCloudError("Devin Cloud response exceeded the deadline", reason="transport-failure")
        if isinstance(response, _DeadlineResponse):
            response.set_timeout(remaining)
        chunk = read(min(_READ_CHUNK_BYTES, MAX_RESPONSE_BYTES + 1 - size))
        if not isinstance(chunk, (bytes, bytearray)):
            raise DevinCloudError("Devin Cloud response was not valid JSON", reason="bad-response")
        if time.monotonic() >= expires:
            raise DevinCloudError("Devin Cloud response exceeded the deadline", reason="transport-failure")
        if not chunk:
            return b"".join(chunks)
        chunks.append(bytes(chunk))
        size += len(chunk)
        if size > MAX_RESPONSE_BYTES:
            raise DevinCloudError("Devin Cloud response exceeded the size limit", reason="bad-response")


def _read_json(opener, request: urllib.request.Request, deadline: float) -> dict[str, Any]:
    """Return a JSON object read within ``deadline`` seconds in total; HTTP and transport errors propagate."""
    expires = time.monotonic() + deadline
    request._brigade_deadline = expires  # type: ignore[attr-defined]
    response = opener(request, timeout=deadline)
    try:
        raw = _read_body(response, expires)
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            close()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise DevinCloudError("Devin Cloud response was not valid JSON", reason="bad-response") from None
    if not isinstance(payload, dict):
        raise DevinCloudError("Devin Cloud response was not a JSON object", reason="bad-response")
    return payload


def _http_reason(code: int) -> str:
    if code in (401, 403):
        return "auth-failure"
    if code == 404:
        return "not-found"
    if code == 429:
        return "rate-limited"
    return "provider-error"


def _call(config: DevinConfig, url: str, *, body: dict[str, Any] | None = None, deadline: float, opener=None):
    try:
        return _read_json(opener or _default_opener, _request(config, url, body=body), deadline)
    except DevinCloudError:
        raise
    except urllib.error.HTTPError as exc:
        # Never read or echo the body: it may repeat the prompt or other private text.
        raise DevinCloudError(f"Devin Cloud request failed (HTTP {exc.code})", reason=_http_reason(exc.code)) from None
    except Exception:
        # Includes truncated reads (http.client.IncompleteRead): the request may have landed.
        raise DevinCloudError("Devin Cloud request failed", reason="transport-failure") from None


def sanitize_session(payload: object, *, repo: str | None = None) -> dict[str, Any] | None:
    """Keep identity, normalized state, safe URLs, and PR evidence; drop everything else."""
    if not isinstance(payload, dict):
        return None
    session_id = normalize_session_id(payload.get("session_id"))
    if session_id is None:
        return None
    status = _safe_word(payload.get("status"))
    detail = _safe_word(payload.get("status_detail"))
    row: dict[str, Any] = {
        "session_id": session_id,
        "state": normalize_state(status, detail),
        "devin_status": status,
        "status_detail": detail,
        "session_url": _safe_session_url(payload.get("url"), session_id),
    }
    if isinstance(payload.get("is_archived"), bool):
        row["is_archived"] = payload["is_archived"]
    for key in ("created_at", "updated_at"):
        value = payload.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**41:
            row[key] = value
    acus = payload.get("acus_consumed")
    if isinstance(acus, (int, float)) and not isinstance(acus, bool) and 0 <= acus < 10**7:
        row["acus_consumed"] = acus
    pulls: list[dict[str, Any]] = []
    raw_pulls = payload.get("pull_requests")
    for item in raw_pulls if isinstance(raw_pulls, list) else []:
        if len(pulls) >= MAX_PULL_REQUESTS:
            break
        url = safe_pr_url(item.get("pr_url"), repo=repo) if isinstance(item, dict) else None
        if url is not None:
            pulls.append({"url": url, "state": _safe_word(item.get("pr_state"))})
    row["pull_requests"] = pulls
    row["pr_url"] = pulls[0]["url"] if pulls else None
    return row


def get_session(config: DevinConfig, session_id: str, *, deadline: float = DEFAULT_DEADLINE, opener=None):
    """GET one session and return its sanitized row."""
    canonical = normalize_session_id(session_id)
    if canonical is None:
        raise DevinCloudError("invalid Devin session id", reason="bad-session-id")
    payload = _call(config, _url(config, "sessions", canonical), deadline=deadline, opener=opener)
    row = sanitize_session(payload)
    if row is None or row["session_id"] != canonical:
        raise DevinCloudError("Devin Cloud session response was malformed", reason="bad-response")
    return row


def validate_title(title: object) -> str | None:
    if title is None:
        return None
    if not isinstance(title, str):
        raise ValueError("bad-title")
    stripped = title.strip()
    if not 1 <= len(stripped) <= MAX_TITLE_CHARS or any(ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
        raise ValueError("bad-title")
    return stripped


def validate_tags(tags: Iterable[str] | None, *, user: bool = False) -> list[str]:
    """Validate tags; ``user`` tags leave room for the launch tag and may not use its prefix."""
    clean: list[str] = []
    for tag in tags or ():
        if not isinstance(tag, str) or not _TAG_RE.fullmatch(tag.strip()):
            raise ValueError("bad-tag")
        if user and tag.strip().startswith(LAUNCH_TAG_PREFIX):
            raise ValueError("bad-tag")
        if tag.strip() not in clean:
            clean.append(tag.strip())
    if len(clean) > (MAX_USER_TAGS if user else MAX_TAGS):
        raise ValueError("bad-tag")
    return clean


def validate_max_acu_limit(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_ACU_LIMIT:
        raise ValueError("bad-max-acu-limit")
    return value


def _validate_text(text: object, limit: int, reason: str) -> str:
    if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > limit:
        raise ValueError(reason)
    return text


def build_create_body(
    *,
    prompt: str,
    repo: str,
    title: str | None = None,
    tags: Iterable[str] = (),
    max_acu_limit: int | None = None,
    launch_tag: str | None = None,
) -> dict[str, Any]:
    """Validate launch inputs and return the POST body; raises ValueError(reason)."""
    body: dict[str, Any] = {"prompt": _validate_text(prompt, MAX_PROMPT_BYTES, "bad-prompt")}
    slug = normalize_repo(repo)
    if slug is None:
        raise ValueError("bad-repo")
    body["repos"] = [slug]
    clean_title = validate_title(title)
    if clean_title is not None:
        body["title"] = clean_title
    clean_tags = validate_tags([*validate_tags(tags, user=True), *([launch_tag] if launch_tag else [])])
    if clean_tags:
        body["tags"] = clean_tags
    limit = validate_max_acu_limit(max_acu_limit)
    if limit is not None:
        body["max_acu_limit"] = limit
    return body


def _register_bound_launch(
    register_target: Path | None,
    *,
    session_id: str,
    label: str | None,
    prompt_hash: str,
    lease_holder: str | None,
    repo: str,
    launch_tag: str,
) -> bool:
    """Persist bound IDs and the private holder. Never raise back into launch."""
    if register_target is None:
        return True
    from . import cloud_tracker

    resolved = label.strip() if isinstance(label, str) and label.strip() else None
    try:
        cloud_tracker.register(
            Path(register_target),
            provider=PROVIDER,
            task_id=session_id,
            label=resolved or cloud_tracker.lease_label(PROVIDER, repo, prompt_hash),
            prompt_hash=prompt_hash,
            expected_artifact={"kind": "diff"},
            lease_holder=lease_holder,
            devin_launch={"repo": repo, "launch_tag": launch_tag},
        )
    except Exception:
        return False
    return True


def launch_session(
    config: DevinConfig,
    *,
    repo: str,
    prompt: str,
    title: str | None = None,
    tags: Iterable[str] = (),
    max_acu_limit: int | None = None,
    deadline: float = DEFAULT_DEADLINE,
    opener=None,
    register_target: Path | None = None,
    label: str | None = None,
) -> LaunchResult:
    """Admit a hub lease, create a Devin session, bind it, and register it.

    The v3 create endpoint has no idempotency key, so every launch carries a
    unique ``brigade-launch-<hex>`` tag. When the outcome is ambiguous (timeout,
    transport error, malformed response) the lease is held and the result reports
    ``uncertain`` with that tag so the session can be found and adopted. A
    provider HTTP error releases the unbound lease as ``submit-failed``.
    """
    from . import cloud_tracker, cursor_cloud, fleet_client

    launch_tag = f"{LAUNCH_TAG_PREFIX}{uuid4().hex[:16]}"
    try:
        body = build_create_body(
            prompt=prompt, repo=repo, title=title, tags=tags, max_acu_limit=max_acu_limit, launch_tag=launch_tag
        )
    except ValueError as exc:
        return LaunchResult(ok=False, reason=str(exc))
    slug = body["repos"][0]
    if not cursor_cloud._preflight_registry(register_target):  # noqa: SLF001 - shared durability probe
        return LaunchResult(ok=False, reason="registry-unwritable")

    prompt_hash = cloud_tracker.prompt_hash(prompt)
    admit = fleet_client.admit_cloud(
        PROVIDER,
        repo=f"https://github.com/{slug}",
        label=cloud_tracker.lease_label(PROVIDER, slug, prompt_hash),
        prompt_hash=prompt_hash,
        ttl_seconds=300,
    )
    if not admit.granted:
        return LaunchResult(ok=False, reason=admit.reason)
    lease_id = admit.lease.get("lease_id") if isinstance(admit.lease, dict) else None
    if not isinstance(lease_id, str):
        return LaunchResult(ok=False, reason="no-lease")
    holder = admit.holder

    try:
        payload = _call(config, _url(config, "sessions"), body=body, deadline=deadline, opener=opener)
    except DevinCloudError as exc:
        if exc.reason in {"auth-failure", "not-found", "rate-limited", "provider-error"}:
            fleet_client.release_cloud(lease_id, state="submit-failed", holder=holder)
            return LaunchResult(ok=False, reason="submit-failed", launch_tag=launch_tag)
        return LaunchResult(ok=False, reason="uncertain", launch_tag=launch_tag)

    session_id = normalize_session_id(payload.get("session_id"))
    if session_id is None:
        return LaunchResult(ok=False, reason="uncertain", launch_tag=launch_tag)
    url = _safe_session_url(payload.get("url"), session_id)
    bind = fleet_client.bind_cloud(
        lease_id,
        provider_task_id=session_id,
        artifact_ref=session_id,
        holder=holder,
        ttl_seconds=fleet_client.CLOUD_BOUND_TTL_SECONDS,
    )
    if not bind.granted:
        return LaunchResult(ok=False, reason="bind-failed", agent_id=session_id, session_url=url, launch_tag=launch_tag)
    if not _register_bound_launch(
        register_target,
        session_id=session_id,
        label=label,
        prompt_hash=prompt_hash,
        lease_holder=holder,
        repo=slug,
        launch_tag=launch_tag,
    ):
        return LaunchResult(
            ok=False, reason="tracking-failed", agent_id=session_id, session_url=url, launch_tag=launch_tag
        )
    return LaunchResult(ok=True, agent_id=session_id, reason="ok", session_url=url, launch_tag=launch_tag)


def _same_session(payload: dict[str, Any], canonical: str) -> dict[str, Any]:
    row = sanitize_session(payload)
    if row is None and "session_id" not in payload:
        return {"session_id": canonical, "state": None}
    if row is None or row["session_id"] != canonical:
        raise DevinCloudError("Devin Cloud session response was malformed", reason="bad-response")
    return row


def send_message(
    config: DevinConfig, session_id: str, message: str, *, deadline: float = DEFAULT_DEADLINE, opener=None
) -> dict[str, Any]:
    """POST a bounded follow-up message; resumes a suspended session. Returns the sanitized row."""
    canonical = normalize_session_id(session_id)
    if canonical is None:
        raise DevinCloudError("invalid Devin session id", reason="bad-session-id")
    try:
        text = _validate_text(message, MAX_MESSAGE_BYTES, "bad-message")
    except ValueError:
        raise DevinCloudError("Devin message must be non-empty and at most 16 KiB", reason="bad-message") from None
    payload = _call(
        config,
        _url(config, "sessions", canonical, "messages"),
        body={"message": text},
        deadline=deadline,
        opener=opener,
    )
    return _same_session(payload, canonical)


def archive_session(
    config: DevinConfig, session_id: str, *, deadline: float = DEFAULT_DEADLINE, opener=None
) -> dict[str, Any]:
    """POST archive: marks the session archived and puts it to sleep. Nothing is deleted."""
    canonical = normalize_session_id(session_id)
    if canonical is None:
        raise DevinCloudError("invalid Devin session id", reason="bad-session-id")
    payload = _call(config, _url(config, "sessions", canonical, "archive"), body={}, deadline=deadline, opener=opener)
    return _same_session(payload, canonical)


def probe(config: DevinConfig, *, deadline: float = DEFAULT_DEADLINE, opener=None) -> str | None:
    """Check credentials with ``GET /v3/self``; return None or a sanitized reason. Never creates a session."""
    try:
        payload = _call(config, f"{config.base_url}/v3/self", deadline=deadline, opener=opener)
    except DevinCloudError as exc:
        return exc.reason
    principal = payload.get("principal_type")
    if principal == "service_user":
        org = payload.get("org_id")
    elif principal == "pat_user":
        # A PAT runs sessions in devin_sessions_org_id, not its billing or enterprise org.
        org = payload.get("devin_sessions_org_id")
    else:
        return "bad-response"
    if not isinstance(org, str) or org != config.org_id:
        return "org-mismatch"
    return None


def observe(
    session_ids: Iterable[str],
    *,
    config: DevinConfig | None = None,
    deadline: float | None = None,
    check_credentials: bool = False,
    opener=None,
) -> ProviderObservation:
    """Read registered sessions one by one within an absolute monotonic deadline.

    Only sessions Brigade registered are read, so a key without org-wide view
    rights still works. A 404 counts as an observed absence. With no registered
    sessions no request is made unless ``check_credentials`` asks for a probe.
    """
    if config is None:
        try:
            config = load_config()
        except DevinCloudError as exc:
            return ProviderObservation(False, False, exc.reason, {})
    if config is None:
        return ProviderObservation(False, False, "unconfigured", {})
    expires = time.monotonic() + OBSERVE_BUDGET_SECONDS if deadline is None else deadline
    ids: list[str] = []
    for raw in session_ids:
        canonical = normalize_session_id(raw)
        if canonical and canonical not in ids:
            ids.append(canonical)
    truncated = len(ids) > MAX_OBSERVED_SESSIONS
    ids = ids[:MAX_OBSERVED_SESSIONS]
    if check_credentials:
        probe_reason = probe(
            config, deadline=max(0.1, min(DEFAULT_DEADLINE, expires - time.monotonic())), opener=opener
        )
        if probe_reason is not None:
            return ProviderObservation(
                True, probe_reason not in {"auth-failure", "transport-failure"}, probe_reason, {}
            )
    tasks: dict[str, dict[str, Any]] = {}
    reason: str | None = "page-limit" if truncated else None
    for session_id in ids:
        remaining = min(DEFAULT_DEADLINE, expires - time.monotonic())
        if remaining <= 0:
            reason = "provider-timeout"
            break
        try:
            tasks[session_id] = get_session(config, session_id, deadline=remaining, opener=opener)
        except DevinCloudError as exc:
            if exc.reason == "not-found":
                continue
            if exc.reason in {"auth-failure", "transport-failure"} and not tasks:
                return ProviderObservation(True, False, exc.reason, {})
            reason = exc.reason
            break
    return ProviderObservation(True, True, reason, tasks, complete=reason is None)


def registration_fields(
    *,
    task_id: str | None,
    session_id: str | None,
    repo: str | None,
    launch_tag: str | None = None,
) -> dict[str, Any]:
    """Validate Devin registry identity and return the fields to persist; raises ValueError."""
    supplied = [normalize_session_id(value) for value in (task_id, session_id) if value is not None]
    if None in supplied:
        raise ValueError("Devin task id must be a Devin session id (devin-<id>) or session URL")
    identities = set(supplied)
    if len(identities) > 1:
        raise ValueError("Devin --task-id and --session-id name different sessions")
    fields: dict[str, Any] = {"task_id": next(iter(identities), None), "session_id": None}
    if fields["task_id"] is not None:
        fields["session_url"] = session_url(fields["task_id"])
    if repo is not None:
        slug = normalize_repo(repo)
        if slug is None:
            raise ValueError("Devin --repo must be owner/repo or https://github.com/owner/repo")
        fields["repo"] = slug
    if launch_tag is not None:
        if not re.fullmatch(rf"{LAUNCH_TAG_PREFIX}[0-9a-f]{{16}}", launch_tag):
            raise ValueError("invalid Devin launch tag")
        fields["launch_tag"] = launch_tag
    return fields


def provider_pr_urls(entry: Mapping[str, Any], provider_info: object) -> list[str]:
    """Return trusted PR URLs for a registry row, bound to its repo when one is recorded."""
    repo = normalize_repo(entry.get("repo")) if entry.get("repo") is not None else None
    urls: list[str] = []
    pulls = provider_info.get("pull_requests") if isinstance(provider_info, dict) else None
    saved = entry.get("pr_urls")
    candidates = [
        entry.get("pr_url"),
        *(saved if isinstance(saved, list) else []),
        *[p.get("url") for p in pulls or [] if isinstance(p, dict)],
    ]
    for raw in candidates:
        url = safe_pr_url(raw, repo=repo)
        if url is not None and url not in urls:
            urls.append(url)
    return urls
