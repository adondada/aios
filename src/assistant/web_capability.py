"""Consent-bound, SSRF-resistant web search and text retrieval.

The local model never receives a socket or a general HTTP client.  A trusted
broker constructs one of the narrow request objects below, obtains consent from
the UI, and hands the request plus its one-use grant to :class:`WebCapability`.

Only the broker-owned default resolver and transport touch the network.  Both
interfaces are injectable so the security policy can be tested without network
access and so a resolved address is pinned all the way through the TLS connect.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import queue
import re
import secrets
import socket
import ssl
import threading
import time
from typing import BinaryIO, Protocol, TypeAlias
import unicodedata
from urllib.parse import quote, urlencode, urljoin, urlsplit, urlunsplit
import zlib


WEB_PROTOCOL_VERSION = 1
DEFAULT_USER_AGENT = "AIOS-WebBroker/1"
MAX_URL_BYTES = 4_096
MAX_QUERY_BYTES = 1_024
MAX_PROVIDER_BYTES = 4_096
MAX_SEARCH_JSON_BYTES = 1_048_576
MAX_SEARCH_RESULTS_IN = 100
MAX_SEARCH_RESULTS = 10
MAX_RESULT_TITLE_BYTES = 512
MAX_RESULT_SNIPPET_BYTES = 4_096
MAX_HEADER_BYTES = 65_536
MAX_HEADER_COUNT = 100
MAX_RESOLVED_ADDRESSES = 16

TEXT_CONTENT_TYPES = frozenset(
    {
        "application/json",
        "application/xhtml+xml",
        "text/csv",
        "text/html",
        "text/markdown",
        "text/plain",
    }
)
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

_TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEX_HOST_LABEL_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_PERCENT_ESCAPE_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_CHARSET_RE = re.compile(
    r"(?:^|;)\s*charset\s*=\s*(?:\"([^\"]*)\"|([^;\s]*))",
    re.IGNORECASE,
)
_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")


class WebCapabilityError(RuntimeError):
    """A bounded failure with a stable, non-secret error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class WebValidationError(WebCapabilityError, ValueError):
    """A request, provider, URL, or response violated the narrow schema."""


class ConsentError(WebCapabilityError, PermissionError):
    """Web access was attempted without a matching live one-use grant."""


class WebNetworkError(WebCapabilityError):
    """Resolution, TLS, HTTP, timeout, or resource policy failed."""


def _fail_validation(code: str, message: str) -> WebValidationError:
    return WebValidationError(code, message)


def _ensure_exact_keys(
    value: object,
    *,
    keys: frozenset[str],
    field_name: str,
) -> Mapping[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise _fail_validation("invalid_schema", f"{field_name} must be an object")
    actual = frozenset(value)
    if actual != keys:
        raise _fail_validation(
            "invalid_schema",
            f"{field_name} fields do not match the supported schema",
        )
    return value


def _contains_forbidden_url_character(value: str) -> bool:
    return any(
        character == "\\"
        or character.isspace()
        or unicodedata.category(character) in {"Cc", "Cf"}
        for character in value
    )


def _normalize_component(value: str, *, safe: str) -> str:
    index = 0
    while index < len(value):
        if value[index] == "%":
            if index + 2 >= len(value) or not all(
                character in "0123456789abcdefABCDEF"
                for character in value[index + 1 : index + 3]
            ):
                raise _fail_validation("invalid_url", "URL contains an invalid percent escape")
            index += 3
            continue
        index += 1
    encoded = quote(value, safe=safe + "%", encoding="utf-8", errors="strict")

    def canonical_escape(match: re.Match[str]) -> str:
        number = int(match.group(1), 16)
        character = chr(number)
        if character in _UNRESERVED:
            return character
        return f"%{number:02X}"

    return _PERCENT_ESCAPE_RE.sub(canonical_escape, encoded)


def _validate_public_address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise _fail_validation("invalid_address", "resolver returned an invalid IP address") from exc
    if isinstance(address, ipaddress.IPv6Address):
        # IPv4 transition encodings have repeatedly caused policy disagreements
        # between parsers and kernels.  This deliberately narrow first version
        # rejects them, including otherwise-public mapped addresses.
        if (
            address.ipv4_mapped is not None
            or address.sixtofour is not None
            or address.teredo is not None
            or address in _NAT64_WELL_KNOWN
            or address in _NAT64_LOCAL
        ):
            raise _fail_validation(
                "unsafe_address",
                "IPv4 transition and mapped IPv6 destinations are not permitted",
            )
    if not address.is_global:
        raise _fail_validation("unsafe_address", "destination is not a public IP address")
    return address


def _normalize_host(raw_host: str) -> str:
    if not raw_host or "%" in raw_host:
        raise _fail_validation("invalid_host", "URL host is missing or ambiguous")
    host = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not host or host.endswith("."):
        raise _fail_validation("invalid_host", "URL host is malformed")

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        return str(_validate_public_address(str(literal)))

    if ":" in host:
        raise _fail_validation("invalid_host", "IPv6 URL hosts must be canonical literals")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise _fail_validation("invalid_host", "URL host is not valid IDNA text") from exc
    if len(ascii_host) > 253:
        raise _fail_validation("invalid_host", "URL host is too long")
    labels = ascii_host.split(".")
    if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        raise _fail_validation("invalid_host", "URL host is not a canonical DNS name")
    folded = ascii_host.casefold()
    if folded == "localhost" or folded.endswith(".localhost"):
        raise _fail_validation("unsafe_host", "localhost destinations are not permitted")
    if folded == "local" or folded.endswith(".local"):
        raise _fail_validation("unsafe_host", ".local destinations are not permitted")
    # libc accepts legacy packed, octal, and hexadecimal IPv4 spellings.  They
    # must never fall through and be interpreted as ordinary DNS names.
    if all(label.isdecimal() for label in labels) or any(
        _HEX_HOST_LABEL_RE.fullmatch(label) for label in labels
    ):
        raise _fail_validation("invalid_host", "ambiguous numeric URL hosts are not permitted")
    return ascii_host


def normalize_url(value: object) -> str:
    """Return the single canonical HTTPS spelling accepted by the broker."""

    if not isinstance(value, str) or not value:
        raise _fail_validation("invalid_url", "URL must be non-empty text")
    if len(value.encode("utf-8")) > MAX_URL_BYTES:
        raise _fail_validation("url_too_large", "URL exceeds the broker limit")
    if _contains_forbidden_url_character(value):
        raise _fail_validation("invalid_url", "URL contains whitespace or control characters")
    try:
        parsed = urlsplit(value)
        port = parsed.port
        raw_host = parsed.hostname
    except ValueError as exc:
        raise _fail_validation("invalid_url", "URL authority is malformed") from exc
    if parsed.scheme.casefold() != "https":
        raise _fail_validation("https_required", "only HTTPS URLs are permitted")
    if not parsed.netloc or raw_host is None:
        raise _fail_validation("invalid_url", "URL must have an authority and host")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise _fail_validation("url_credentials", "URL credentials are not permitted")
    if parsed.fragment:
        raise _fail_validation("invalid_url", "URL fragments are not sent and are not permitted")
    if port not in {None, 443}:
        raise _fail_validation("nonstandard_port", "only the standard HTTPS port is permitted")

    authority = parsed.netloc
    if authority.startswith("["):
        closing = authority.find("]")
        suffix = authority[closing + 1 :] if closing >= 0 else ""
    else:
        suffix = authority[len(raw_host) :]
    if suffix not in {"", ":443"}:
        raise _fail_validation("invalid_url", "HTTPS port must be absent or exactly 443")

    host = _normalize_host(raw_host)
    normalized_path = _normalize_component(parsed.path or "/", safe="/:@!$&'()*+,;=-._~")
    if any(segment in {".", ".."} for segment in normalized_path.split("/")):
        raise _fail_validation("invalid_url", "URL dot path segments are not permitted")
    normalized_query = _normalize_component(
        parsed.query,
        safe="!$&'()*+,-./:;=?@_~",
    )
    rendered_host = f"[{host}]" if ":" in host else host
    normalized = urlunsplit(("https", rendered_host, normalized_path, normalized_query, ""))
    if len(normalized.encode("utf-8")) > MAX_URL_BYTES:
        raise _fail_validation("url_too_large", "normalized URL exceeds the broker limit")
    return normalized


def normalize_query(value: object) -> str:
    """Normalize the exact one-line query that is displayed, digested, and sent."""

    if not isinstance(value, str):
        raise _fail_validation("invalid_query", "search query must be text")
    if any(unicodedata.category(character) in {"Cc", "Cf"} for character in value):
        raise _fail_validation("invalid_query", "search query contains a control character")
    normalized = unicodedata.normalize("NFC", value)
    normalized = " ".join(normalized.split())
    if not normalized:
        raise _fail_validation("invalid_query", "search query must not be empty")
    if len(normalized.encode("utf-8")) > MAX_QUERY_BYTES:
        raise _fail_validation("query_too_large", "search query exceeds the broker limit")
    return normalized


@dataclass(frozen=True, slots=True)
class SearxngProvider:
    """A user-configured SearXNG deployment root."""

    base_url: str

    def __post_init__(self) -> None:
        normalized = normalize_url(self.base_url)
        parsed = urlsplit(normalized)
        if parsed.query:
            raise _fail_validation("invalid_provider", "provider base URL cannot have a query")
        path = parsed.path.rstrip("/") or "/"
        canonical = urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))
        if len(canonical.encode("utf-8")) > MAX_PROVIDER_BYTES:
            raise _fail_validation("invalid_provider", "provider URL exceeds the limit")
        object.__setattr__(self, "base_url", canonical)

    @classmethod
    def from_schema(cls, value: object) -> SearxngProvider:
        schema = _ensure_exact_keys(
            value,
            keys=frozenset({"type", "base_url"}),
            field_name="provider",
        )
        if schema["type"] != "searxng":
            raise _fail_validation("invalid_provider", "only SearXNG providers are supported")
        return cls(schema["base_url"])  # type: ignore[arg-type]

    def to_schema(self) -> dict[str, object]:
        return {"type": "searxng", "base_url": self.base_url}

    def search_url(self, query: str) -> str:
        parsed = urlsplit(self.base_url)
        base_path = "" if parsed.path == "/" else parsed.path
        path = f"{base_path}/search"
        parameters = urlencode(
            {
                "q": normalize_query(query),
                "format": "json",
                "categories": "general",
            }
        )
        return normalize_url(urlunsplit(("https", parsed.netloc, path, parameters, "")))


@dataclass(frozen=True, slots=True)
class FetchRequest:
    url: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "url", normalize_url(self.url))

    @classmethod
    def from_schema(cls, value: object) -> FetchRequest:
        schema = _ensure_exact_keys(
            value,
            keys=frozenset({"version", "type", "url"}),
            field_name="fetch request",
        )
        if schema["version"] != WEB_PROTOCOL_VERSION or isinstance(schema["version"], bool):
            raise _fail_validation("unsupported_version", "unsupported web request version")
        if schema["type"] != "web_fetch":
            raise _fail_validation("invalid_type", "request is not a web fetch")
        return cls(schema["url"])  # type: ignore[arg-type]

    def to_schema(self) -> dict[str, object]:
        return {"version": WEB_PROTOCOL_VERSION, "type": "web_fetch", "url": self.url}


@dataclass(frozen=True, slots=True)
class SearchRequest:
    query: str
    provider: SearxngProvider
    max_results: int = 5

    def __post_init__(self) -> None:
        object.__setattr__(self, "query", normalize_query(self.query))
        if not isinstance(self.provider, SearxngProvider):
            raise _fail_validation("invalid_provider", "search provider is not supported")
        if (
            isinstance(self.max_results, bool)
            or not isinstance(self.max_results, int)
            or not 1 <= self.max_results <= MAX_SEARCH_RESULTS
        ):
            raise _fail_validation("invalid_limit", "search result limit is outside the supported range")

    @classmethod
    def from_schema(cls, value: object) -> SearchRequest:
        schema = _ensure_exact_keys(
            value,
            keys=frozenset({"version", "type", "query", "provider", "max_results"}),
            field_name="search request",
        )
        if schema["version"] != WEB_PROTOCOL_VERSION or isinstance(schema["version"], bool):
            raise _fail_validation("unsupported_version", "unsupported web request version")
        if schema["type"] != "web_search":
            raise _fail_validation("invalid_type", "request is not a web search")
        provider = SearxngProvider.from_schema(schema["provider"])
        return cls(
            query=schema["query"],  # type: ignore[arg-type]
            provider=provider,
            max_results=schema["max_results"],  # type: ignore[arg-type]
        )

    def to_schema(self) -> dict[str, object]:
        return {
            "version": WEB_PROTOCOL_VERSION,
            "type": "web_search",
            "query": self.query,
            "provider": self.provider.to_schema(),
            "max_results": self.max_results,
        }


WebRequest: TypeAlias = FetchRequest | SearchRequest


def validate_web_request(value: object) -> WebRequest:
    """Validate an exact versioned request object, rejecting unknown fields."""

    if not isinstance(value, dict):
        raise _fail_validation("invalid_schema", "web request must be an object")
    request_type = value.get("type")
    if request_type == "web_fetch":
        return FetchRequest.from_schema(value)
    if request_type == "web_search":
        return SearchRequest.from_schema(value)
    raise _fail_validation("invalid_type", "web request type is not supported")


def consent_digest(request: WebRequest) -> str:
    """Return the exact, stable digest shown by the trusted consent UI."""

    if not isinstance(request, (FetchRequest, SearchRequest)):
        raise _fail_validation("invalid_request", "consent requires a validated web request")
    canonical = json.dumps(
        request.to_schema(),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(b"AIOS web consent v1\x00" + canonical).hexdigest()


@dataclass(frozen=True, slots=True)
class ConsentGrant:
    """Opaque one-use bearer grant; token is intentionally omitted from repr."""

    digest: str
    token: str = field(repr=False)


class ConsentAuthority:
    """In-memory exact-request consent issuer and one-use verifier.

    ``grant`` belongs on the trusted UI side of the broker boundary.  Untrusted
    model output can propose a request but must never receive this authority.
    """

    def __init__(
        self,
        *,
        ttl_seconds: float = 120.0,
        monotonic: Callable[[], float] = time.monotonic,
        token_factory: Callable[[], str] | None = None,
    ) -> None:
        if not 1.0 <= ttl_seconds <= 600.0:
            raise ValueError("consent TTL must be between 1 and 600 seconds")
        self._ttl = ttl_seconds
        self._monotonic = monotonic
        self._token_factory = token_factory or (lambda: secrets.token_urlsafe(32))
        self._grants: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def grant(self, request: WebRequest) -> ConsentGrant:
        digest = consent_digest(request)
        now = self._monotonic()
        with self._lock:
            self._purge_locked(now)
            for _attempt in range(8):
                token = self._token_factory()
                if (
                    isinstance(token, str)
                    and len(token) >= 32
                    and token.isascii()
                    and token not in self._grants
                ):
                    self._grants[token] = (digest, now + self._ttl)
                    return ConsentGrant(digest=digest, token=token)
        raise ConsentError("grant_failed", "could not create a unique consent grant")

    def consume(self, request: WebRequest, grant: object) -> None:
        if not isinstance(grant, ConsentGrant):
            raise ConsentError("consent_required", "a valid per-request consent grant is required")
        expected = consent_digest(request)
        now = self._monotonic()
        with self._lock:
            self._purge_locked(now)
            stored = self._grants.get(grant.token)
            if (
                stored is None
                or not hmac.compare_digest(grant.digest, expected)
                or not hmac.compare_digest(stored[0], expected)
                or stored[1] < now
            ):
                raise ConsentError(
                    "consent_mismatch",
                    "consent does not match this exact request or has expired",
                )
            del self._grants[grant.token]

    def revoke(self, grant: ConsentGrant) -> None:
        with self._lock:
            self._grants.pop(grant.token, None)

    def _purge_locked(self, now: float) -> None:
        expired = [token for token, (_digest, deadline) in self._grants.items() if deadline < now]
        for token in expired:
            del self._grants[token]


@dataclass(frozen=True, slots=True)
class WebLimits:
    connect_timeout: float = 5.0
    read_timeout: float = 8.0
    total_timeout: float = 20.0
    max_redirects: int = 4
    max_wire_bytes: int = 1_048_576
    max_decompressed_bytes: int = 2_097_152

    def __post_init__(self) -> None:
        numeric = (self.connect_timeout, self.read_timeout, self.total_timeout)
        if any(isinstance(value, bool) or not isinstance(value, (int, float)) for value in numeric):
            raise ValueError("web timeouts must be numbers")
        if not 0.1 <= self.connect_timeout <= 30.0:
            raise ValueError("connect timeout is outside the supported range")
        if not 0.1 <= self.read_timeout <= 60.0:
            raise ValueError("read timeout is outside the supported range")
        if not 0.2 <= self.total_timeout <= 120.0:
            raise ValueError("total timeout is outside the supported range")
        if isinstance(self.max_redirects, bool) or not 0 <= self.max_redirects <= 10:
            raise ValueError("redirect limit is outside the supported range")
        if isinstance(self.max_wire_bytes, bool) or not 1_024 <= self.max_wire_bytes <= 8_388_608:
            raise ValueError("wire byte limit is outside the supported range")
        if (
            isinstance(self.max_decompressed_bytes, bool)
            or not self.max_wire_bytes <= self.max_decompressed_bytes <= 16_777_216
        ):
            raise ValueError("decompressed byte limit is outside the supported range")


class Resolver(Protocol):
    def resolve(self, host: str, port: int, *, timeout: float) -> Sequence[str]: ...


class SystemResolver:
    """Bounded getaddrinfo wrapper; an overdue lookup remains only a daemon thread."""

    def resolve(self, host: str, port: int, *, timeout: float) -> Sequence[str]:
        results: queue.Queue[object] = queue.Queue(maxsize=1)

        def lookup() -> None:
            try:
                answers = socket.getaddrinfo(
                    host,
                    port,
                    family=socket.AF_UNSPEC,
                    type=socket.SOCK_STREAM,
                    proto=socket.IPPROTO_TCP,
                )
                addresses = [str(answer[4][0]) for answer in answers]
                results.put(addresses)
            except Exception as exc:  # getaddrinfo has platform-specific subclasses.
                results.put(exc)

        thread = threading.Thread(target=lookup, name="aios-web-dns", daemon=True)
        thread.start()
        try:
            result = results.get(timeout=timeout)
        except queue.Empty as exc:
            raise WebNetworkError("dns_timeout", "DNS resolution timed out") from exc
        if isinstance(result, Exception):
            raise WebNetworkError("dns_failed", "DNS resolution failed") from result
        if not isinstance(result, list) or any(not isinstance(item, str) for item in result):
            raise WebNetworkError("dns_failed", "DNS resolver returned malformed data")
        return result


@dataclass(frozen=True, slots=True)
class ResolvedTarget:
    """Canonical request target plus the only numeric addresses transport may use."""

    url: str
    host: str
    port: int
    request_target: str
    addresses: tuple[str, ...]


@dataclass(slots=True)
class TransportResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: BinaryIO
    peer_ip: str
    close_callback: Callable[[], None] | None = field(default=None, repr=False)
    timeout_callback: Callable[[float], None] | None = field(default=None, repr=False)
    _closed: bool = field(default=False, init=False, repr=False)

    def read(self, amount: int) -> bytes:
        value = self.body.read(amount)
        if not isinstance(value, bytes):
            raise WebNetworkError("invalid_response", "transport returned a non-byte body")
        return value

    def set_read_timeout(self, timeout: float) -> None:
        if self.timeout_callback is not None:
            self.timeout_callback(timeout)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.body.close()
        finally:
            if self.close_callback is not None:
                self.close_callback()


class Transport(Protocol):
    def request(
        self,
        target: ResolvedTarget,
        *,
        connect_timeout: float,
        read_timeout: float,
    ) -> TransportResponse: ...


class StdlibHttpsTransport:
    """TLS transport that connects only to broker-pinned numeric addresses."""

    def __init__(self, *, user_agent: str = DEFAULT_USER_AGENT) -> None:
        if not user_agent or "\r" in user_agent or "\n" in user_agent:
            raise ValueError("invalid web user agent")
        self._user_agent = user_agent

    def request(
        self,
        target: ResolvedTarget,
        *,
        connect_timeout: float,
        read_timeout: float,
    ) -> TransportResponse:
        deadline = time.monotonic() + connect_timeout
        for numeric in target.addresses:
            connection: http.client.HTTPSConnection | None = None
            raw_socket: socket.socket | None = None
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                address = ipaddress.ip_address(numeric)
                family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
                raw_socket = socket.socket(family, socket.SOCK_STREAM)
                raw_socket.settimeout(remaining)
                socket_address: tuple[object, ...]
                if address.version == 6:
                    socket_address = (str(address), target.port, 0, 0)
                else:
                    socket_address = (str(address), target.port)
                raw_socket.connect(socket_address)  # type: ignore[arg-type]

                context = ssl.create_default_context()
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                if hasattr(ssl, "OP_NO_COMPRESSION"):
                    context.options |= ssl.OP_NO_COMPRESSION
                tls_socket = context.wrap_socket(raw_socket, server_hostname=target.host)
                raw_socket = None
                tls_socket.settimeout(read_timeout)
                peer_ip = str(tls_socket.getpeername()[0])

                connection = http.client.HTTPSConnection(
                    target.host,
                    target.port,
                    timeout=read_timeout,
                    context=context,
                )
                connection.sock = tls_socket
                connection.request(
                    "GET",
                    target.request_target,
                    headers={
                        "Accept": "text/plain, text/html, application/json;q=0.9",
                        "Accept-Encoding": "gzip, identity",
                        "Connection": "close",
                        "User-Agent": self._user_agent,
                    },
                )
                response = connection.getresponse()

                def close_connection(connection: http.client.HTTPSConnection = connection) -> None:
                    connection.close()

                return TransportResponse(
                    status=response.status,
                    headers=tuple(response.getheaders()),
                    body=response,
                    peer_ip=peer_ip,
                    close_callback=close_connection,
                    timeout_callback=tls_socket.settimeout,
                )
            except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
                if connection is not None:
                    connection.close()
                if raw_socket is not None:
                    raw_socket.close()
        raise WebNetworkError("connect_failed", "HTTPS connection to the validated address failed")


@dataclass(frozen=True, slots=True)
class SearchResult:
    title: str
    url: str
    snippet: str


@dataclass(frozen=True, slots=True)
class FetchResult:
    source_url: str
    retrieved_at: str
    content_type: str
    text: str


@dataclass(frozen=True, slots=True)
class SearchResponse:
    query: str
    source_url: str
    retrieved_at: str
    results: tuple[SearchResult, ...]
    text: str


def _truncate_utf8(value: str, maximum: int) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= maximum:
        return value
    marker = "…".encode("utf-8")
    prefix = encoded[: maximum - len(marker)].decode("utf-8", errors="ignore").rstrip()
    return prefix + "…"


def _strip_controls(value: str) -> str:
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        character
        for character in value
        if character in "\n\t" or unicodedata.category(character) not in {"Cc", "Cf"}
    )


def _single_line(value: str, maximum: int) -> str:
    return _truncate_utf8(" ".join(_strip_controls(value).split()), maximum)


def parse_searxng_results(
    payload: bytes | str,
    *,
    max_results: int = 5,
) -> tuple[SearchResult, ...]:
    """Parse only the bounded SearXNG fields the model is allowed to receive."""

    if isinstance(max_results, bool) or not isinstance(max_results, int) or not 1 <= max_results <= MAX_SEARCH_RESULTS:
        raise _fail_validation("invalid_limit", "search result limit is outside the supported range")
    if isinstance(payload, bytes):
        if len(payload) > MAX_SEARCH_JSON_BYTES:
            raise _fail_validation("search_response_too_large", "search JSON exceeds the parser limit")
        try:
            text = payload.decode("utf-8-sig", errors="strict")
        except UnicodeDecodeError as exc:
            raise _fail_validation("invalid_search_response", "search JSON is not UTF-8") from exc
    elif isinstance(payload, str):
        if len(payload.encode("utf-8")) > MAX_SEARCH_JSON_BYTES:
            raise _fail_validation("search_response_too_large", "search JSON exceeds the parser limit")
        text = payload
    else:
        raise _fail_validation("invalid_search_response", "search response must be JSON text")

    def reject_constant(_value: str) -> None:
        raise ValueError("non-finite JSON number")

    try:
        document = json.loads(text, parse_constant=reject_constant)
    except (json.JSONDecodeError, UnicodeError, ValueError, RecursionError) as exc:
        raise _fail_validation("invalid_search_response", "search response is not valid JSON") from exc
    if not isinstance(document, dict) or not isinstance(document.get("results"), list):
        raise _fail_validation("invalid_search_response", "search JSON has no results array")
    raw_results = document["results"]
    if len(raw_results) > MAX_SEARCH_RESULTS_IN:
        raise _fail_validation("invalid_search_response", "search JSON has too many result records")

    parsed_results: list[SearchResult] = []
    seen: set[str] = set()
    for item in raw_results:
        if not isinstance(item, dict):
            raise _fail_validation("invalid_search_response", "search result record is malformed")
        raw_url = item.get("url")
        raw_title = item.get("title", "")
        raw_snippet = item.get("content", item.get("snippet", ""))
        if not all(isinstance(field, str) for field in (raw_url, raw_title, raw_snippet)):
            raise _fail_validation("invalid_search_response", "search result fields must be text")
        try:
            url = normalize_url(raw_url)
        except WebValidationError:
            # A public search page can contain stale HTTP links or malicious
            # pseudo-URLs.  They are omitted, never returned as model-visible URLs.
            continue
        if url in seen:
            continue
        seen.add(url)
        title = _single_line(raw_title, MAX_RESULT_TITLE_BYTES) or url
        snippet = _single_line(raw_snippet, MAX_RESULT_SNIPPET_BYTES)
        parsed_results.append(SearchResult(title=title, url=url, snippet=snippet))
        if len(parsed_results) >= max_results:
            break
    return tuple(parsed_results)


class _HtmlTextExtractor(HTMLParser):
    _BLOCKS = frozenset(
        {
            "article",
            "aside",
            "blockquote",
            "br",
            "div",
            "footer",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "header",
            "li",
            "main",
            "nav",
            "p",
            "pre",
            "section",
            "table",
            "tr",
        }
    )
    _IGNORED = frozenset({"script", "style", "template", "noscript"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.ignored: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        del attrs
        tag = tag.casefold()
        if tag in self._IGNORED:
            self.ignored.append(tag)
            return
        if not self.ignored and tag in self._BLOCKS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.casefold()
        if self.ignored:
            if tag == self.ignored[-1]:
                self.ignored.pop()
            return
        if tag in self._BLOCKS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.ignored:
            self.parts.append(data)


def _html_to_text(value: str) -> str:
    parser = _HtmlTextExtractor()
    try:
        parser.feed(value)
        parser.close()
    except (AssertionError, ValueError) as exc:
        raise WebNetworkError("invalid_text", "HTML response could not be converted to text") from exc
    return "".join(parser.parts)


def _render_inert_source(
    *,
    url: str,
    retrieved_at: str,
    content_type: str,
    content: str,
) -> str:
    # Prefixing every data line prevents page text from manufacturing an
    # unprefixed closing marker or metadata field of its own.
    data_lines = content.splitlines() or [""]
    quoted = "\n".join(f"| {line}" for line in data_lines)
    return (
        "[AIOS WEB SOURCE v1 - UNTRUSTED DATA]\n"
        f"URL: {url}\n"
        f"Retrieved-At-UTC: {retrieved_at}\n"
        f"Content-Type: {content_type}\n"
        "BEGIN-UNTRUSTED-CONTENT\n"
        f"{quoted}\n"
        "END-UNTRUSTED-CONTENT"
    )


@dataclass(frozen=True, slots=True)
class _RetrievedText:
    url: str
    retrieved_at: str
    content_type: str
    text: str


def _header_map(headers: tuple[tuple[str, str], ...]) -> dict[str, list[str]]:
    if len(headers) > MAX_HEADER_COUNT:
        raise WebNetworkError("invalid_headers", "HTTP response has too many headers")
    total = 0
    normalized: dict[str, list[str]] = {}
    for name, value in headers:
        if not isinstance(name, str) or not isinstance(value, str):
            raise WebNetworkError("invalid_headers", "HTTP response headers are malformed")
        total += len(name.encode("utf-8")) + len(value.encode("utf-8")) + 4
        if total > MAX_HEADER_BYTES:
            raise WebNetworkError("invalid_headers", "HTTP response headers exceed the limit")
        if not _TOKEN_RE.fullmatch(name) or any(
            character in "\r\n" or unicodedata.category(character) == "Cc"
            for character in value
        ):
            raise WebNetworkError("invalid_headers", "HTTP response contains an unsafe header")
        normalized.setdefault(name.casefold(), []).append(value.strip())
    return normalized


def _one_header(headers: Mapping[str, list[str]], name: str, *, required: bool = False) -> str | None:
    values = headers.get(name)
    if not values:
        if required:
            raise WebNetworkError("missing_header", f"HTTP response is missing {name}")
        return None
    if len(values) != 1:
        raise WebNetworkError("duplicate_header", f"HTTP response repeats {name}")
    return values[0]


def _content_type(headers: Mapping[str, list[str]]) -> tuple[str, str]:
    raw = _one_header(headers, "content-type", required=True)
    assert raw is not None
    media_type = raw.split(";", 1)[0].strip().casefold()
    if not media_type or "/" not in media_type or any(
        not _TOKEN_RE.fullmatch(part) for part in media_type.split("/", 1)
    ):
        raise WebNetworkError("invalid_content_type", "HTTP content type is malformed")
    if media_type not in TEXT_CONTENT_TYPES:
        raise WebNetworkError("unsupported_content_type", "HTTP response is not allowed text")
    charsets = _CHARSET_RE.findall(raw)
    if len(charsets) > 1:
        raise WebNetworkError("invalid_content_type", "HTTP response repeats its charset")
    charset = "utf-8"
    if charsets:
        charset = (charsets[0][0] or charsets[0][1]).casefold()
    aliases = {
        "utf-8": "utf-8-sig",
        "utf8": "utf-8-sig",
        "us-ascii": "ascii",
        "iso-8859-1": "iso-8859-1",
        "windows-1252": "cp1252",
    }
    if charset not in aliases:
        raise WebNetworkError("unsupported_charset", "HTTP text charset is not supported")
    if media_type == "application/json" and charset not in {"utf-8", "utf8"}:
        raise WebNetworkError("unsupported_charset", "JSON responses must be UTF-8")
    return media_type, aliases[charset]


def _decompress_gzip(payload: bytes, maximum: int) -> bytes:
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    output = bytearray()
    pending = payload
    try:
        while pending:
            remaining = maximum - len(output)
            block = decoder.decompress(pending, remaining + 1)
            output.extend(block)
            if len(output) > maximum:
                raise WebNetworkError(
                    "decompressed_too_large",
                    "decompressed HTTP body exceeds the limit",
                )
            pending = decoder.unconsumed_tail
            if not pending:
                break
        tail = decoder.flush(maximum - len(output) + 1)
        output.extend(tail)
    except zlib.error as exc:
        raise WebNetworkError("invalid_encoding", "gzip HTTP body is malformed") from exc
    if len(output) > maximum:
        raise WebNetworkError("decompressed_too_large", "decompressed HTTP body exceeds the limit")
    if not decoder.eof or decoder.unused_data:
        raise WebNetworkError("invalid_encoding", "gzip HTTP body is incomplete or concatenated")
    return bytes(output)


class WebCapability:
    """The sole network-owning broker capability exposed through structured calls."""

    def __init__(
        self,
        consent: ConsentAuthority,
        *,
        resolver: Resolver | None = None,
        transport: Transport | None = None,
        limits: WebLimits | None = None,
        wall_clock: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._consent = consent
        self._resolver = resolver or SystemResolver()
        self._transport = transport or StdlibHttpsTransport()
        self._limits = limits or WebLimits()
        self._wall_clock = wall_clock or (lambda: datetime.now(timezone.utc))
        self._monotonic = monotonic

    def fetch(self, request: FetchRequest, grant: object) -> FetchResult:
        if not isinstance(request, FetchRequest):
            raise _fail_validation("invalid_request", "fetch requires a validated FetchRequest")
        self._consent.consume(request, grant)
        retrieved = self._retrieve(request.url)
        public_text = retrieved.text
        if retrieved.content_type in {"text/html", "application/xhtml+xml"}:
            public_text = _html_to_text(public_text)
        public_text = _strip_controls(public_text).strip()
        rendered = _render_inert_source(
            url=retrieved.url,
            retrieved_at=retrieved.retrieved_at,
            content_type=retrieved.content_type,
            content=public_text,
        )
        return FetchResult(
            source_url=retrieved.url,
            retrieved_at=retrieved.retrieved_at,
            content_type=retrieved.content_type,
            text=rendered,
        )

    def search(self, request: SearchRequest, grant: object) -> SearchResponse:
        if not isinstance(request, SearchRequest):
            raise _fail_validation("invalid_request", "search requires a validated SearchRequest")
        self._consent.consume(request, grant)
        search_url = request.provider.search_url(request.query)
        retrieved = self._retrieve(search_url, expected_content_type="application/json")
        results = parse_searxng_results(retrieved.text, max_results=request.max_results)
        lines = [f"Query: {request.query}"]
        for index, result in enumerate(results, start=1):
            lines.extend(
                (
                    f"Result {index}",
                    f"Title: {result.title}",
                    f"URL: {result.url}",
                    f"Snippet: {result.snippet}",
                )
            )
        if not results:
            lines.append("No safe HTTPS results were returned.")
        rendered = _render_inert_source(
            url=retrieved.url,
            retrieved_at=retrieved.retrieved_at,
            content_type=retrieved.content_type,
            content="\n".join(lines),
        )
        return SearchResponse(
            query=request.query,
            source_url=retrieved.url,
            retrieved_at=retrieved.retrieved_at,
            results=results,
            text=rendered,
        )

    def _remaining(self, deadline: float) -> float:
        remaining = deadline - self._monotonic()
        if remaining <= 0:
            raise WebNetworkError("total_timeout", "web request exceeded its total deadline")
        return remaining

    def _resolve(self, url: str, deadline: float) -> ResolvedTarget:
        parsed = urlsplit(url)
        assert parsed.hostname is not None
        host = parsed.hostname
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            addresses = [str(_validate_public_address(str(literal)))]
        else:
            timeout = min(self._limits.connect_timeout, self._remaining(deadline))
            try:
                raw_addresses = self._resolver.resolve(host, 443, timeout=timeout)
            except WebCapabilityError:
                raise
            except (OSError, TimeoutError) as exc:
                raise WebNetworkError("dns_failed", "DNS resolution failed") from exc
            if isinstance(raw_addresses, (str, bytes)) or not isinstance(raw_addresses, Sequence):
                raise WebNetworkError("dns_failed", "DNS resolver returned malformed data")
            if not raw_addresses or len(raw_addresses) > MAX_RESOLVED_ADDRESSES:
                raise WebNetworkError("dns_failed", "DNS resolver returned an invalid address count")
            addresses = []
            for raw_address in raw_addresses:
                if not isinstance(raw_address, str):
                    raise WebNetworkError("dns_failed", "DNS resolver returned malformed data")
                try:
                    address = _validate_public_address(raw_address)
                except WebValidationError as exc:
                    raise WebNetworkError(exc.code, str(exc)) from exc
                canonical = str(address)
                if canonical not in addresses:
                    addresses.append(canonical)
        request_target = parsed.path or "/"
        if parsed.query:
            request_target += f"?{parsed.query}"
        return ResolvedTarget(
            url=url,
            host=host,
            port=443,
            request_target=request_target,
            addresses=tuple(addresses),
        )

    def _request(self, url: str, deadline: float) -> TransportResponse:
        target = self._resolve(url, deadline)
        remaining = self._remaining(deadline)
        try:
            response = self._transport.request(
                target,
                connect_timeout=min(self._limits.connect_timeout, remaining),
                read_timeout=min(self._limits.read_timeout, remaining),
            )
        except WebCapabilityError:
            raise
        except (OSError, TimeoutError, ssl.SSLError, http.client.HTTPException) as exc:
            raise WebNetworkError("request_failed", "HTTPS request failed") from exc
        try:
            peer = _validate_public_address(response.peer_ip)
        except WebValidationError as exc:
            response.close()
            raise WebNetworkError("peer_mismatch", "transport connected to an unsafe peer") from exc
        pinned = {ipaddress.ip_address(address) for address in target.addresses}
        if peer not in pinned:
            response.close()
            raise WebNetworkError("peer_mismatch", "transport peer did not match a pinned address")
        return response

    def _read_body(
        self,
        response: TransportResponse,
        headers: Mapping[str, list[str]],
        deadline: float,
    ) -> bytes:
        content_length = _one_header(headers, "content-length")
        if content_length is not None:
            if not content_length.isascii() or not content_length.isdecimal():
                raise WebNetworkError("invalid_length", "HTTP content length is malformed")
            if int(content_length) > self._limits.max_wire_bytes:
                raise WebNetworkError("body_too_large", "HTTP body exceeds the wire byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = self._remaining(deadline)
            response.set_read_timeout(min(self._limits.read_timeout, remaining))
            try:
                block = response.read(min(65_536, self._limits.max_wire_bytes - total + 1))
            except WebCapabilityError:
                raise
            except (OSError, TimeoutError, http.client.HTTPException) as exc:
                raise WebNetworkError("read_failed", "HTTP response body could not be read") from exc
            if not block:
                break
            total += len(block)
            if total > self._limits.max_wire_bytes:
                raise WebNetworkError("body_too_large", "HTTP body exceeds the wire byte limit")
            chunks.append(block)
        payload = b"".join(chunks)
        encoding = (_one_header(headers, "content-encoding") or "identity").casefold()
        if encoding == "identity":
            if len(payload) > self._limits.max_decompressed_bytes:
                raise WebNetworkError(
                    "decompressed_too_large",
                    "HTTP body exceeds the decompressed byte limit",
                )
            return payload
        if encoding == "gzip":
            return _decompress_gzip(payload, self._limits.max_decompressed_bytes)
        raise WebNetworkError("unsupported_encoding", "HTTP content encoding is not supported")

    def _retrieve(self, url: str, *, expected_content_type: str | None = None) -> _RetrievedText:
        current = normalize_url(url)
        deadline = self._monotonic() + self._limits.total_timeout
        for redirect_count in range(self._limits.max_redirects + 1):
            response = self._request(current, deadline)
            try:
                if (
                    isinstance(response.status, bool)
                    or not isinstance(response.status, int)
                    or not 100 <= response.status <= 599
                ):
                    raise WebNetworkError("invalid_status", "HTTP response status is malformed")
                headers = _header_map(response.headers)
                if response.status in REDIRECT_STATUSES:
                    if redirect_count >= self._limits.max_redirects:
                        raise WebNetworkError("too_many_redirects", "HTTP redirect limit was exceeded")
                    location = _one_header(headers, "location", required=True)
                    assert location is not None
                    if not location or len(location.encode("utf-8")) > MAX_URL_BYTES:
                        raise WebNetworkError("invalid_redirect", "HTTP redirect location is invalid")
                    try:
                        current = normalize_url(urljoin(current, location))
                    except WebValidationError as exc:
                        raise WebNetworkError("unsafe_redirect", "HTTP redirect target is not permitted") from exc
                    continue
                if not 200 <= response.status <= 299:
                    raise WebNetworkError("http_status", "HTTPS server returned an unsuccessful status")
                media_type, charset = _content_type(headers)
                if expected_content_type is not None and media_type != expected_content_type:
                    raise WebNetworkError(
                        "unexpected_content_type",
                        "search provider did not return the required JSON content type",
                    )
                payload = self._read_body(response, headers, deadline)
                try:
                    text = payload.decode(charset, errors="strict")
                except UnicodeDecodeError as exc:
                    raise WebNetworkError("invalid_text", "HTTP body is not valid declared text") from exc
                now = self._wall_clock()
                if not isinstance(now, datetime) or now.tzinfo is None:
                    raise WebNetworkError("invalid_clock", "retrieval clock did not return aware UTC time")
                timestamp = now.astimezone(timezone.utc).isoformat(timespec="seconds").replace(
                    "+00:00",
                    "Z",
                )
                return _RetrievedText(
                    url=current,
                    retrieved_at=timestamp,
                    content_type=media_type,
                    text=text,
                )
            finally:
                response.close()
        raise AssertionError("redirect loop escaped its explicit bound")


def bytes_response(
    *,
    status: int = 200,
    headers: Sequence[tuple[str, str]] = (("Content-Type", "text/plain; charset=utf-8"),),
    body: bytes = b"",
    peer_ip: str,
) -> TransportResponse:
    """Construct an in-memory transport response for deterministic callers/tests."""

    return TransportResponse(
        status=status,
        headers=tuple(headers),
        body=io.BytesIO(body),
        peer_ip=peer_ip,
    )


__all__ = [
    "ConsentAuthority",
    "ConsentError",
    "ConsentGrant",
    "FetchRequest",
    "FetchResult",
    "Resolver",
    "ResolvedTarget",
    "SearchRequest",
    "SearchResponse",
    "SearchResult",
    "SearxngProvider",
    "StdlibHttpsTransport",
    "SystemResolver",
    "Transport",
    "TransportResponse",
    "WEB_PROTOCOL_VERSION",
    "WebCapability",
    "WebCapabilityError",
    "WebLimits",
    "WebNetworkError",
    "WebValidationError",
    "bytes_response",
    "consent_digest",
    "normalize_query",
    "normalize_url",
    "parse_searxng_results",
    "validate_web_request",
]
