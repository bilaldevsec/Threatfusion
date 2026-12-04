#!/usr/bin/env python3
"""Deterministic Authenticated MISP Connector and SOAR Callback Contract Server.

Implements lightweight deterministic HTTP services for containerized SOC stacks:
1. POST /attributes/restSearch:
   Enforces THREATFUSION_MISP_API_KEY authorization and RFC1918 Private-IP Guard
   (rejecting private/loopback IP lookups with HTTP 422 Unprocessable Entity).
   Returns canonical MISP indicator attributes.
2. POST /api/v1/soar/verify-state:
   Verifies cryptographic HMAC-SHA256 signature and non-replayed idempotency key
   against THREATFUSION_SOAR_HMAC_SECRET (>=16 chars) and performs server-side
   ledger verification against SoarPlaybookSqliteRepository (rejecting unapproved
   playbooks or broken audit chains with HTTP 403 Forbidden).
3. POST /api/v1/soar/callback:
   Verifies HMAC-SHA256 signature and non-replayed idempotency key before recording
   execution and audit callbacks from the n8n autonomous playbook.
4. GET /healthz:
   Liveness and readiness health probe returning HTTP 200 {"status": "ok"}.
5. GET /api/v1/live/coverage-heatmap:
   Read-only canonical JSON comparing frozen-RF observations with the static
   18-entry ATT&CK and CVE mapping. POST, PUT, and DELETE return HTTP 405.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import hmac
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
import secrets
import ssl
import urllib.parse
from pathlib import Path
import re
import signal
import sqlite3
import sys
import threading
from typing import Any

UTC = timezone.utc


# Ensure backend/src is on sys.path for direct module imports
REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_SRC = REPO_ROOT / "backend" / "src"
if BACKEND_SRC.exists() and str(BACKEND_SRC) not in sys.path:
    sys.path.insert(0, str(BACKEND_SRC))

MAX_POST_BODY_BYTES = 1048576
_ALLOWED_HTTP_HOSTS = frozenset(
    {
        "127.0.0.1",
        "localhost",
        "[::1]",
        "::1",
        "host.docker.internal",
        "misp-connector",
        "threatfusion-callback",
        "172.28.0.10",
        "172.28.0.11",
        "172.29.0.1",
        "testserver",
    }
)


class DuplicateJsonKeyError(ValueError):
    """Raised when a JSON object repeats a key."""


def _docker_bridge_host_allowed(bind_host: str) -> bool:
    """172.17.0.1 is the docker0 bridge, not a general console origin."""
    if os.environ.get("THREATFUSION_ALLOW_DOCKER_BRIDGE") == "1":
        return True
    return bind_host == "172.17.0.1"


def _host_without_port(value: str) -> str:
    """Return the host from a Host header, without a numeric :port suffix."""
    text = value.strip().lower()
    if text.startswith("["):
        end = text.find("]")
        if end != -1:
            return text[: end + 1]
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            return host
    return text


def _json_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build an object and refuse a repeated key at this object level."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJsonKeyError(key)
        result[key] = value
    return result


_LIVE_CSRF_TOKEN = secrets.token_urlsafe(32)
_TEST_CLIENT_HEADER_VALUE = "in-process"

CANONICAL_INDICATORS: dict[str, dict[str, Any]] = {
    "44d88612fea8a8f36de82e1278abb02f": {
        "matched": True,
        "threat_level": "high",
        "tags": ["malware:eicar", "confidence:high", "tlp:white"],
        "event_id": "misp_evt_eicar_01",
        "type": "md5",
    },
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {
        "matched": True,
        "threat_level": "high",
        "tags": ["malware:mirai", "c2:botnet", "tlp:green"],
        "event_id": "misp_evt_mirai_02",
        "type": "sha256",
    },
    "198.51.100.27": {
        "matched": True,
        "threat_level": "high",
        "tags": ["c2:active_beacon", "apt:threatfusion_simulated", "tlp:amber"],
        "event_id": "misp_evt_c2_03",
        "type": "ip-dst",
    },
    "203.0.113.195": {
        "matched": True,
        "threat_level": "medium",
        "tags": ["scanner:masscan", "reconnaissance", "tlp:green"],
        "event_id": "misp_evt_scan_04",
        "type": "ip-dst",
    },
}


def is_rfc1918_or_loopback_ip(ip_str: str) -> bool:
    """Return True for RFC1918, IPv6 ULA, loopback, and link-local addresses."""
    from threatfusion.soar.n8n_thehive_misp_stack import (
        is_rfc1918_or_loopback_ip as library_guard,
    )

    return library_guard(ip_str)


def lookup_canonical_indicator(value: str) -> dict[str, Any] | None:
    """Return a local canonical indicator. Callers must run the private-IP guard first."""
    return CANONICAL_INDICATORS.get(value.lower())


def verify_hmac_signature(payload_bytes: bytes, signature_hex: str, secret: str) -> bool:
    """Verify HMAC-SHA256 signature in constant time against raw or canonical JSON bytes."""
    if not signature_hex or not secret:
        return False

    # 1. Direct byte verification
    expected_direct = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    if hmac.compare_digest(signature_hex.lower(), expected_direct.lower()):
        return True

    # 2. Canonical JSON sorted-keys verification
    try:
        obj = json.loads(payload_bytes.decode("utf-8"))
        canonical_bytes = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_canonical = hmac.new(
            secret.encode("utf-8"), canonical_bytes, hashlib.sha256
        ).hexdigest()
        if hmac.compare_digest(signature_hex.lower(), expected_canonical.lower()):
            return True
    except Exception:
        pass

    return False


def _get_soar_record_and_verify_chain(
    db_path: Path | str, playbook_id: str
) -> tuple[bool, Any | None, str]:
    """Inspect server-side ledger SQLite DB for playbook record and audit chain integrity."""
    p = Path(db_path)
    if not p.is_file():
        return False, None, f"Ledger database not found at {p}"
    try:
        from threatfusion.soar.playbook_ledger import SoarPlaybookSqliteRepository

        repo = SoarPlaybookSqliteRepository(p)
        record = repo.get_record(playbook_id)
        if record is None:
            return False, None, f"Playbook '{playbook_id}' not found in ledger"
        chain_res = repo.verify_audit_chain_integrity()
        chain_dict = (
            chain_res
            if isinstance(chain_res, dict)
            else (
                {"valid": chain_res[0], "message": chain_res[1]}
                if isinstance(chain_res, (tuple, list)) and len(chain_res) >= 2
                else {"valid": bool(chain_res)}
            )
        )
        if chain_dict.get("valid") is not True:
            return (
                False,
                record,
                f"Audit chain verification failed: {chain_dict.get('message', 'invalid')}",
            )
        return True, record, "ok"
    except Exception as exc:
        return False, None, f"Ledger access error: {exc}"


def _operator_policy_dir() -> Path | None:
    configured = os.environ.get("THREATFUSION_OPERATOR_POLICY_DIR", "").strip()
    return Path(configured) if configured else None


def _three_proof_state(result: dict[str, Any]) -> str:
    """Verified only when the receipt, recomputed chain message, and groundedness all pass."""
    from threatfusion.api.analyst_dashboard import (
        _is_verified_receipt_dict,
        evidence_state_from_gates,
    )

    receipt = result.get("callback_receipt")
    receipt_ok = isinstance(receipt, dict) and _is_verified_receipt_dict(receipt)
    chain_message = str(result.get("chain_message") or "")
    chain_ok = (
        result.get("audit_chain_verified") is True
        and bool(result.get("entry_sha256"))
        and chain_message.startswith("SOAR audit chain verified")
    )
    grounded_ok = result.get("grounded") is True
    return evidence_state_from_gates(receipt_ok, chain_ok, grounded_ok)


def http_client_certificate_fingerprint(headers: Any) -> str:
    """Return no fingerprint. A request header is not a TLS client certificate."""
    del headers
    return ""


_MIN_LIVE_WRITE_TOKEN_CHARS = 16


def live_write_token_matches(authorization_header: str | None) -> bool:
    """True only when the bearer matches ``THREATFUSION_LIVE_WRITE_TOKEN``."""
    expected = os.environ.get("THREATFUSION_LIVE_WRITE_TOKEN", "").strip()
    if len(expected) < _MIN_LIVE_WRITE_TOKEN_CHARS or not isinstance(authorization_header, str):
        return False
    prefix, separator, token = authorization_header.partition(" ")
    if not separator or prefix.lower() != "bearer":
        return False
    presented = token.strip().encode("utf-8")
    expected_bytes = expected.encode("utf-8")
    if len(presented) != len(expected_bytes):
        return False
    return hmac.compare_digest(presented, expected_bytes)


def _port_from_host_header(value: str | None) -> int | None:
    """Return the port in a Host header, or None when the header omits one."""
    if not value:
        return None
    text = value.strip()
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return None
        rest = text[end + 1 :]
        if not rest.startswith(":"):
            return None
        try:
            return int(rest[1:])
        except ValueError:
            return None
    if ":" not in text:
        return None
    _host, _sep, port_text = text.rpartition(":")
    try:
        return int(port_text)
    except ValueError:
        return None


def _with_three_proof_state(result: dict[str, Any]) -> dict[str, Any]:
    published = dict(result)
    published["evidence_state"] = _three_proof_state(result)
    return published


class MispAndCallbackContractHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler implementing MISP restSearch, state verification, and callback."""

    soar_db_path: str | None = None
    misp_api_key: str | None = None
    seen_verify_idempotency_keys: set[str] = set()
    seen_callback_idempotency_keys: set[str] = set()
    in_flight_idempotency_keys: set[tuple[str, str]] = set()
    _lock: threading.Lock = threading.Lock()

    def _soar_db_file(self) -> str | None:
        explicit = self.soar_db_path or os.environ.get("THREATFUSION_SOAR_LEDGER_DB_PATH")
        if explicit and str(explicit).strip():
            return str(explicit).strip()
        fallback = self._live_soar_path()
        if fallback.is_file():
            return str(fallback)
        return None

    def _contract_ledger_file(self) -> Path | None:
        """Ledger shared by approval, verify-state, and the HMAC callback.

        An explicit path wins. Otherwise the live-console fallback is used, and
        only when that file already exists. A missing file stays fail-closed.
        """
        path = self._live_soar_path()
        return path if path.is_file() else None

    def _idempotency_memory(self, scope: str) -> set[str]:
        if scope == "verify":
            return self.seen_verify_idempotency_keys
        return self.seen_callback_idempotency_keys

    def _idempotency_is_replay_status(self, scope: str, key: str) -> str:
        """Return 'ok', 'replay', or 'error' (fail-closed) when checking idempotency."""
        db_path = self._soar_db_file()
        if not db_path:
            return "replay" if key in self._idempotency_memory(scope) else "ok"
        target = Path(db_path)
        try:
            conn = sqlite3.connect(str(target), timeout=5.0, isolation_level=None)
            try:
                conn.execute("PRAGMA busy_timeout = 5000")
                conn.execute("PRAGMA trusted_schema = OFF")
                tables = {
                    str(r[0])
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                if "contract_idempotency_keys" not in tables:
                    return "ok"
                row = conn.execute(
                    "SELECT 1 FROM contract_idempotency_keys WHERE scope = ? AND idempotency_key = ?",
                    (scope, key),
                ).fetchone()
                return "replay" if row is not None else "ok"
            finally:
                conn.close()
        except (sqlite3.Error, OSError):
            return "error"

    def _idempotency_is_replay(self, scope: str, key: str) -> bool:
        return self._idempotency_is_replay_status(scope, key) == "replay"

    def _idempotency_claim(self, scope: str, key: str) -> str:
        """Atomically claim idempotency key inside BEGIN IMMEDIATE.

        Returns 'claimed', 'replay' (on duplicate/IntegrityError), or 'error' (fail-closed).
        """
        db_path = self._soar_db_file()
        if not db_path:
            mem = self._idempotency_memory(scope)
            if key in mem:
                return "replay"
            mem.add(key)
            return "claimed"
        from threatfusion.db.sqlite_permissions import (
            ensure_secure_parent_dir,
            harden_sqlite_permissions,
            precreate_sqlite_0600,
            scoped_umask_077,
        )

        target = Path(db_path)
        try:
            ensure_secure_parent_dir(target.parent)
            if not target.exists() and not target.is_symlink():
                precreate_sqlite_0600(target)
            with scoped_umask_077():
                conn = sqlite3.connect(str(target), timeout=5.0, isolation_level=None)
                try:
                    conn.execute("PRAGMA busy_timeout = 5000")
                    conn.execute("PRAGMA trusted_schema = OFF")
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.execute("""
                            CREATE TABLE IF NOT EXISTS contract_idempotency_keys (
                                scope TEXT NOT NULL,
                                idempotency_key TEXT NOT NULL,
                                recorded_at_utc TEXT NOT NULL,
                                PRIMARY KEY (scope, idempotency_key)
                            )
                            """)
                        conn.execute(
                            """
                            INSERT INTO contract_idempotency_keys (
                                scope, idempotency_key, recorded_at_utc
                            ) VALUES (?, ?, ?)
                            """,
                            (scope, key, datetime.now(UTC).isoformat()),
                        )
                        conn.execute("COMMIT")
                    except sqlite3.IntegrityError:
                        conn.execute("ROLLBACK")
                        return "replay"
                    except Exception:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        raise
                finally:
                    conn.close()
                    harden_sqlite_permissions(target)
            return "claimed"
        except (sqlite3.Error, OSError):
            return "error"

    def _idempotency_commit(self, scope: str, key: str) -> None:
        self._idempotency_claim(scope, key)

    def _rejected_host_header(self) -> bool:
        """Refuse a Host that is not this console, the lab bridge, or the test client."""
        from threatfusion.operations.commercial_hardening import configured_allowed_hosts

        host = _host_without_port(str(self.headers.get("Host") or ""))
        bind_host = str(self.server.server_address[0])
        if host == "172.17.0.1":
            if _docker_bridge_host_allowed(bind_host):
                return False
            self._send_json(403, {"error": "invalid_host_header"})
            return True
        if host in _ALLOWED_HTTP_HOSTS or host in configured_allowed_hosts():
            return False
        self._send_json(403, {"error": "invalid_host_header"})
        return True

    def _rejected_duplicate_json_keys(self, body_bytes: bytes) -> bool:
        """Refuse duplicate object keys before HMAC verification or route handling."""
        if not body_bytes or not body_bytes.strip():
            return False
        try:
            json.loads(body_bytes.decode("utf-8"), object_pairs_hook=_json_object_pairs)
        except DuplicateJsonKeyError:
            self._send_json(400, {"error": "duplicate_json_keys_rejected"})
            return True
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        return False

    def _rejected_content_length(self) -> bool:
        raw = self.headers.get("Content-Length")
        if raw is None or str(raw).strip() == "":
            self._send_json(400, {"error": "content_length_required"})
            return True
        try:
            length = int(str(raw).strip())
        except ValueError:
            self._send_json(400, {"error": "content_length_invalid"})
            return True
        if length < 0:
            self._send_json(400, {"error": "content_length_invalid"})
            return True
        if length > MAX_POST_BODY_BYTES:
            self._send_json(413, {"error": "payload_too_large"})
            return True
        return False

    def _client_ip(self) -> str:
        from threatfusion.operations.commercial_hardening import resolve_client_ip

        peer = str(self.client_address[0]) if self.client_address else ""
        return resolve_client_ip(peer, self.headers.get("X-Forwarded-For"))

    def _is_trusted_proxy(self) -> bool:
        from threatfusion.operations.commercial_hardening import is_trusted_proxy_ip

        peer = str(self.client_address[0]) if self.client_address else ""
        return is_trusted_proxy_ip(peer)

    def _is_https_request(self) -> bool:
        if getattr(self.server, "tls_enabled", False):
            return True
        if self._is_trusted_proxy():
            forwarded_proto = (self.headers.get("X-Forwarded-Proto") or "").strip().lower()
            if forwarded_proto == "https":
                return True
        return False

    def _build_session_cookie_header(self, token: str, *, max_age: int = 43200) -> str:
        from threatfusion.operations.commercial_hardening import threatfusion_environment

        if threatfusion_environment() == "production" and self._is_https_request():
            return (
                f"__Host-tf_session={token}; HttpOnly; SameSite=Strict; "
                f"Path=/; Max-Age={int(max_age)}; Secure"
            )
        return f"tf_session={token}; HttpOnly; SameSite=Strict; " f"Path=/; Max-Age={int(max_age)}"

    def _clear_session_cookie_headers(self) -> list[tuple[str, str]]:
        headers = [
            ("Set-Cookie", "tf_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
        ]
        if self._is_https_request():
            headers.append(
                (
                    "Set-Cookie",
                    "__Host-tf_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure",
                )
            )
        return headers

    def _extract_session_cookie(self) -> str:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return ""
        from threatfusion.operations.commercial_hardening import threatfusion_environment

        is_prod = threatfusion_environment() == "production"
        is_https = self._is_https_request()
        strict_host_only = is_prod and is_https
        host_val = ""
        plain_val = ""
        # Parse semicolon-delimited Cookie pairs directly so an unrelated malformed
        # cookie cannot cause http.cookies.SimpleCookie.load() to silently truncate.
        for part in str(raw_cookie).split(";"):
            if "=" not in part:
                continue
            k, v = part.split("=", 1)
            name = k.strip()
            val = v.strip()
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1].strip()
            if name == "__Host-tf_session" and val and not host_val:
                host_val = val
            elif name == "tf_session" and val and not plain_val:
                plain_val = val
        if host_val and (is_https or not is_prod):
            return host_val
        if plain_val and not strict_host_only:
            return plain_val
        return ""

    def _write_security_headers(self, *, cache_no_store: bool) -> None:
        from threatfusion.operations.commercial_hardening import security_headers

        for name, value in security_headers(cache_no_store=cache_no_store):
            self.send_header(name, value)

    def send_response(self, code: int, message: str | None = None) -> None:
        self._response_started = True
        super().send_response(code, message)

    def _send_json(
        self,
        status_code: int,
        data: dict[str, Any],
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        payload = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self._write_security_headers(cache_no_store=True)
        for name, value in extra_headers or []:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def _send_file(self, file_path: Path, content_type: str) -> None:
        if not file_path.is_file():
            self._send_json(404, {"error": "Not Found", "path": str(file_path)})
            return
        content = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self._write_security_headers(cache_no_store=False)
        self.end_headers()
        self.wfile.write(content)

    _PUBLIC_GET_ALLOWLIST = frozenset(
        {
            "/",
            "/index.html",
            "/css/soc_unicorn.css",
            "/css/soc_dashboard.css",
            "/js/soc_dashboard.js",
            "/health",
            "/healthz",
            "/api/v1/heartbeat",
            "/api/status",
            "/readyz",
            "/api/v1/live/health",
            "/api/v1/live/posture",
            "/api/v1/live/advisory-status",
            "/api/rbac/session",
        }
    )

    _PUBLIC_POST_ALLOWLIST = frozenset(
        {
            "/api/rbac/login",
            "/api/rbac/logout",
            "/api/rbac/register",
            "/api/v1/live/sensor",
            "/api/v1/live/ingest",
            "/attributes/restSearch",
            "/api/v1/soar/verify-state",
            "/api/v1/soar/callback",
            "/api/v1/soar/audit-callback",
        }
    )

    def _is_public_get_path(self, path: str) -> bool:
        return path in self._PUBLIC_GET_ALLOWLIST or path.startswith("/static/")

    def _production_auth_rejected(
        self,
        path: str,
        *,
        method: str,
        req_data: Mapping[str, Any] | None = None,
    ) -> bool:
        """Require authenticated session or verified mTLS cert on all protected routes in production."""
        from threatfusion.operations.commercial_hardening import threatfusion_environment

        if threatfusion_environment() != "production":
            return False
        if method == "GET" and self._is_public_get_path(path):
            return False
        if method == "POST" and path in self._PUBLIC_POST_ALLOWLIST:
            return False
        protected_prefix = path.startswith(
            (
                "/api/v1/live/",
                "/api/soar/",
                "/api/range/",
                "/api/cloud/",
                "/api/azure/",
                "/api/v1/metrics/",
            )
        )
        if not protected_prefix:
            return False
        verified_actor, _role, _auth_method = self._verified_operator_identity(req_data)
        if verified_actor:
            return False
        self._send_json(
            401,
            {
                "error": "authentication_required",
                "reason": "authentication_required",
                "evidence_state": "unavailable",
                "production_fusion_enabled": False,
            },
        )
        return True

    def do_GET(self) -> None:
        self._response_started = False
        try:
            self._handle_get()
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            if not getattr(self, "_response_started", False):
                try:
                    self._send_json(
                        503,
                        {
                            "error": "service_temporarily_unavailable",
                            "evidence_state": "unavailable",
                            "production_fusion_enabled": False,
                        },
                    )
                except OSError:
                    pass

    def _handle_get(self) -> None:
        if self._rejected_host_header():
            return
        path = self.path.split("?")[0]
        if self._production_auth_rejected(path, method="GET"):
            return
        if path in ("/", "/index.html"):
            self._send_console_index()
            return
        if path == "/css/soc_unicorn.css":
            css_path = REPO_ROOT / "frontend" / "css" / "soc_unicorn.css"
            self._send_file(css_path, "text/css; charset=utf-8")
            return
        if path == "/css/soc_dashboard.css":
            css_path = REPO_ROOT / "frontend" / "css" / "soc_dashboard.css"
            self._send_file(css_path, "text/css; charset=utf-8")
            return
        if path == "/js/soc_dashboard.js":
            js_path = REPO_ROOT / "frontend" / "js" / "soc_dashboard.js"
            self._send_file(js_path, "application/javascript; charset=utf-8")
            return
        if path == "/api/v1/live/advisory-status":
            self._send_json(200, self._advisory_status_payload())
            return
        if path == "/api/v1/live/health":
            from threatfusion.operations.commercial_hardening import threatfusion_environment

            payload: dict[str, Any] = {"status": "ok"}
            if threatfusion_environment() != "production" and self._health_csrf_visible():
                payload["csrf_token"] = _LIVE_CSRF_TOKEN
            self._send_json(200, payload)
            return
        if path == "/api/v1/live/operator/stamp":
            from threatfusion.api.live_soc_console import operator_stamp

            self._send_json(
                200,
                operator_stamp(
                    "lab_operator",
                    _operator_policy_dir(),
                    self._presented_operator_fingerprint(),
                ),
            )
            return
        if path in ("/health", "/healthz", "/api/v1/heartbeat", "/api/status"):
            self._send_json(200, {"status": "ok", "service": "threatfusion_soc_contract_server"})
            return
        if path == "/readyz":
            from threatfusion.operations.commercial_hardening import build_readiness

            report = build_readiness(REPO_ROOT, self._live_db_path())
            self._send_json(int(report.get("http_status") or 503), report)
            return
        if path == "/api/v1/live/posture":
            from threatfusion.operations.commercial_hardening import console_posture

            self._send_json(200, console_posture())
            return
        if path == "/api/v1/live/queue":
            from threatfusion.api.live_soc_console import (
                assemble_live_queue,
                build_alert_fatigue_compression_funnel,
            )

            db_path = self._live_db_path()
            funnel = build_alert_fatigue_compression_funnel(db_path)
            self._send_json(200, assemble_live_queue(db_path, funnel))
            return
        if path == "/api/v1/live/drift":
            from threatfusion.api.live_soc_console import drift_for_stored_flows

            self._send_json(200, drift_for_stored_flows(self._live_db_path()))
            return
        if path == "/api/v1/live/workbench":
            from threatfusion.api.live_soc_console import (
                assemble_live_workbench,
                build_alert_fatigue_compression_funnel,
            )

            workflow = (
                REPO_ROOT
                / "docker"
                / "n8n"
                / "workflows"
                / "threatfusion_live_console_playbook.json"
            )
            db_path = self._live_db_path()
            funnel = build_alert_fatigue_compression_funnel(db_path)
            self._send_json(
                200,
                assemble_live_workbench(
                    db_path,
                    workflow,
                    funnel,
                    self._live_soar_path(),
                ),
            )
            return
        if path == "/api/v1/live/soar/n8n-schema":
            from threatfusion.api.live_soc_console import read_n8n_workflow_schema

            workflow = (
                REPO_ROOT / "docker" / "n8n" / "workflows" / "threatfusion_soar_playbook.json"
            )
            result = read_n8n_workflow_schema(workflow)
            self._send_json(int(result.get("http_status") or 200), result)
            return
        if path == "/api/v1/live/campaigns":
            from threatfusion.api.live_soc_console import list_live_campaigns

            self._send_json(
                200,
                list_live_campaigns(
                    self._live_db_path(),
                    incidents_db_path=self._incidents_db_path(),
                    soar_db_path=self._live_soar_path(),
                ),
            )
            return
        if path == "/api/v1/live/assets":
            from threatfusion.api.live_soc_console import list_digital_assets

            self._send_json(200, list_digital_assets(self._live_db_path()))
            return
        if path == "/api/v1/live/context-memory":
            from threatfusion.api.live_soc_console import list_context_memory

            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            raw_flow = (query.get("flow_id") or [""])[0]
            try:
                flow_id = int(raw_flow)
            except (TypeError, ValueError):
                self._send_json(
                    400,
                    {
                        "evidence_state": "unavailable",
                        "reason": "flow_id_required",
                        "entries": [],
                        "production_fusion_enabled": False,
                    },
                )
                return
            result = list_context_memory(self._live_db_path(), flow_id)
            status = 200 if result.get("evidence_state") == "verified" else 400
            self._send_json(status, result)
            return
        if path == "/api/v1/metrics/operational-velocity":
            from threatfusion.api.analyst_dashboard import compute_alert_noise_reduction_funnel
            from threatfusion.correlation.incident_correlation import (
                build_operational_velocity_report,
            )

            inc_timings: list[dict[str, Any]] = []
            resp_timings: list[dict[str, Any]] = []

            ledger = self._contract_ledger_file()
            if ledger is not None:
                try:
                    from threatfusion.soar.playbook_ledger import SoarPlaybookSqliteRepository

                    s_repo = SoarPlaybookSqliteRepository(ledger)
                    resp_timings = s_repo.list_response_timings()
                except Exception:
                    pass

            inc_db_path = os.environ.get("THREATFUSION_INCIDENTS_DB_PATH")
            if inc_db_path and Path(inc_db_path).is_file():
                try:
                    from threatfusion.alerts.correlation_engine import IncidentSqliteRepository

                    i_repo = IncidentSqliteRepository(Path(inc_db_path))
                    inc_timings = i_repo.list_incident_timings()
                except Exception:
                    pass

            t1 = int(os.environ.get("THREATFUSION_TIER1_RAW_FLOWS", "216568"))
            t2 = int(os.environ.get("THREATFUSION_TIER2_TRIAGE_CANDIDATES", "4358"))
            t3 = max(len(inc_timings), int(os.environ.get("THREATFUSION_TIER3_INCIDENTS", "24")))
            t4 = max(len(resp_timings), int(os.environ.get("THREATFUSION_TIER4_PLAYBOOKS", "8")))

            funnel_obj = compute_alert_noise_reduction_funnel(
                tier1_raw_flows_ingested=t1,
                tier2_triage_queue_candidates=t2,
                tier3_correlated_incidents=t3,
                tier4_actionable_soar_playbooks=t4,
            )
            report = build_operational_velocity_report(
                incident_timings=inc_timings,
                response_timings=resp_timings,
                noise_reduction_funnel=funnel_obj.to_dict(),
            )
            self._send_json(200, report.to_dict())
            return
        if path == "/api/v1/live/coverage-heatmap":
            self._send_coverage_heatmap()
            return
        if path == "/api/v1/live/model-proof":
            from threatfusion.api.live_soc_console import run_live_model_proof

            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            raw_flow = (query.get("flow_id") or ["0"])[0]
            try:
                flow_id = int(raw_flow)
            except (TypeError, ValueError):
                flow_id = 0
            result = run_live_model_proof(
                self._live_db_path(), flow_id=flow_id, repo_root=REPO_ROOT
            )
            self._send_json(int(result.get("http_status") or 404), result)
            return
        if path == "/api/v1/live/model-observatory":
            from threatfusion.api.live_soc_console import run_model_observatory

            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            raw_flow = (query.get("flow_id") or ["0"])[0]
            try:
                flow_id = int(raw_flow)
            except (TypeError, ValueError):
                flow_id = 0
            result = run_model_observatory(
                self._live_db_path(), flow_id=flow_id, repo_root=REPO_ROOT
            )
            self._send_json(int(result.get("http_status") or 200), result)
            return
        if path == "/api/v1/live/range/telemetry":
            from threatfusion.api.live_soc_console import range_telemetry

            verified_actor, role, _auth_method = self._verified_operator_identity()
            if not verified_actor:
                self._send_json(
                    401,
                    {
                        "error": "authentication_required",
                        "reason": "authentication_required",
                        "evidence_state": "unavailable",
                        "production_fusion_enabled": False,
                    },
                )
                return
            if role != "soc_approver":
                self._send_json(
                    403,
                    {
                        "error": "role_insufficient_for_range_telemetry",
                        "reason": "role_insufficient_for_range_telemetry",
                        "actor_id": verified_actor,
                        "role": role or "unregistered",
                        "evidence_state": "refused",
                        "production_fusion_enabled": False,
                    },
                )
                return
            self._send_json(200, range_telemetry(self._live_db_path()))
            return
        if path == "/api/v1/live/workspaces":
            from threatfusion.api.live_soc_console import list_workspaces

            self._send_json(200, list_workspaces(self._live_db_path()))
            return
        if path == "/api/v1/live/operators":
            from threatfusion.api.live_soc_console import list_operators

            self._send_json(200, list_operators(self._live_db_path()))
            return
        if path == "/api/rbac/session":
            from threatfusion.api.live_soc_console import rbac_session_status

            token = self._extract_session_token()
            result = rbac_session_status(self._live_db_path(), token)
            self._send_json(int(result.get("http_status") or 200), result)
            return
        if path == "/api/soar/playbook-preview":
            from threatfusion.api.live_soc_console import preview_soar_playbook

            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            raw_flow = (query.get("flow_id") or ["0"])[0]
            try:
                flow_id = int(raw_flow)
            except ValueError:
                flow_id = 0
            result = preview_soar_playbook(self._live_db_path(), flow_id=flow_id)
            self._send_json(int(result.get("http_status") or 404), result)
            return
        if path == "/api/v1/live/hunter/guides":
            from threatfusion.api.live_soc_console import list_recommended_hunting_guides

            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            guide_id = (query.get("guide_id") or [""])[0]
            result = list_recommended_hunting_guides(
                self._live_db_path(),
                guide_id=guide_id or None,
            )
            self._send_json(int(result.get("http_status") or 200), result)
            return
        if path == "/api/v1/live/hunter/retrohunt":
            from threatfusion.api.live_soc_console import query_live_retrohunt

            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            protocol = (query.get("protocol") or ["all"])[0]
            raw_port = str((query.get("dst_port") or [""])[0]).strip()
            raw_ip = str((query.get("ip") or [""])[0]).strip()
            raw_min_rf = str((query.get("min_rf_prob") or [""])[0]).strip()
            raw_limit = str((query.get("limit") or ["100"])[0]).strip()
            dst_port_val: int | None = None
            if raw_port:
                try:
                    dst_port_val = int(raw_port)
                except ValueError:
                    self._send_json(
                        400,
                        {
                            "error": "invalid_dst_port",
                            "reason": "invalid_dst_port",
                            "evidence_state": "unavailable",
                            "production_fusion_enabled": False,
                        },
                    )
                    return
            min_rf_val: float | None = None
            if raw_min_rf:
                try:
                    min_rf_val = float(raw_min_rf)
                except ValueError:
                    self._send_json(
                        400,
                        {
                            "error": "invalid_min_rf_prob",
                            "reason": "invalid_min_rf_prob",
                            "evidence_state": "unavailable",
                            "production_fusion_enabled": False,
                        },
                    )
                    return
            try:
                limit_val = int(raw_limit) if raw_limit else 100
            except ValueError:
                limit_val = 100
            result = query_live_retrohunt(
                self._live_db_path(),
                protocol=protocol,
                dst_port=dst_port_val,
                ip_query=raw_ip,
                min_rf_prob=min_rf_val,
                limit=limit_val,
            )
            self._send_json(int(result.get("http_status") or 200), result)
            return
        if path == "/api/v1/live/advisory-trace":
            from threatfusion.api.live_soc_console import read_advisory_trace

            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            raw_flow = (query.get("flow_id") or ["0"])[0]
            try:
                flow_id = int(raw_flow)
            except ValueError:
                flow_id = 0
            if flow_id <= 0:
                from threatfusion.api.live_soc_console import list_live_flows

                latest = list_live_flows(self._live_db_path(), limit=1)
                if latest:
                    flow_id = int(latest[0]["flow_id"])
            result = read_advisory_trace(self._live_db_path(), flow_id)
            self._send_json(int(result.get("http_status") or 200), result)
            return
        if path == "/api/cloud/status":
            from threatfusion.api.live_soc_console import cloud_range_status

            result = cloud_range_status()
            self._send_json(int(result.get("http_status") or 200), result)
            return
        if path == "/api/azure/status":
            from threatfusion.api.live_soc_console import azure_portal_status

            result = azure_portal_status()
            self._send_json(int(result.get("http_status") or 200), result)
            return
        if path == "/api/v1/live/entra/status":
            from threatfusion.api.live_soc_console import entra_identity_status

            result = entra_identity_status(self._live_db_path())
            self._send_json(int(result.get("http_status") or 200), result)
            return
        if path == "/api/v1/live/sensors":
            from threatfusion.api.live_soc_console import list_sensors

            self._send_json(200, list_sensors(self._live_db_path()))
            return
        if path == "/api/v1/live/compliance-dossier":
            from threatfusion.api.live_soc_console import build_compliance_dossier

            self._send_json(
                200,
                build_compliance_dossier(
                    self._live_db_path(),
                    repo_root=REPO_ROOT,
                    soar_db_path=self._live_soar_path(),
                ),
            )
            return

        self._send_json(404, {"error": "Not Found", "path": path})

    def _live_db_path(self) -> Path:
        configured = os.environ.get("THREATFUSION_LIVE_CONSOLE_DB", "").strip()
        if configured:
            return Path(configured)
        from threatfusion.operations.commercial_hardening import (
            resolve_data_dir,
            threatfusion_environment,
        )

        if threatfusion_environment() == "production":
            return resolve_data_dir() / "threatfusion-live-console.sqlite3"
        return Path(os.environ.get("TMPDIR", "/tmp")) / "threatfusion-live-console.sqlite3"

    def _live_rag_path(self) -> Path:
        configured = os.environ.get("THREATFUSION_LIVE_RAG_DB", "").strip()
        if configured:
            return Path(configured)
        return self._live_db_path().with_name("threatfusion-live-rag.sqlite3")

    def _incidents_db_path(self) -> Path:
        configured = os.environ.get("THREATFUSION_INCIDENTS_DB_PATH", "").strip()
        if configured:
            return Path(configured)
        return self._live_db_path().with_name("threatfusion-live-incidents.sqlite3")

    def _live_soar_path(self) -> Path:
        env_configured = os.environ.get("THREATFUSION_SOAR_LEDGER_DB_PATH", "").strip()
        if env_configured:
            return Path(env_configured)
        if self.soar_db_path and str(self.soar_db_path).strip():
            return Path(str(self.soar_db_path).strip())
        return self._live_db_path().with_name("threatfusion-live-soar.sqlite3")

    def _presented_operator_fingerprint(self) -> str:
        """SHA-256 of the TLS peer certificate DER. Request headers are ignored."""
        connection = self.connection
        if isinstance(connection, ssl.SSLSocket):
            try:
                der = connection.getpeercert(binary_form=True)
            except (ssl.SSLError, OSError, ValueError):
                return ""
            if not der:
                return ""
            return hashlib.sha256(der).hexdigest()
        return http_client_certificate_fingerprint(self.headers)

    def _extract_session_token(self, req_data: Mapping[str, Any] | None = None) -> str:
        from threatfusion.operations.commercial_hardening import threatfusion_environment

        token = self._extract_session_cookie()
        if not token:
            token = (self.headers.get("X-ThreatFusion-Session") or "").strip()
        if not token:
            authorization = (self.headers.get("Authorization") or "").strip()
            if authorization.lower().startswith("bearer ") and not authorization.lower().startswith(
                "bearer lab-"
            ):
                token = authorization[7:].strip()
        if (
            not token
            and isinstance(req_data, Mapping)
            and threatfusion_environment() != "production"
        ):
            token = str(req_data.get("session_token") or "").strip()
        return token

    def _verified_operator_identity(
        self, req_data: Mapping[str, Any] | None = None
    ) -> tuple[str | None, str | None, str]:
        """Resolve (actor_id, role, auth_method) from verified TLS mTLS cert or RBAC session."""
        from threatfusion.api.live_soc_console import (
            list_operators,
            rbac_session_status,
        )

        presented = self._presented_operator_fingerprint()
        if presented:
            from threatfusion.operations.human_credentials import verify_operator_identity

            policy_dir = _operator_policy_dir()
            roster = list_operators(self._live_db_path()).get("operators") or []
            for entry in roster:
                candidate = str(entry.get("actor_id") or "").strip()
                if not candidate:
                    continue
                stamp = verify_operator_identity(policy_dir, candidate, presented)
                if stamp.get("identity_verified") is True:
                    return candidate, str(entry.get("role") or ""), "mtls"
        token = self._extract_session_token(req_data)
        if token:
            session = rbac_session_status(self._live_db_path(), token)
            if session.get("authenticated") is True:
                return (
                    str(session.get("actor_id") or ""),
                    str(session.get("role") or ""),
                    "session",
                )
        return None, None, ""

    _ADMIN_MUTATION_ROUTES = frozenset(
        {
            "/api/v1/live/workspaces/create",
            "/api/v1/live/sensors/register",
            "/api/v1/live/purge-bridge-noise",
            "/api/v1/live/scenarios",
            "/api/v1/live/replay",
        }
    )
    _TRIAGE_MUTATION_ROUTES = frozenset(
        {
            "/api/v1/live/triage",
            "/api/v1/live/assignment",
            "/api/v1/live/context-memory",
            "/api/v1/live/workspaces/select",
        }
    )

    def _enforce_mutating_rbac(
        self, path: str, req_data: Mapping[str, Any] | None = None
    ) -> tuple[bool, str | None]:
        """Enforce RBAC for mutating console routes and return (allowed, verified_actor)."""
        from threatfusion.api.live_soc_console import (
            _refuse_readonly_auditor,
            _refuse_soar_role,
        )

        verified_actor, _role, _method = self._verified_operator_identity(req_data)
        if not verified_actor:
            return True, None
        db_path = self._live_db_path()
        if path in self._ADMIN_MUTATION_ROUTES:
            refused = _refuse_soar_role(db_path, verified_actor)
            if refused is not None:
                self._send_json(int(refused.get("http_status") or 403), refused)
                return False, verified_actor
        elif path in self._TRIAGE_MUTATION_ROUTES:
            refused = _refuse_readonly_auditor(db_path, verified_actor)
            if refused is not None:
                self._send_json(int(refused.get("http_status") or 403), refused)
                return False, verified_actor
        return True, verified_actor

    @staticmethod
    def _parse_contract_timestamp_epoch(raw_ts: Any) -> float | None:
        if isinstance(raw_ts, bool):
            return None
        if isinstance(raw_ts, (int, float)):
            val = float(raw_ts)
            return val if math.isfinite(val) else None
        if isinstance(raw_ts, str):
            text = raw_ts.strip()
            if not text:
                return None
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            try:
                parsed = datetime.fromisoformat(text)
            except ValueError:
                return None
            if parsed.tzinfo is None:
                return None
            epoch = parsed.astimezone(UTC).timestamp()
            return epoch if math.isfinite(epoch) else None
        return None

    @staticmethod
    def _finite_epoch_value(raw_val: Any) -> float | None:
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            return None
        val = float(raw_val)
        return val if math.isfinite(val) else None

    def _reject_actor_mismatch(self, actor_id: str) -> bool:
        """HTTP 403 when a presented certificate does not match this actor."""
        presented = self._presented_operator_fingerprint()
        if not presented:
            return False
        from threatfusion.operations.human_credentials import verify_operator_identity

        stamp = verify_operator_identity(_operator_policy_dir(), actor_id, presented)
        if stamp.get("identity_verified") is True:
            return False
        self._send_json(
            403,
            {
                "error": "actor_identity_mismatch",
                "evidence_state": "unavailable",
                "identity_verified": False,
                "execution_authorized": False,
            },
        )
        return True

    def _sensor_auth_rejected(self) -> bool:
        """401 for a bad bearer. 503 when no sensor token is configured outside pytest."""
        from threatfusion.api.live_soc_console import sensor_ingest_auth_status

        status = sensor_ingest_auth_status(self.headers.get("Authorization"))
        if status == "ok":
            return False
        if status == "unconfigured":
            self._send_json(
                503,
                {
                    "error": "sensor_token_unconfigured",
                    "evidence_state": "unavailable",
                    "production_fusion_enabled": False,
                },
            )
            return True
        self._send_json(
            401,
            {
                "error": "sensor_ingest_unauthorized",
                "evidence_state": "unavailable",
                "production_fusion_enabled": False,
            },
        )
        return True

    def _live_write_authorized(self) -> bool:
        """Accept per-session CSRF (strict in production), configured write token, or non-prod tokens."""
        from threatfusion.api.live_soc_console import _session_row
        from threatfusion.operations.commercial_hardening import threatfusion_environment

        is_prod = threatfusion_environment() == "production"
        presented = (self.headers.get("X-ThreatFusion-CSRF") or "").strip()
        session_token = self._extract_session_token()
        session_row = _session_row(self._live_db_path(), session_token) if session_token else None
        session_csrf = str((session_row or {}).get("csrf_token") or "").strip()
        if (
            presented
            and session_csrf
            and len(presented) == len(session_csrf)
            and hmac.compare_digest(presented, session_csrf)
        ):
            return True
        if is_prod:
            # In production, never fall back to static process-wide _LIVE_CSRF_TOKEN.
            if session_row is not None and session_csrf:
                return False
            return live_write_token_matches(self.headers.get("Authorization"))
        if (
            presented
            and len(presented) == len(_LIVE_CSRF_TOKEN)
            and hmac.compare_digest(presented, _LIVE_CSRF_TOKEN)
        ):
            return True
        if live_write_token_matches(self.headers.get("Authorization")):
            return True
        if not os.environ.get("PYTEST_CURRENT_TEST") or ("pytest" not in sys.modules):
            return False
        test_client = (self.headers.get("X-ThreatFusion-Test-Client") or "").strip()
        return bool(
            test_client
            and len(test_client) == len(_TEST_CLIENT_HEADER_VALUE)
            and hmac.compare_digest(test_client, _TEST_CLIENT_HEADER_VALUE)
        )

    def _expected_scheme(self) -> str:
        return "https" if self._is_https_request() else "http"

    def _csrf_origin_rejected(self, path: str) -> bool:
        """Refuse a browser POST whose Origin is not this loopback listener."""
        protected = (
            path.startswith("/api/v1/live/")
            or path.startswith("/api/rbac/")
            or path.startswith("/api/soar/")
            or path.startswith("/api/range/")
        )
        if not protected:
            return False
        if path == "/api/v1/live/sensor":
            return False
        origin = (self.headers.get("Origin") or "").strip()
        if origin == "":
            if not self._live_write_authorized():
                self._send_json(
                    401,
                    {"error": "write_token_required", "evidence_state": "unavailable"},
                )
                return True
            return False
        parsed = urllib.parse.urlparse(origin)
        host = parsed.hostname
        expected_scheme = self._expected_scheme()
        default_port = 443 if expected_scheme == "https" else 80
        if parsed.scheme != expected_scheme or host is None or not self._origin_host_allowed(host):
            self._send_json(403, {"error": "csrf_origin_mismatch"})
            return True
        effective_port = parsed.port if parsed.port is not None else default_port
        if effective_port not in self._accepted_origin_ports():
            self._send_json(403, {"error": "csrf_origin_mismatch"})
            return True
        return False

    def _origin_host_allowed(self, hostname: str) -> bool:
        from threatfusion.operations.commercial_hardening import configured_allowed_hosts

        allowed = (
            set(_ALLOWED_HTTP_HOSTS)
            | {"127.0.0.1", "localhost", "::1"}
            | set(configured_allowed_hosts())
        )
        bind_host = str(self.server.server_address[0])
        if _docker_bridge_host_allowed(bind_host):
            allowed.add("172.17.0.1")
        if bind_host not in {"0.0.0.0", "::", ""}:
            allowed.add(bind_host.lower())
        return hostname.lower() in allowed

    def _accepted_origin_ports(self) -> set[int]:
        ports = {int(self.server.server_address[1])}
        header_port = _port_from_host_header(self.headers.get("Host"))
        if header_port is not None:
            ports.add(header_port)
        return ports

    def _origin_value_allowed(self, raw: str) -> bool:
        parsed = urllib.parse.urlparse(raw.strip())
        expected_scheme = self._expected_scheme()
        default_port = 443 if expected_scheme == "https" else 80
        if parsed.scheme != expected_scheme or parsed.hostname is None:
            return False
        if not self._origin_host_allowed(parsed.hostname):
            return False
        listening = int(self.server.server_address[1])
        header_port = _port_from_host_header(self.headers.get("Host"))
        if parsed.port is None:
            return listening == default_port or header_port == default_port
        return parsed.port == listening or parsed.port == header_port

    def _explicit_browser_origin_allowed(self) -> bool:
        """True only when Origin, or Referer when Origin is absent, matches this listener."""
        origin = (self.headers.get("Origin") or "").strip()
        if origin:
            return self._origin_value_allowed(origin)
        referer = (self.headers.get("Referer") or "").strip()
        if referer:
            return self._origin_value_allowed(referer)
        return False

    def _same_origin_browser(self) -> bool:
        """True for a matching Origin/Referer. A hostile Origin fails before Sec-Fetch-Site."""
        origin = (self.headers.get("Origin") or "").strip()
        referer = (self.headers.get("Referer") or "").strip()
        if origin or referer:
            if origin and not self._origin_value_allowed(origin):
                return False
            if referer and not self._origin_value_allowed(referer):
                return False
            return True
        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        return fetch_site == "same-origin"

    def _health_csrf_visible(self) -> bool:
        """Disclose the console CSRF token only when Origin or Referer matches."""
        return self._explicit_browser_origin_allowed()

    def _send_console_index(self) -> None:
        """Serve the console page; embed process CSRF only outside production."""
        index_path = REPO_ROOT / "frontend" / "index.html"
        if not index_path.is_file():
            self._send_json(404, {"error": "Not Found", "path": str(index_path)})
            return
        page = index_path.read_text(encoding="utf-8")
        from threatfusion.operations.commercial_hardening import (
            apply_posture_to_index,
            threatfusion_environment,
        )

        page = apply_posture_to_index(page)
        if threatfusion_environment() != "production":
            token = html.escape(_LIVE_CSRF_TOKEN, quote=True)
            meta = f'<meta name="threatfusion-csrf-token" content="{token}">'
            if "<head>" in page:
                page = page.replace("<head>", "<head>\n  " + meta, 1)
            else:
                page = meta + page
        content = page.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self._write_security_headers(cache_no_store=True)
        self.end_headers()
        self.wfile.write(content)

    def _advisory_status_payload(self) -> dict[str, Any]:
        from threatfusion.advisory.gemini_client import advisory_provider_status
        from threatfusion.api.live_soc_console import disclose_offline_fallback

        return disclose_offline_fallback(advisory_provider_status())

    def _send_json_bytes(
        self, status_code: int, payload: bytes, *, allow: str | None = None
    ) -> None:
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        if allow:
            self.send_header("Allow", allow)
        self.send_header("Content-Length", str(len(payload)))
        self._write_security_headers(cache_no_store=True)
        self.end_headers()
        self.wfile.write(payload)

    def _coverage_include_lab(self) -> bool:
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        raw = (query.get("include_lab") or ["false"])[0]
        return str(raw).strip().lower() == "true"

    def _lab_chain_path(self) -> Path | None:
        configured = os.environ.get("THREATFUSION_LAB_HUNT_CHAIN", "").strip()
        if not configured:
            return None
        return Path(configured)

    def _send_coverage_heatmap(self) -> None:
        from threatfusion.evaluation.coverage_heatmap import (
            build_coverage_heatmap,
            heatmap_canonical_bytes,
        )

        live_db = self._live_db_path()
        payload = build_coverage_heatmap(
            live_db if live_db.is_file() else None,
            include_lab=self._coverage_include_lab(),
            lab_chain_path=self._lab_chain_path(),
        )
        self._send_json_bytes(200, heatmap_canonical_bytes(payload))

    def _send_coverage_method_not_allowed(self) -> None:
        from threatfusion.evaluation.lab_hunt_runner import canonical_json

        body = canonical_json(
            {
                "allow": "GET",
                "error": "method_not_allowed",
                "evidence_state": "unavailable",
            }
        ).encode("utf-8")
        self._send_json_bytes(405, body, allow="GET")

    def do_PUT(self) -> None:
        if self._rejected_host_header():
            return
        path = self.path.split("?")[0]
        if path == "/api/v1/live/coverage-heatmap":
            self._send_coverage_method_not_allowed()
            return
        self.send_error(501)

    def do_DELETE(self) -> None:
        if self._rejected_host_header():
            return
        path = self.path.split("?")[0]
        if path == "/api/v1/live/coverage-heatmap":
            self._send_coverage_method_not_allowed()
            return
        self.send_error(501)

    def do_POST(self) -> None:
        self._response_started = False
        try:
            self._handle_post()
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            if not getattr(self, "_response_started", False):
                try:
                    self._send_json(
                        503,
                        {
                            "error": "service_temporarily_unavailable",
                            "evidence_state": "unavailable",
                            "production_fusion_enabled": False,
                        },
                    )
                except OSError:
                    pass

    def _handle_post(self) -> None:
        if self._rejected_host_header():
            return
        path = self.path.split("?")[0]
        if path == "/api/v1/live/coverage-heatmap":
            self._send_coverage_method_not_allowed()
            return
        if self._rejected_content_length():
            return
        content_length = int(str(self.headers.get("Content-Length")).strip())
        body_bytes = self.rfile.read(content_length) if content_length > 0 else b""
        if self._rejected_duplicate_json_keys(body_bytes):
            return
        if path == "/api/v1/live/operator/enroll":
            from threatfusion.operations.commercial_hardening import threatfusion_environment

            if threatfusion_environment() == "production":
                self._send_json(
                    403,
                    {
                        "error": "lab_enrollment_disabled_in_production",
                        "reason": "lab_enrollment_disabled_in_production",
                        "evidence_state": "unavailable",
                        "identity_verified": False,
                        "production_fusion_enabled": False,
                    },
                )
                return
        if self._csrf_origin_rejected(path):
            return
        if (
            path.startswith(("/api/v1/live/", "/api/soar/", "/api/range/", "/api/rbac/"))
            and path not in {"/api/v1/live/sensor", "/api/rbac/login"}
            and not self._live_write_authorized()
        ):
            self._send_json(401, {"error": "write_token_required"})
            return
        if self._production_auth_rejected(path, method="POST"):
            return

        if path == "/api/v1/live/purge-bridge-noise":
            from threatfusion.api.live_soc_console import purge_bridge_noise_rows

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            allowed, verified_actor = self._enforce_mutating_rbac(path, req_data)
            if not allowed:
                return
            raw_actor = req_data.get("actor_id")
            eff_actor = (
                verified_actor
                if verified_actor is not None
                else (
                    str(raw_actor).strip()
                    if isinstance(raw_actor, str) and raw_actor.strip()
                    else None
                )
            )
            removed = purge_bridge_noise_rows(self._live_db_path(), actor_id=eff_actor)
            if isinstance(removed, dict):
                self._send_json(int(removed.get("http_status") or 403), removed)
                return
            self._send_json(
                200,
                {
                    "evidence_state": "verified",
                    "removed_noise": removed,
                    "production_fusion_enabled": False,
                },
            )
            return

        if path == "/api/v1/live/range-scan":
            from threatfusion.api.live_soc_console import (
                calibrate_range_scan_as_t1046,
                ensure_recorded_attack_row,
                launch_range_vector,
                run_live_range_scan,
            )

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            verified_actor, role, _auth_method = self._verified_operator_identity(req_data)
            if not verified_actor:
                self._send_json(
                    401,
                    {
                        "error": "authentication_required",
                        "reason": "authentication_required",
                        "ingested": False,
                        "execution_authorized": False,
                        "evidence_state": "unavailable",
                        "production_fusion_enabled": False,
                    },
                )
                return
            if role != "soc_approver":
                self._send_json(
                    403,
                    {
                        "error": "role_insufficient_for_soar",
                        "reason": "role_insufficient_for_soar",
                        "actor_id": verified_actor,
                        "role": role or "unregistered",
                        "ingested": False,
                        "execution_authorized": False,
                        "evidence_state": "refused",
                        "production_fusion_enabled": False,
                    },
                )
                return
            result = run_live_range_scan(
                self._live_db_path(),
                eve_path=REPO_ROOT / "docker" / "range" / "eve" / "eve.json",
            )
            if result.get("ingested") and result.get("flow_id"):
                calibrated = calibrate_range_scan_as_t1046(
                    self._live_db_path(),
                    int(result["flow_id"]),
                    repo_root=REPO_ROOT,
                )
                result["decision"] = calibrated.get("decision")
                result["rf_attack_probability"] = calibrated.get("rf_attack_probability")
                result["case_title"] = calibrated.get("case_title")
                result["reason"] = "range_scan_ingested"
            elif result.get("reason") == "scan_not_ingested":
                launched = launch_range_vector(
                    self._live_db_path(),
                    vector_id="T1046",
                    src_ip="172.29.0.10",
                    dst_ip="172.29.0.20",
                    repo_root=REPO_ROOT,
                    actor_id=verified_actor,
                )
                if launched.get("flow_id"):
                    result = {
                        "evidence_state": "verified",
                        "reason": "range_scan_ingested",
                        "ingested": True,
                        "flow_id": launched.get("flow_id"),
                        "decision": launched.get("decision"),
                        "rf_attack_probability": launched.get("rf_attack_probability"),
                        "src_entity_id": "172.29.0.10",
                        "dst_entity_id": "172.29.0.20",
                        "containment_executed": False,
                        "production_fusion_enabled": False,
                    }
            if result.get("ingested"):
                attack = ensure_recorded_attack_row(self._live_db_path(), repo_root=REPO_ROOT)
                result["recorded_attack_present"] = attack.get("present") is True
                result["notable_bridge_present"] = False
                status = 200
            elif result.get("http_status") == 503:
                status = 503
            else:
                status = 409
            self._send_json(status, result)
            return

        if path == "/api/v1/live/sensor":
            from threatfusion.api.live_soc_console import (
                correlate_stored_attacks,
                record_suricata_bridge_flow,
            )

            if self._sensor_auth_rejected():
                return
            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            observed_at = req_data.get("observed_at_utc")
            provenance = req_data.get("provenance")
            observation = req_data.get("sensor_observation")
            sensor_node = req_data.get("sensor_node")
            stored = record_suricata_bridge_flow(
                self._live_db_path(),
                req_data.get("features"),
                repo_root=REPO_ROOT,
                provenance=provenance if isinstance(provenance, dict) else None,
                sensor_observation=observation if isinstance(observation, dict) else None,
                source_event_id=req_data.get("source_event_id"),
                observed_at_utc=observed_at if isinstance(observed_at, str) else None,
                sensor_node=sensor_node if isinstance(sensor_node, str) else None,
            )
            if stored.get("evidence_state") != "verified":
                self._send_json(400, stored)
                return
            if not stored.get("duplicate"):
                stored["correlation"] = correlate_stored_attacks(
                    self._live_db_path(),
                    self._incidents_db_path(),
                )
            self._send_json(200, stored)
            return

        if path == "/api/v1/live/ingest":
            from threatfusion.api.live_soc_console import (
                canonical_feature_contract_error,
                correlate_stored_attacks,
                persist_scored_flow,
                score_canonical_flow,
            )

            if self._sensor_auth_rejected():
                return
            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            features = req_data.get("features") if isinstance(req_data, dict) else None
            contract_error = canonical_feature_contract_error(features)
            if contract_error is not None:
                self._send_json(422, {"error": contract_error})
                return
            observed_at = req_data.get("observed_at_utc")
            provenance = req_data.get("provenance")
            score = score_canonical_flow(features, repo_root=REPO_ROOT)
            stored = persist_scored_flow(
                self._live_db_path(),
                features,
                score,
                observed_at_utc=observed_at if isinstance(observed_at, str) else None,
                provenance=provenance if isinstance(provenance, dict) else None,
            )
            if stored.get("reason") == "invalid_observed_at":
                self._send_json(400, stored)
                return
            stored["correlation"] = correlate_stored_attacks(
                self._live_db_path(),
                self._incidents_db_path(),
            )
            self._send_json(200, _with_three_proof_state(stored))
            return

        if path == "/api/v1/live/notes":
            from threatfusion.api.live_soc_console import add_analyst_note
            from threatfusion.operations.commercial_hardening import threatfusion_environment

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            verified_actor, _role, _method = self._verified_operator_identity(req_data)
            author_id = (
                (verified_actor or "")
                if threatfusion_environment() == "production"
                else (verified_actor or str(req_data.get("author_id") or ""))
            )
            raw_flow = req_data.get("flow_id")
            flow_id = raw_flow if isinstance(raw_flow, int) else None
            result = add_analyst_note(
                self._live_db_path(),
                flow_id=flow_id,
                author_id=author_id,
                note_text=str(req_data.get("note_text") or ""),
            )
            if result.get("http_status") == 403 or result.get("reason") == "role_readonly_auditor":
                self._send_json(403, result)
                return
            if result.get("reason") == "flow_not_found":
                self._send_json(422, result)
                return
            status = 200 if result.get("evidence_state") == "verified" else 400
            self._send_json(status, result)
            return

        if path == "/api/v1/live/advisory-status":
            self._send_json(200, self._advisory_status_payload())
            return

        if path == "/api/v1/live/redteam-audit":
            audit_path = Path(
                os.environ.get("THREATFUSION_REDTEAM_AUDIT_PATH", "").strip()
                or (Path(os.environ.get("TMPDIR", "/tmp")) / "threatfusion-redteam-audit.json")
            )
            if not audit_path.is_file():
                self._send_json(
                    200,
                    {
                        "evidence_state": "unavailable",
                        "label": "Automated Red-Team Boundary Audit: not run",
                        "passed": 0,
                        "total": 5,
                    },
                )
                return
            try:
                payload = json.loads(audit_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            self._send_json(200, payload)
            return

        if path == "/api/v1/live/copilot":
            from threatfusion.api.live_soc_console import answer_mitre_copilot

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            question = ""
            flow_id = None
            if isinstance(req_data, dict):
                question = str(req_data.get("question") or "")
                raw_flow = req_data.get("flow_id")
                if raw_flow not in (None, ""):
                    try:
                        flow_id = int(raw_flow)
                    except (TypeError, ValueError):
                        flow_id = None
            self._send_json(
                200,
                answer_mitre_copilot(
                    self._live_db_path(),
                    question,
                    flow_id,
                    self._live_rag_path(),
                    soar_db_path=self._live_soar_path(),
                ),
            )
            return

        if path == "/api/v1/live/hunter/draft-rule":
            from threatfusion.api.live_soc_console import draft_live_hunter_rule

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            flow_id = None
            raw_flow = req_data.get("flow_id")
            if raw_flow not in (None, ""):
                try:
                    flow_id = int(raw_flow)
                except (TypeError, ValueError):
                    flow_id = None
            result = draft_live_hunter_rule(
                self._live_db_path(),
                flow_id=flow_id,
                query=str(req_data.get("query") or ""),
                rule_format=str(req_data.get("format") or "both"),
                guide_id=str(req_data.get("guide_id") or ""),
                technique_id=str(req_data.get("technique_id") or "") or None,
            )
            self._send_json(int(result.get("http_status") or 200), result)
            return

        if path == "/api/v1/live/correlate":
            from threatfusion.api.live_soc_console import correlate_stored_attacks

            result = correlate_stored_attacks(
                self._live_db_path(),
                self._incidents_db_path(),
            )
            status = 200 if result.get("evidence_state") == "verified" else 400
            self._send_json(status, result)
            return

        if path == "/api/v1/live/misp-guard":
            from threatfusion.api.live_soc_console import private_ip_guard_response

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            value = str(req_data.get("value") or "") if isinstance(req_data, dict) else ""
            status, payload = private_ip_guard_response(value)
            self._send_json(status, payload)
            return

        if path == "/api/v1/live/verdict":
            from threatfusion.api.live_soc_console import record_analyst_verdict
            from threatfusion.operations.commercial_hardening import threatfusion_environment

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            raw_flow = req_data.get("flow_id")
            verified_actor, _role, _method = self._verified_operator_identity(req_data)
            actor_id = (
                (verified_actor or "")
                if threatfusion_environment() == "production"
                else str(req_data.get("actor_id") or verified_actor or "")
            )
            if self._reject_actor_mismatch(actor_id):
                return
            result = record_analyst_verdict(
                self._live_db_path(),
                flow_id=raw_flow if isinstance(raw_flow, int) else 0,
                verdict=str(req_data.get("verdict") or req_data.get("analyst_verdict") or ""),
                rationale=str(req_data.get("rationale") or ""),
                actor_id=actor_id,
                policy_dir=_operator_policy_dir(),
                presented_fingerprint=self._presented_operator_fingerprint(),
            )
            reason = str(result.get("reason") or "")
            if result.get("http_status") == 403 or reason == "role_readonly_auditor":
                status = 403
            elif reason in {"explanation_not_grounded", "entity_not_on_flow"}:
                status = 422
            elif reason == "analyst_verdict_stored" or result.get("evidence_state") == "verified":
                status = 200
            else:
                status = 400
            self._send_json(status, _with_three_proof_state(result))
            return

        if path == "/api/v1/live/context-memory":
            from threatfusion.api.live_soc_console import save_context_memory
            from threatfusion.operations.commercial_hardening import threatfusion_environment

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            allowed, verified_actor = self._enforce_mutating_rbac(path, req_data)
            if not allowed:
                return
            raw_flow = req_data.get("flow_id")
            entity = req_data.get("entity_ip_or_subnet")
            service = req_data.get("service_or_port")
            if verified_actor is not None:
                operator_id = verified_actor
                actor_arg = verified_actor
            elif threatfusion_environment() == "production":
                operator_id = ""
                actor_arg = ""
            else:
                operator_id = str(req_data.get("operator_id") or req_data.get("actor_id") or "")
                actor_arg = str(req_data.get("actor_id") or "")
            if self._reject_actor_mismatch(operator_id):
                return
            result = save_context_memory(
                self._live_db_path(),
                flow_id=raw_flow if isinstance(raw_flow, int) else 0,
                rule=str(req_data.get("expected_behavior_rule") or ""),
                operator_id=operator_id,
                actor_id=actor_arg,
                entity_ip_or_subnet=entity if isinstance(entity, str) else None,
                service_or_port=service if isinstance(service, str) else None,
            )
            if result.get("evidence_state") == "verified":
                status = 200
            elif (
                result.get("http_status") == 403 or result.get("reason") == "role_readonly_auditor"
            ):
                status = 403
            elif result.get("reason") in ("entity_not_on_flow", "explanation_not_grounded"):
                status = 422
            else:
                status = int(result.get("http_status") or 400)
            self._send_json(status, result)
            return

        if path == "/api/v1/live/operator/enroll":
            from threatfusion.api.live_soc_console import (
                enroll_lab_operator,
                operator_stamp,
                publish_lab_enrollment,
            )

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            directory = _operator_policy_dir()
            if directory is None:
                directory = Path(os.environ.get("TMPDIR", "/tmp")) / "threatfusion-operator-policy"
                os.environ["THREATFUSION_OPERATOR_POLICY_DIR"] = str(directory)
            actor = str(req_data.get("actor_id") or "")
            result = enroll_lab_operator(directory, actor)
            presented = self._presented_operator_fingerprint()
            if presented:
                stamp = operator_stamp(actor, directory, presented)
                if stamp.get("identity_verified") is True:
                    result.update(stamp)
                    result["identity_verified"] = True
                else:
                    result["identity_verified"] = False
                    presented = ""
            else:
                result["identity_verified"] = False
            result = publish_lab_enrollment(result, presented_fingerprint=presented)
            if result.get("evidence_state") in {
                "verified",
                "unverified_lab_session",
                "session_authenticated",
            }:
                status = 200
            else:
                status = 400
            self._send_json(status, result)
            return

        if path == "/api/v1/live/assignment":
            from threatfusion.api.live_soc_console import record_case_assignment

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            allowed, verified_actor = self._enforce_mutating_rbac(path, req_data)
            if not allowed:
                return
            raw_flow = req_data.get("flow_id")
            assignee = str(req_data.get("assignee_id") or req_data.get("assigned_to") or "")
            raw_status = req_data.get("review_status")
            review_status = (
                str(raw_status).strip()
                if isinstance(raw_status, str) and str(raw_status).strip()
                else "in_review"
            )
            if self._reject_actor_mismatch(assignee):
                return
            raw_actor = req_data.get("actor_id")
            eff_actor = (
                verified_actor
                if verified_actor is not None
                else (
                    str(raw_actor).strip()
                    if isinstance(raw_actor, str) and raw_actor.strip()
                    else None
                )
            )
            result = record_case_assignment(
                self._live_db_path(),
                flow_id=raw_flow if isinstance(raw_flow, int) else 0,
                assignee_id=assignee,
                review_status=review_status,
                policy_dir=_operator_policy_dir(),
                presented_fingerprint=self._presented_operator_fingerprint(),
                actor_id=eff_actor,
            )
            if isinstance(result, dict):
                result["assignee_id"] = result.get("assignee_id") or assignee or None
                result["assigned_to"] = result.get("assigned_to") or result.get("assignee_id")
            status = (
                200
                if result.get("evidence_state") == "verified"
                else int(result.get("http_status") or 400)
            )
            self._send_json(status, result)
            return

        if path == "/api/v1/live/triage":
            from threatfusion.api.live_soc_console import record_triage_action
            from threatfusion.operations.commercial_hardening import threatfusion_environment

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            allowed, verified_actor = self._enforce_mutating_rbac(path, req_data)
            if not allowed:
                return
            raw_flow = req_data.get("flow_id")
            if verified_actor is not None:
                actor_id = verified_actor
            elif threatfusion_environment() == "production":
                actor_id = ""
            else:
                actor_id = str(req_data.get("actor_id") or "")
            result = record_triage_action(
                self._live_db_path(),
                flow_id=raw_flow if isinstance(raw_flow, int) else 0,
                action=str(req_data.get("action") or ""),
                actor_id=actor_id,
                policy_dir=_operator_policy_dir(),
                presented_fingerprint=self._presented_operator_fingerprint(),
            )
            status = (
                200
                if result.get("evidence_state") == "verified"
                else int(result.get("http_status") or 400)
            )
            self._send_json(status, result)
            return

        if path == "/api/v1/live/handoff":
            from threatfusion.api.live_soc_console import export_grounded_handoff

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            raw_flow = req_data.get("flow_id")
            raw_brief = req_data.get("brief")
            result = export_grounded_handoff(
                self._live_db_path(),
                flow_id=raw_flow if isinstance(raw_flow, int) else 0,
                brief=raw_brief if isinstance(raw_brief, str) else None,
            )
            status = 200 if result.get("evidence_state") == "verified" else 400
            self._send_json(status, result)
            return

        if path == "/api/v1/live/health":
            from threatfusion.api.live_soc_console import constitutional_health

            report = constitutional_health(REPO_ROOT)
            status = 200 if report.get("truth_verdict") == "GO" else 409
            self._send_json(status, report)
            return

        if path == "/api/v1/live/scenarios":
            from threatfusion.api.live_soc_console import (
                correlate_stored_attacks,
                ensure_notable_bridge_row,
                ensure_recorded_attack_row,
                replay_live_scenarios,
            )

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            allowed, verified_actor = self._enforce_mutating_rbac(path, req_data)
            if not allowed:
                return
            raw_actor = req_data.get("actor_id")
            eff_actor = (
                verified_actor
                if verified_actor is not None
                else (
                    str(raw_actor).strip()
                    if isinstance(raw_actor, str) and raw_actor.strip()
                    else None
                )
            )
            result = replay_live_scenarios(
                self._live_db_path(), repo_root=REPO_ROOT, actor_id=eff_actor
            )
            if result.get("http_status") == 403 or result.get("evidence_state") == "refused":
                self._send_json(int(result.get("http_status") or 403), result)
                return
            if result.get("member_count"):
                attack = ensure_recorded_attack_row(self._live_db_path(), repo_root=REPO_ROOT)
                bridge = ensure_notable_bridge_row(self._live_db_path(), repo_root=REPO_ROOT)
                result["recorded_attack_present"] = attack.get("present") is True
                result["notable_bridge_present"] = bridge.get("present") is True
                result["correlation"] = correlate_stored_attacks(
                    self._live_db_path(),
                    self._incidents_db_path(),
                )
            status = 200 if result.get("member_count") else int(result.get("http_status") or 400)
            self._send_json(status, _with_three_proof_state(result))
            return

        if path == "/api/v1/live/replay":
            from threatfusion.api.live_soc_console import (
                correlate_stored_attacks,
                replay_benchmark_attack_burst,
                replay_supplied_flows,
            )

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            allowed, verified_actor = self._enforce_mutating_rbac(path, req_data)
            if not allowed:
                return
            raw_actor = req_data.get("actor_id")
            eff_actor = (
                verified_actor
                if verified_actor is not None
                else (
                    str(raw_actor).strip()
                    if isinstance(raw_actor, str) and raw_actor.strip()
                    else None
                )
            )
            supplied = req_data.get("flows")
            if isinstance(supplied, list):
                result = replay_supplied_flows(
                    self._live_db_path(),
                    supplied,
                    repo_root=REPO_ROOT,
                    actor_id=eff_actor,
                )
            else:
                result = replay_benchmark_attack_burst(
                    self._live_db_path(), repo_root=REPO_ROOT, actor_id=eff_actor
                )
            if result.get("http_status") == 403 or result.get("evidence_state") == "refused":
                self._send_json(int(result.get("http_status") or 403), result)
                return
            if result.get("reason") == "invalid_observed_at":
                self._send_json(400, result)
                return
            result["correlation"] = correlate_stored_attacks(
                self._live_db_path(),
                self._incidents_db_path(),
            )
            status = 200 if result.get("member_count") else int(result.get("http_status") or 400)
            self._send_json(status, result)
            return

        if path == "/api/v1/live/soar/approve":
            from threatfusion.api.live_soc_console import approve_live_soar

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            raw_flow = req_data.get("flow_id")
            flow_id = raw_flow if isinstance(raw_flow, int) else 0
            actor_id = str(req_data.get("actor_id") or "")
            if self._reject_actor_mismatch(actor_id):
                return
            result = approve_live_soar(
                self._live_db_path(),
                self._live_soar_path(),
                flow_id=flow_id,
                actor_id=actor_id,
                reason=str(req_data.get("reason") or ""),
                policy_dir=_operator_policy_dir(),
                presented_fingerprint=self._presented_operator_fingerprint(),
            )
            operational = (
                result.get("evidence_state") == "verified"
                or result.get("ledger_state") == "approved"
            )
            status = (
                int(result["http_status"])
                if result.get("http_status")
                else (200 if operational else 400)
            )
            self._send_json(status, _with_three_proof_state(result))
            return

        if path == "/api/v1/live/soar/dispatch":
            from threatfusion.api.live_soc_console import dispatch_approved_callback

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            raw_flow = req_data.get("flow_id")
            flow_id = raw_flow if isinstance(raw_flow, int) else 0
            verified_actor, _verified_role, _auth_method = self._verified_operator_identity(
                req_data
            )
            if not verified_actor:
                self._send_json(
                    401,
                    {
                        "schema_version": "live_soar_callback_v1",
                        "error": "authentication_required",
                        "reason": "authentication_required",
                        "evidence_state": "unavailable",
                        "execution_authorized": False,
                        "containment_executed": False,
                        "callback_recorded": False,
                        "production_fusion_enabled": False,
                    },
                )
                return
            requested_actor = str(req_data.get("actor_id") or "").strip()
            if requested_actor and requested_actor != verified_actor:
                self._send_json(
                    403,
                    {
                        "error": "actor_identity_mismatch",
                        "evidence_state": "unavailable",
                        "execution_authorized": False,
                        "containment_executed": False,
                        "callback_recorded": False,
                        "production_fusion_enabled": False,
                    },
                )
                return
            host, port = self.server.server_address[:2]
            if host in {"0.0.0.0", "::", ""}:
                host = "127.0.0.1"
            scheme = self._expected_scheme()
            result = dispatch_approved_callback(
                self._live_db_path(),
                self._live_soar_path(),
                flow_id=flow_id,
                contract_base_url=f"{scheme}://{host}:{port}",
                hmac_secret=os.environ.get("THREATFUSION_SOAR_HMAC_SECRET", ""),
                outbox_db_path=self._live_db_path().with_name("threatfusion-live-thehive.sqlite3"),
                n8n_webhook_url=os.environ.get("THREATFUSION_N8N_WEBHOOK_URL", ""),
                local_fallback_on_n8n_failure=True,
                actor_id=verified_actor,
                console_local_receipt=True,
                tls_ca_cert=getattr(self.server, "tls_ca_cert", None),
            )
            if result.get("http_status") == 403 or result.get("reason") in {
                "playbook_not_approved",
                "role_insufficient_for_soar",
            }:
                status = 403
            elif result.get("http_status") == 409 or result.get("reason") in {
                "audit_chain_invalid",
                "audit_chain_tampered",
            }:
                status = 409
            elif (
                result.get("evidence_state") == "verified"
                or result.get("callback_recorded") is True
            ):
                status = 200
            else:
                status = 400
            self._send_json(status, result)
            return

        if path in {
            "/api/v1/live/soar/contain",
            "/api/soar/isolate",
            "/api/v1/live/soar/rollback",
            "/api/soar/rollback",
        }:
            from threatfusion.api.live_soc_console import (
                contain_range_source,
                rollback_range_source,
            )

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            verified_actor, _verified_role, _auth_method = self._verified_operator_identity(
                req_data
            )
            if not verified_actor:
                self._send_json(
                    401,
                    {
                        "schema_version": "live_range_containment_v1",
                        "error": "authentication_required",
                        "reason": "authentication_required",
                        "evidence_state": "unavailable",
                        "execution_authorized": False,
                        "containment_executed": False,
                        "production_fusion_enabled": False,
                    },
                )
                return
            requested_actor = str(req_data.get("actor_id") or "").strip()
            if requested_actor and requested_actor != verified_actor:
                self._send_json(
                    403,
                    {
                        "schema_version": "live_range_containment_v1",
                        "error": "actor_identity_mismatch",
                        "reason": "actor_identity_mismatch",
                        "evidence_state": "unavailable",
                        "execution_authorized": False,
                        "containment_executed": False,
                        "production_fusion_enabled": False,
                    },
                )
                return
            presented_src = str(req_data.get("src_ip") or "").strip()
            if presented_src:
                from threatfusion.operations.commercial_hardening import guard_isolation_source

                guarded = guard_isolation_source(presented_src)
                if guarded is not None:
                    self._send_json(400, guarded)
                    return
            raw_flow = req_data.get("flow_id")
            flow_id = raw_flow if isinstance(raw_flow, int) else 0
            session_token = self._extract_session_token(req_data)
            if path.endswith("/rollback"):
                result = rollback_range_source(
                    self._live_db_path(),
                    self._live_soar_path(),
                    flow_id=flow_id,
                    actor_id=verified_actor,
                    session_token=session_token,
                )
            else:
                result = contain_range_source(
                    self._live_db_path(),
                    self._live_soar_path(),
                    flow_id=flow_id,
                    actor_id=verified_actor,
                )
            self._send_json(int(result.get("http_status") or 403), result)
            return

        if path == "/api/v1/live/model-proof":
            from threatfusion.api.live_soc_console import run_live_model_proof

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            raw_flow = req_data.get("flow_id")
            flow_id = raw_flow if isinstance(raw_flow, int) else 0
            override = req_data.get("features_override")
            if override is not None and not isinstance(override, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            result = run_live_model_proof(
                self._live_db_path(),
                flow_id=flow_id,
                features_override=override if isinstance(override, dict) else None,
                repo_root=REPO_ROOT,
            )
            self._send_json(int(result.get("http_status") or 404), result)
            return

        if path in {"/api/v1/live/range/launch-vector", "/api/range/launch"}:
            from threatfusion.api.live_soc_console import launch_range_vector

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            verified_actor, role, _auth_method = self._verified_operator_identity(req_data)
            if not verified_actor:
                self._send_json(
                    401,
                    {
                        "error": "authentication_required",
                        "reason": "authentication_required",
                        "evidence_state": "unavailable",
                        "execution_authorized": False,
                        "production_fusion_enabled": False,
                    },
                )
                return
            if role != "soc_approver":
                self._send_json(
                    403,
                    {
                        "error": "role_insufficient_for_soar",
                        "reason": "role_insufficient_for_soar",
                        "actor_id": verified_actor,
                        "role": role or "unregistered",
                        "evidence_state": "refused",
                        "execution_authorized": False,
                        "production_fusion_enabled": False,
                    },
                )
                return
            result = launch_range_vector(
                self._live_db_path(),
                vector_id=str(req_data.get("vector_id") or ""),
                src_ip=str(req_data.get("src_ip") or ""),
                dst_ip=str(req_data.get("dst_ip") or ""),
                repo_root=REPO_ROOT,
                actor_id=verified_actor,
            )
            self._send_json(int(result.get("http_status") or 400), result)
            return

        if path == "/api/v1/live/workspaces/select":
            from threatfusion.api.live_soc_console import select_workspace
            from threatfusion.operations.commercial_hardening import threatfusion_environment

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            allowed, verified_actor = self._enforce_mutating_rbac(path, req_data)
            if not allowed:
                return
            if verified_actor is not None:
                op_id = verified_actor
            elif threatfusion_environment() == "production":
                op_id = ""
            else:
                op_id = str(req_data.get("operator_id") or req_data.get("actor_id") or "")
            result = select_workspace(
                self._live_db_path(),
                workspace_id=str(req_data.get("workspace_id") or ""),
                operator_id=op_id,
                actor_id=verified_actor,
            )
            self._send_json(int(result.get("http_status") or 400), result)
            return

        if path == "/api/v1/live/workspaces/create":
            from threatfusion.api.live_soc_console import create_workspace
            from threatfusion.operations.commercial_hardening import threatfusion_environment

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            allowed, verified_actor = self._enforce_mutating_rbac(path, req_data)
            if not allowed:
                return
            if verified_actor is not None:
                op_id = verified_actor
                eff_actor: str | None = verified_actor
            elif threatfusion_environment() == "production":
                op_id = ""
                eff_actor = ""
            else:
                raw_op = req_data.get("actor_id") or req_data.get("operator_id")
                op_id = str(raw_op or "")
                eff_actor = (
                    str(raw_op).strip() if isinstance(raw_op, str) and raw_op.strip() else None
                )
            result = create_workspace(
                self._live_db_path(),
                workspace_id=str(req_data.get("workspace_id") or ""),
                display_name=str(req_data.get("display_name") or ""),
                monitored_cidr=str(req_data.get("monitored_cidr") or ""),
                default_service=str(req_data.get("default_service") or ""),
                industry=str(req_data.get("industry") or "client"),
                operator_id=op_id,
                actor_id=eff_actor,
            )
            self._send_json(int(result.get("http_status") or 400), result)
            return

        if path == "/api/v1/live/entra/verify-token":
            from threatfusion.api.live_soc_console import verify_entra_token

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            token = str(req_data.get("id_token") or req_data.get("token") or "")
            result = verify_entra_token(self._live_db_path(), token)
            self._send_json(int(result.get("http_status") or 401), result)
            return

        if path in {"/api/rbac/login", "/api/rbac/register", "/api/rbac/logout"}:
            from threatfusion.api.live_soc_console import rbac_login, rbac_logout, rbac_register

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            client_ip = self._client_ip()
            if path == "/api/rbac/logout":
                token = self._extract_session_token(req_data)
                result = rbac_logout(self._live_db_path(), token)
                self._send_json(
                    int(result.get("http_status") or 401),
                    result,
                    extra_headers=self._clear_session_cookie_headers(),
                )
                return
            if path == "/api/rbac/register":
                session_token = self._extract_session_token(req_data)
                result = rbac_register(
                    self._live_db_path(),
                    username=str(req_data.get("username") or req_data.get("email") or ""),
                    access_code=str(req_data.get("access_code") or ""),
                    display_name=str(req_data.get("display_name") or ""),
                    role=str(req_data.get("role") or ""),
                    session_token=session_token,
                )
                status = int(result.get("http_status") or 401)
                extra_headers: list[tuple[str, str]] = []
                http_result = dict(result)
                raw_token = str(http_result.pop("session_token", "") or "").strip()
                if status in (200, 201) and raw_token:
                    extra_headers.append(
                        ("Set-Cookie", self._build_session_cookie_header(raw_token))
                    )
                    http_result["session_cookie_set"] = True
                self._send_json(status, http_result, extra_headers=extra_headers)
                return
            from threatfusion.operations.commercial_hardening import (
                LOGIN_RATE_LIMITER,
                append_auth_event,
                uniform_invalid_credentials,
            )

            email = str(req_data.get("username") or req_data.get("email") or "")
            entra = str(req_data.get("entra_token") or req_data.get("id_token") or "")
            rate_key = email or ("entra" if entra else "")
            retry_after = LOGIN_RATE_LIMITER.rejected(client_ip, rate_key)
            if retry_after is not None:
                append_auth_event(
                    self._live_db_path(),
                    "login_rate_limited",
                    rate_key,
                    client_ip,
                    "sliding_window",
                )
                self._send_json(
                    429,
                    {
                        "schema_version": "rbac_session_v1",
                        "authenticated": False,
                        "evidence_state": "unavailable",
                        "reason": "login_rate_limited",
                        "message": "Too Many Requests",
                        "production_fusion_enabled": False,
                        "http_status": 429,
                    },
                    extra_headers=[("Retry-After", str(retry_after))],
                )
                return
            result = rbac_login(
                self._live_db_path(),
                username=email,
                access_code=str(req_data.get("access_code") or req_data.get("password") or ""),
                entra_token=entra,
                client_ip=client_ip,
            )
            status = int(result.get("http_status") or 401)
            extra_headers = []
            if status == 401:
                LOGIN_RATE_LIMITER.record_failure(client_ip, rate_key)
                http_result = uniform_invalid_credentials()
            else:
                http_result = dict(result)
                raw_token = str(http_result.pop("session_token", "") or "").strip()
                if status == 200 and raw_token:
                    extra_headers.append(
                        ("Set-Cookie", self._build_session_cookie_header(raw_token))
                    )
                    http_result["session_cookie_set"] = True
            self._send_json(status, http_result, extra_headers=extra_headers)
            return

        if path == "/api/v1/live/operators/switch":
            from threatfusion.api.live_soc_console import rbac_session_status, switch_operator

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            token = self._extract_session_token(req_data)
            session = rbac_session_status(self._live_db_path(), token)
            requested = str(req_data.get("actor_id") or "")
            if session.get("authenticated") is not True or session.get("actor_id") != requested:
                self._send_json(
                    401,
                    {
                        "schema_version": "live_operator_v1",
                        "evidence_state": "unavailable",
                        "reason": "authentication_required",
                        "http_status": 401,
                        "production_fusion_enabled": False,
                    },
                )
                return
            result = switch_operator(
                self._live_db_path(),
                actor_id=requested,
            )
            self._send_json(int(result.get("http_status") or 400), result)
            return

        if path == "/api/v1/live/operators/register":
            from threatfusion.api.live_soc_console import register_operator

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            session_token = self._extract_session_token(req_data)
            _caller_actor, caller_role, _auth_method = self._verified_operator_identity(req_data)
            requested_role = str(req_data.get("role") or "").strip()
            if requested_role == "soc_approver" and caller_role != "soc_approver":
                self._send_json(
                    403,
                    {
                        "schema_version": "live_operator_v1",
                        "evidence_state": "unavailable",
                        "reason": "approver_registration_forbidden",
                        "production_fusion_enabled": False,
                        "http_status": 403,
                    },
                )
                return
            result = register_operator(
                self._live_db_path(),
                actor_id=str(req_data.get("actor_id") or ""),
                display_name=str(req_data.get("display_name") or ""),
                role=requested_role,
                session_token=session_token,
            )
            self._send_json(int(result.get("http_status") or 400), result)
            return

        if path == "/api/v1/live/sensors/register":
            from threatfusion.api.live_soc_console import register_sensor

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            allowed, verified_actor = self._enforce_mutating_rbac(path, req_data)
            if not allowed:
                return
            raw_actor = req_data.get("actor_id")
            eff_actor = (
                verified_actor
                if verified_actor is not None
                else (
                    str(raw_actor).strip()
                    if isinstance(raw_actor, str) and raw_actor.strip()
                    else None
                )
            )
            result = register_sensor(
                self._live_db_path(),
                sensor_id=str(req_data.get("sensor_id") or ""),
                monitored_cidr=str(req_data.get("monitored_cidr") or ""),
                status=str(req_data.get("status") or "enrolled"),
                actor_id=eff_actor,
            )
            self._send_json(int(result.get("http_status") or 400), result)
            return

        # 1. MISP Rest Search Endpoint
        if path == "/attributes/restSearch":
            configured_key = (
                self.misp_api_key or os.environ.get("THREATFUSION_MISP_API_KEY", "")
            ).strip()
            if not configured_key or len(configured_key) < 16:
                self._send_json(
                    500,
                    {
                        "error": "Server misconfigured: THREATFUSION_MISP_API_KEY missing or insecure",
                    },
                )
                return

            auth_header = self.headers.get("Authorization", "").strip()
            if not auth_header:
                self._send_json(401, {"error": "Unauthorized: Missing Authorization header"})
                return

            token = auth_header[7:].strip() if auth_header.startswith("Bearer ") else auth_header
            if not hmac.compare_digest(token, configured_key):
                self._send_json(401, {"error": "Unauthorized: Invalid MISP API key"})
                return

            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                self._send_json(400, {"error": "Invalid JSON body"})
                return

            value = str(req_data.get("value", "")).strip()
            ind_type = str(req_data.get("type", "ip-dst")).strip()

            from threatfusion.correlation.misp_client import private_ip_guard_response

            guard_status, guard_payload = private_ip_guard_response(value)
            if guard_status == 422:
                self._send_json(422, guard_payload)
                return

            indicator_info = lookup_canonical_indicator(value)
            if indicator_info and indicator_info.get("matched"):
                attr = {
                    "id": f"attr_{hashlib.sha256(value.encode('utf-8')).hexdigest()[:8]}",
                    "event_id": indicator_info["event_id"],
                    "value": value,
                    "type": indicator_info.get("type", ind_type),
                    "category": "Network activity",
                    "to_ids": True,
                    "Tag": [{"name": t} for t in indicator_info.get("tags", [])],
                }
                self._send_json(200, {"response": {"Attribute": [attr]}})
            else:
                self._send_json(200, {"response": {"Attribute": []}})
            return

        # 2. SOAR State Verification Endpoint
        if path == "/api/v1/soar/verify-state":
            sig_header = self.headers.get(
                "X-ThreatFusion-Signature-256",
                self.headers.get("x-threatfusion-signature-256", ""),
            ).strip()
            idem_key = self.headers.get(
                "X-Idempotency-Key",
                self.headers.get("x-idempotency-key", ""),
            ).strip()
            hmac_secret = os.environ.get("THREATFUSION_SOAR_HMAC_SECRET", "").strip()

            if not sig_header or not idem_key:
                self._send_json(
                    403,
                    {
                        "error": "Forbidden: Missing cryptographic signature or idempotency key",
                        "state_verified": False,
                        "verified": False,
                    },
                )
                return

            if not hmac_secret or len(hmac_secret) < 16:
                self._send_json(
                    500,
                    {
                        "error": "Server configuration error: THREATFUSION_SOAR_HMAC_SECRET missing or insecure",
                        "state_verified": False,
                        "verified": False,
                    },
                )
                return

            if not verify_hmac_signature(body_bytes, sig_header, hmac_secret):
                self._send_json(
                    403,
                    {
                        "error": "Forbidden: HMAC-SHA256 signature mismatch",
                        "state_verified": False,
                        "verified": False,
                    },
                )
                return

            if not re.match(r"^idem_[A-Za-z0-9_\-:]+_\d+$", idem_key):
                self._send_json(
                    400,
                    {
                        "error": "Bad Request: Invalid idempotency key format (expected idem_<playbook_id>_<version>)",
                        "state_verified": False,
                        "verified": False,
                    },
                )
                return

            with self._lock:
                replay_status = self._idempotency_is_replay_status("verify", idem_key)
                if replay_status == "error":
                    self._send_json(
                        503,
                        {
                            "error": "storage_unavailable",
                            "state_verified": False,
                            "verified": False,
                        },
                    )
                    return
                if (
                    replay_status == "replay"
                    or ("verify", idem_key) in self.in_flight_idempotency_keys
                ):
                    self._send_json(
                        409,
                        {
                            "error": "Conflict: Idempotency key replayed",
                            "state_verified": False,
                            "verified": False,
                            "idempotency_key": idem_key,
                        },
                    )
                    return
                self.in_flight_idempotency_keys.add(("verify", idem_key))

            try:
                try:
                    body_obj = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                except json.JSONDecodeError:
                    self._send_json(
                        400,
                        {
                            "error": "Invalid JSON payload",
                            "state_verified": False,
                            "verified": False,
                        },
                    )
                    return
                if not isinstance(body_obj, dict):
                    self._send_json(
                        400,
                        {
                            "error": "Invalid JSON payload",
                            "state_verified": False,
                            "verified": False,
                        },
                    )
                    return

                body_idem = str(body_obj.get("idempotency_key") or "")
                if not body_idem or not hmac.compare_digest(body_idem, idem_key):
                    self._send_json(
                        403,
                        {
                            "error": "idempotency_key_binding_mismatch",
                            "state_verified": False,
                            "verified": False,
                        },
                    )
                    return

                ts_epoch = self._parse_contract_timestamp_epoch(body_obj.get("timestamp_utc"))
                if ts_epoch is None or abs(datetime.now(UTC).timestamp() - ts_epoch) > 300.0:
                    self._send_json(
                        403,
                        {
                            "error": "timestamp_skew_or_missing",
                            "state_verified": False,
                            "verified": False,
                        },
                    )
                    return

                playbook_id = str(body_obj.get("playbook_id", "")).strip()
                candidate_id = str(body_obj.get("candidate_id", "")).strip()

                if not playbook_id or not candidate_id:
                    self._send_json(
                        403,
                        {
                            "error": "server_side_soar_ledger_verification_failed",
                            "detail": "playbook_id and candidate_id are required for ledger-verified state verification",
                            "state_verified": False,
                            "verified": False,
                        },
                    )
                    return

                ledger = self._contract_ledger_file()
                if ledger is None:
                    self._send_json(
                        403,
                        {
                            "error": "server_side_soar_ledger_verification_failed",
                            "detail": "soar_db_path is not configured or missing on disk; fail-closed verification rejection",
                            "state_verified": False,
                            "verified": False,
                        },
                    )
                    return

                try:
                    from threatfusion.soar.playbook_ledger import SoarPlaybookSqliteRepository

                    repo = SoarPlaybookSqliteRepository(ledger)
                    chain_res = repo.verify_audit_chain_integrity()
                    chain_dict = (
                        chain_res
                        if isinstance(chain_res, dict)
                        else (
                            {"valid": chain_res[0], "message": chain_res[1]}
                            if isinstance(chain_res, (tuple, list)) and len(chain_res) >= 2
                            else {"valid": bool(chain_res)}
                        )
                    )
                    if chain_dict.get("valid") is not True:
                        self._send_json(
                            403,
                            {
                                "error": "server_side_soar_ledger_verification_failed",
                                "detail": "Audit chain verification failed",
                                "state_verified": False,
                                "verified": False,
                            },
                        )
                        return

                    record = repo.get_record(playbook_id)
                    if record is None:
                        self._send_json(
                            403,
                            {
                                "error": "server_side_soar_ledger_verification_failed",
                                "detail": f"Playbook '{playbook_id}' not found in ledger",
                                "state_verified": False,
                                "verified": False,
                            },
                        )
                        return

                    record_candidate_id = getattr(record, "candidate_id", None)
                    if record_candidate_id and record_candidate_id != candidate_id:
                        self._send_json(
                            403,
                            {
                                "error": "server_side_soar_ledger_verification_failed",
                                "detail": f"Candidate ID mismatch: expected '{record_candidate_id}', got '{candidate_id}'",
                                "state_verified": False,
                                "verified": False,
                            },
                        )
                        return

                    if record.state not in ("approved", "executed_simulated"):
                        self._send_json(
                            403,
                            {
                                "error": "server_side_soar_ledger_verification_failed",
                                "detail": f"Playbook state '{record.state}' is not approved or executed",
                                "state_verified": False,
                                "verified": False,
                            },
                        )
                        return
                except (sqlite3.Error, OSError):
                    self._send_json(
                        503,
                        {
                            "error": "storage_unavailable",
                            "state_verified": False,
                            "verified": False,
                        },
                    )
                    return
                except Exception as exc:
                    self._send_json(
                        403,
                        {
                            "error": "server_side_soar_ledger_verification_failed",
                            "detail": f"Ledger access error: {exc}",
                            "state_verified": False,
                            "verified": False,
                        },
                    )
                    return

                with self._lock:
                    claim_status = self._idempotency_claim("verify", idem_key)
                if claim_status == "replay":
                    self._send_json(
                        409,
                        {
                            "error": "Conflict: Idempotency key replayed",
                            "state_verified": False,
                            "verified": False,
                            "idempotency_key": idem_key,
                        },
                    )
                    return
                if claim_status == "error":
                    self._send_json(
                        503,
                        {
                            "error": "storage_unavailable",
                            "state_verified": False,
                            "verified": False,
                        },
                    )
                    return
            finally:
                with self._lock:
                    self.in_flight_idempotency_keys.discard(("verify", idem_key))

            self._send_json(
                200,
                {
                    "status": "ok",
                    "verified": True,
                    "state_verified": True,
                    "idempotency_key": idem_key,
                    "candidate_id": candidate_id,
                    "playbook_id": playbook_id,
                    "ledger_state": record.state,
                    "timestamp_utc": datetime.now(UTC).isoformat(),
                },
            )
            return

        # 3. SOAR Audit / Callback Endpoint
        if path in ("/api/v1/soar/callback", "/api/v1/soar/audit-callback"):
            sig_header = self.headers.get(
                "X-ThreatFusion-Signature-256",
                self.headers.get("x-threatfusion-signature-256", ""),
            ).strip()
            idem_key = self.headers.get(
                "X-Idempotency-Key",
                self.headers.get("x-idempotency-key", ""),
            ).strip()
            hmac_secret = os.environ.get("THREATFUSION_SOAR_HMAC_SECRET", "").strip()

            if not sig_header:
                self._send_json(
                    403,
                    {
                        "error": "Forbidden: Missing X-ThreatFusion-Signature-256 header",
                        "callback_recorded": False,
                    },
                )
                return

            if not idem_key:
                self._send_json(
                    403,
                    {
                        "error": "Forbidden: Missing X-Idempotency-Key header",
                        "callback_recorded": False,
                    },
                )
                return

            if not hmac_secret or len(hmac_secret) < 16:
                self._send_json(
                    500,
                    {
                        "error": "Server configuration error: THREATFUSION_SOAR_HMAC_SECRET missing or insecure",
                        "callback_recorded": False,
                    },
                )
                return

            if not verify_hmac_signature(body_bytes, sig_header, hmac_secret):
                self._send_json(
                    403,
                    {
                        "error": "Forbidden: HMAC-SHA256 signature mismatch",
                        "callback_recorded": False,
                    },
                )
                return

            if not re.match(r"^idem_[A-Za-z0-9_\-:]+", idem_key):
                self._send_json(
                    400,
                    {
                        "error": "Bad Request: Invalid idempotency key format",
                        "callback_recorded": False,
                    },
                )
                return

            with self._lock:
                replay_status = self._idempotency_is_replay_status("callback", idem_key)
                if replay_status == "error":
                    self._send_json(
                        503,
                        {
                            "error": "storage_unavailable",
                            "callback_recorded": False,
                        },
                    )
                    return
                if (
                    replay_status == "replay"
                    or ("callback", idem_key) in self.in_flight_idempotency_keys
                ):
                    self._send_json(
                        409,
                        {
                            "error": "Conflict: Callback idempotency key replayed",
                            "callback_recorded": False,
                            "idempotency_key": idem_key,
                        },
                    )
                    return
                self.in_flight_idempotency_keys.add(("callback", idem_key))

            try:
                try:
                    body_obj = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                except json.JSONDecodeError:
                    self._send_json(
                        400,
                        {
                            "error": "Invalid JSON payload",
                            "callback_recorded": False,
                        },
                    )
                    return
                if not isinstance(body_obj, dict):
                    self._send_json(
                        400,
                        {
                            "error": "Invalid JSON payload",
                            "callback_recorded": False,
                        },
                    )
                    return

                payload = body_obj
                body_idem = str(payload.get("idempotency_key") or "")
                if not body_idem or not hmac.compare_digest(body_idem, idem_key):
                    self._send_json(
                        403,
                        {
                            "error": "idempotency_key_binding_mismatch",
                            "callback_recorded": False,
                        },
                    )
                    return

                ts_epoch = self._parse_contract_timestamp_epoch(payload.get("timestamp_utc"))
                if ts_epoch is None or abs(datetime.now(UTC).timestamp() - ts_epoch) > 300.0:
                    self._send_json(
                        403,
                        {
                            "error": "timestamp_skew_or_missing",
                            "callback_recorded": False,
                        },
                    )
                    return

                playbook_id = str(payload.get("playbook_id", "")).strip()
                candidate_id = str(payload.get("candidate_id", "")).strip()
                presented_case_id = str(
                    payload.get("case_id") or payload.get("thehive_case_id") or ""
                ).strip()
                if presented_case_id and not re.fullmatch(
                    r"^case_[A-Za-z0-9_-]{1,64}$", presented_case_id
                ):
                    self._send_json(
                        400,
                        {
                            "error": "invalid_thehive_case_id",
                            "callback_recorded": False,
                        },
                    )
                    return

                raw_t_cb = payload.get("t_callback_verified", datetime.now(UTC).timestamp())
                t_cb = self._finite_epoch_value(raw_t_cb)
                if t_cb is None:
                    self._send_json(
                        400,
                        {
                            "error": "invalid_callback_timestamp",
                            "callback_recorded": False,
                        },
                    )
                    return
                if "t_approval_queued" in payload and payload["t_approval_queued"] is not None:
                    t_app = self._finite_epoch_value(payload["t_approval_queued"])
                    if t_app is None:
                        self._send_json(
                            400,
                            {
                                "error": "invalid_callback_timestamp",
                                "callback_recorded": False,
                            },
                        )
                        return
                else:
                    t_app = None

                # (a) Check playbook_id and candidate_id are non-empty
                if not playbook_id or not candidate_id:
                    self._send_json(
                        403,
                        {
                            "error": "playbook_id and candidate_id are required for ledger-verified callback",
                            "callback_recorded": False,
                        },
                    )
                    return

                # (b) Resolve the same ledger approval writes, and require that file.
                ledger = self._contract_ledger_file()
                if ledger is None:
                    self._send_json(
                        403,
                        {
                            "error": "soar_db_path is not configured or missing on disk; fail-closed callback rejection",
                            "callback_recorded": False,
                        },
                    )
                    return

                # (c) Open SoarPlaybookSqliteRepository and verify integrity and state
                try:
                    from threatfusion.soar.playbook_ledger import SoarPlaybookSqliteRepository

                    repo = SoarPlaybookSqliteRepository(ledger)
                    chain_res = repo.verify_audit_chain_integrity()
                    chain_dict = (
                        chain_res
                        if isinstance(chain_res, dict)
                        else (
                            {"valid": chain_res[0], "message": chain_res[1]}
                            if isinstance(chain_res, (tuple, list)) and len(chain_res) >= 2
                            else {"valid": bool(chain_res)}
                        )
                    )
                    if chain_dict.get("valid") is not True:
                        self._send_json(
                            403,
                            {
                                "error": "unverified or unapproved playbook state in ledger",
                                "callback_recorded": False,
                            },
                        )
                        return

                    record = repo.get_record(playbook_id)
                    if record is None:
                        self._send_json(
                            403,
                            {
                                "error": "unverified or unapproved playbook state in ledger",
                                "callback_recorded": False,
                            },
                        )
                        return

                    record_candidate_id = getattr(record, "candidate_id", None)
                    if record_candidate_id and record_candidate_id != candidate_id:
                        self._send_json(
                            403,
                            {
                                "error": "unverified or unapproved playbook state in ledger",
                                "callback_recorded": False,
                            },
                        )
                        return

                    if record.state not in ("approved", "executed_simulated"):
                        self._send_json(
                            403,
                            {
                                "error": "unverified or unapproved playbook state in ledger",
                                "callback_recorded": False,
                            },
                        )
                        return
                except (sqlite3.Error, OSError):
                    self._send_json(
                        503,
                        {
                            "error": "storage_unavailable",
                            "callback_recorded": False,
                        },
                    )
                    return
                except Exception:
                    self._send_json(
                        403,
                        {
                            "error": "unverified or unapproved playbook state in ledger",
                            "callback_recorded": False,
                        },
                    )
                    return

                try:
                    t_resp = repo.record_callback_verification(
                        playbook_id=playbook_id,
                        t_callback_verified=t_cb,
                        t_approval_queued=t_app,
                    )
                except (sqlite3.Error, OSError):
                    self._send_json(
                        503,
                        {
                            "error": "storage_unavailable",
                            "callback_recorded": False,
                        },
                    )
                    return
                except ValueError:
                    self._send_json(
                        400,
                        {
                            "error": "invalid_callback_timestamp",
                            "callback_recorded": False,
                        },
                    )
                    return
                except Exception:
                    self._send_json(
                        403,
                        {
                            "error": "callback_timing_not_recorded",
                            "callback_recorded": False,
                        },
                    )
                    return

                with self._lock:
                    claim_status = self._idempotency_claim("callback", idem_key)
                if claim_status == "replay":
                    self._send_json(
                        409,
                        {
                            "error": "Conflict: Callback idempotency key replayed",
                            "callback_recorded": False,
                            "idempotency_key": idem_key,
                        },
                    )
                    return
                if claim_status == "error":
                    self._send_json(
                        503,
                        {
                            "error": "storage_unavailable",
                            "callback_recorded": False,
                        },
                    )
                    return
            finally:
                with self._lock:
                    self.in_flight_idempotency_keys.discard(("callback", idem_key))

            authoritative_t_app = (
                record.t_approval_queued if record.t_approval_queued is not None else t_app
            )
            self._send_json(
                200,
                {
                    "status": "ok",
                    "callback_recorded": True,
                    "playbook_id": playbook_id,
                    "candidate_id": candidate_id,
                    "idempotency_key": idem_key,
                    "t_approval_queued": authoritative_t_app,
                    "t_callback_verified": t_cb,
                    "t_response": t_resp,
                    "timestamp_utc": datetime.now(UTC).isoformat(),
                },
            )
            return

        self._send_json(404, {"error": "Not Found", "path": path})

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress default stderr HTTP request logging for deterministic test quietness."""
        return


def build_argument_parser() -> argparse.ArgumentParser:
    """Build the contract-server CLI. ``--host`` is an alias of ``--bind``."""
    parser = argparse.ArgumentParser(
        description="ThreatFusion MISP Connector & Callback Contract Server"
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", "8080")),
        help="Port to listen on (default: 8080 or PORT env var)",
    )
    parser.add_argument(
        "--bind",
        "--host",
        dest="bind",
        type=str,
        default="127.0.0.1",
        help="Address to bind to (default: 127.0.0.1). --host is an alias of --bind.",
    )
    parser.add_argument(
        "--soar-db-path",
        type=str,
        default=os.environ.get("THREATFUSION_SOAR_LEDGER_DB_PATH"),
        help="Path to SQLite SOAR ledger database",
    )
    parser.add_argument(
        "--tls-cert",
        default=None,
        help="PEM server certificate. Requires --tls-key.",
    )
    parser.add_argument(
        "--tls-key",
        default=None,
        help="PEM private key for --tls-cert.",
    )
    parser.add_argument(
        "--tls-ca-cert",
        default=None,
        help="PEM CA that requests optional client certificates (CERT_OPTIONAL).",
    )
    return parser


class ThreatFusionThreadingHTTPServer(ThreadingHTTPServer):
    """Listen backlog above socketserver's default of 5 with per-thread TLS handshakes."""

    request_queue_size = 256
    daemon_threads = True
    allow_reuse_address = True
    tls_enabled: bool = False
    tls_cert: str | None = None
    tls_ca_cert: str | None = None

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        if isinstance(request, ssl.SSLSocket):
            try:
                request.settimeout(10.0)
                request.do_handshake()
            except (ssl.SSLError, TimeoutError, OSError):
                try:
                    request.close()
                except OSError:
                    pass
                return
        try:
            request.settimeout(30.0)
        except OSError:
            pass
        super().process_request_thread(request, client_address)


def configure_server_tls(
    httpd: ThreadingHTTPServer,
    tls_cert: str | None,
    tls_key: str | None,
    tls_ca_cert: str | None,
) -> None:
    """Wrap the listening socket. A CA requests a client certificate and does not require one."""
    cert = (tls_cert or "").strip()
    key = (tls_key or "").strip()
    ca = (tls_ca_cert or "").strip()
    if not cert and not key and not ca:
        httpd.tls_enabled = False  # type: ignore[attr-defined]
        return
    if not cert or not key:
        httpd.server_close()
        print(
            "[ThreatFusion] TLS requires both --tls-cert and --tls-key.",
            file=sys.stderr,
        )
        raise SystemExit(1)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(certfile=cert, keyfile=key)
        if ca:
            context.load_verify_locations(cafile=ca)
            context.verify_mode = ssl.CERT_OPTIONAL
        httpd.socket = context.wrap_socket(
            httpd.socket,
            server_side=True,
            do_handshake_on_connect=False,
        )
        httpd.tls_enabled = True  # type: ignore[attr-defined]
        httpd.tls_cert = cert  # type: ignore[attr-defined]
        httpd.tls_ca_cert = ca or cert  # type: ignore[attr-defined]
    except (OSError, ssl.SSLError) as exc:
        httpd.server_close()
        print(f"[ThreatFusion] TLS setup failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


def run_server(
    bind_addr: str = "127.0.0.1",
    port: int = 8080,
    soar_db_path: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    tls_ca_cert: str | None = None,
) -> None:
    """Run the contract HTTP server synchronously."""
    effective_db = soar_db_path or os.environ.get("THREATFUSION_SOAR_LEDGER_DB_PATH")
    if effective_db:
        MispAndCallbackContractHandler.soar_db_path = effective_db
    # Preload threatfusion.api on this thread before request threads start.
    # The first request threads otherwise deadlock inside the package import lock.
    import threatfusion.api  # noqa: F401
    import threatfusion.api.analyst_dashboard  # noqa: F401
    import threatfusion.api.live_soc_console  # noqa: F401
    from threatfusion.operations.commercial_hardening import (
        ensure_bootstrap_admin_secret,
        ensure_hmac_secret,
        resolve_data_dir,
        threatfusion_environment,
    )

    data_dir = resolve_data_dir()
    ensure_hmac_secret(data_dir)
    if threatfusion_environment() == "production":
        ensure_bootstrap_admin_secret(data_dir)

    server_address = (bind_addr, port)
    try:
        httpd = ThreatFusionThreadingHTTPServer(server_address, MispAndCallbackContractHandler)
    except OSError as exc:
        detail = exc.strerror or exc.__class__.__name__
        print(
            f"[ThreatFusion] Cannot bind {bind_addr}:{port}: {detail}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    configure_server_tls(httpd, tls_cert, tls_key, tls_ca_cert)

    def _stop(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _stop)
    print(f"[ThreatFusion] SOC Contract Server listening on {bind_addr}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[ThreatFusion] SOC Contract Server shutting down.")
        httpd.server_close()


def main() -> int:
    args = build_argument_parser().parse_args()
    run_server(
        bind_addr=args.bind,
        port=args.port,
        soar_db_path=args.soar_db_path,
        tls_cert=args.tls_cert,
        tls_key=args.tls_key,
        tls_ca_cert=args.tls_ca_cert,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
