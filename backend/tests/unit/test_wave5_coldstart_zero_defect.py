"""Wave 5 cold-start final fixes: B-02 mTLS bootstrap, B-06 SQLite FD leak, B-03 n8n loopback."""

from __future__ import annotations

import concurrent.futures
import contextlib
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
DEPLOY_SCRIPT = REPO_ROOT / "scripts" / "deploy_cloud_range.sh"
AZURE_SCRIPT = REPO_ROOT / "scripts" / "deploy_azure_cyber_range.sh"
BACKEND_SRC = REPO_ROOT / "backend" / "src"
UNICORN_CSS = REPO_ROOT / "frontend" / "css" / "soc_unicorn.css"
DASHBOARD_CSS = REPO_ROOT / "frontend" / "css" / "soc_dashboard.css"
INDEX_HTML = REPO_ROOT / "frontend" / "index.html"

from threatfusion.api import live_soc_console as console  # noqa: E402
from threatfusion.operations import human_credentials as policy  # noqa: E402
from threatfusion.operations.http_egress import (  # noqa: E402
    EgressBlockedError,
    _validate_and_resolve_egress,
)

# --------------------------------------------------------------------------------------
# Fix 1 (B-02): cold-start mTLS bootstrap
# --------------------------------------------------------------------------------------


def _mtls_bootstrap_script(tmp_path: Path) -> tuple[str, Path, Path]:
    """Extract the real remote bootstrap block from deploy_cloud_range.sh, rooted in tmp_path."""
    text = DEPLOY_SCRIPT.read_text(encoding="utf-8")
    start = text.index('MTLS_DIR="/var/lib/threatfusion/mtls"')
    end = text.index("cat > /opt/threatfusion/run-console-watchdog.sh")
    block = text[start:end]
    mtls_dir = tmp_path / "mtls"
    policy_dir = tmp_path / "operator-policy"
    block = block.replace('MTLS_DIR="/var/lib/threatfusion/mtls"', f'MTLS_DIR="{mtls_dir}"')
    block = block.replace(
        'POLICY_DIR="/var/lib/threatfusion/operator-policy"', f'POLICY_DIR="{policy_dir}"'
    )
    block = block.replace("/opt/threatfusion/backend/src", str(BACKEND_SRC))
    block = block.replace("/opt/threatfusion-venv/bin/python", sys.executable)
    return block, mtls_dir, policy_dir


def _run_bootstrap(block: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "TF_MTLS_APPROVER_ACTOR"}
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", block],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        check=False,
    )


def _san(cert: Path) -> str:
    out = subprocess.run(
        ["openssl", "x509", "-in", str(cert), "-noout", "-text"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return out


def test_b02_script_uses_human_san_prefix_and_never_analyst() -> None:
    text = DEPLOY_SCRIPT.read_text(encoding="utf-8")
    assert "subjectAltName=URI:urn:threatfusion:human:${APPROVER_ACTOR}" in text
    assert "urn:threatfusion:analyst:" not in text
    assert policy.ANALYST_URI_PREFIX == "urn:threatfusion:human:"


def test_b02_cold_start_bootstrap_succeeds_on_empty_policy_directory(tmp_path: Path) -> None:
    block, mtls_dir, policy_dir = _mtls_bootstrap_script(tmp_path)
    assert not policy_dir.exists()

    first = _run_bootstrap(block)
    assert first.returncode == 0, first.stderr

    assert "URI:urn:threatfusion:human:lab_operator" in _san(mtls_dir / "approver.pem")
    assert (policy_dir / policy.FILENAME).is_file()
    fingerprint = policy.active_fingerprint(policy_dir, "lab_operator")
    assert fingerprint is not None and len(fingerprint) == 64

    # Idempotent warm re-run: no second enrolment and no failure.
    second = _run_bootstrap(block)
    assert second.returncode == 0, second.stderr
    assert policy.active_fingerprint(policy_dir, "lab_operator") == fingerprint
    assert len(policy.read_journal(policy_dir)) == 1


def test_b02_stale_analyst_san_leaf_is_reissued_under_human_prefix(tmp_path: Path) -> None:
    block, mtls_dir, policy_dir = _mtls_bootstrap_script(tmp_path)
    assert _run_bootstrap(block).returncode == 0
    # Re-create the pre-Wave-5 defect: leaf with the analyst SAN and a pristine policy directory.
    legacy = block.replace(
        "subjectAltName=URI:urn:threatfusion:human:", "subjectAltName=URI:urn:threatfusion:analyst:"
    )
    (mtls_dir / "approver.pem").unlink()
    (mtls_dir / "approver.key").unlink()
    for entry in policy_dir.iterdir():
        entry.unlink()
    # Legacy issuance first (the old script would stop here with credential_policy_invalid).
    marker = "PYTHONPATH="
    legacy_issue_only = legacy[: legacy.index(marker)]
    assert (
        subprocess.run(
            ["bash", "-euo", "pipefail", "-c", legacy_issue_only], capture_output=True, check=False
        ).returncode
        == 0
    )
    assert "urn:threatfusion:analyst:lab_operator" in _san(mtls_dir / "approver.pem")

    healed = _run_bootstrap(block)
    assert healed.returncode == 0, healed.stderr
    assert "URI:urn:threatfusion:human:lab_operator" in _san(mtls_dir / "approver.pem")
    assert policy.active_fingerprint(policy_dir, "lab_operator") is not None


def test_b02_teardown_removes_residual_entra_app_registration() -> None:
    text = AZURE_SCRIPT.read_text(encoding="utf-8")
    assert "delete_residual_entra_app" in text
    assert "az ad app list --display-name ThreatFusion-SOC-Platform" in text
    assert 'az ad app delete --id "$app_id" >/dev/null 2>&1 || true' in text

    dry = subprocess.run(
        ["bash", str(AZURE_SCRIPT), "--dry-run", "--teardown-rg"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    assert "az group delete --name ThreatFusion-RG" in dry.stdout
    assert "az ad app delete --id <appId>" in dry.stdout


def test_b02_teardown_entra_cleanup_ignores_absent_app_and_cli_errors(tmp_path: Path) -> None:
    """Execute the real helper against a stub `az` that fails: teardown must still return 0."""
    text = AZURE_SCRIPT.read_text(encoding="utf-8")
    start = text.index("delete_residual_entra_app() {")
    end = text.index("provision_live_azure() {")
    helper = text[start:end]
    calls = tmp_path / "az_calls.log"
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    stub = stub_dir / "az"
    stub.write_text(
        "#!/bin/bash\n"
        f'echo "$@" >> "{calls}"\n'
        'if [[ "$1 $2" == "ad app" && "$3" == "list" ]]; then\n'
        "  printf 'app-one\\r\\napp-two\\n'; exit 0\n"
        "fi\n"
        'if [[ "$3" == "delete" && "$5" == "app-one" ]]; then exit 1; fi\n'
        "exit 0\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    env = {**os.environ, "PATH": f"{stub_dir}:{os.environ['PATH']}"}
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", helper + "\ndelete_residual_entra_app"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    logged = calls.read_text(encoding="utf-8").splitlines()
    assert "ad app delete --id app-one" in logged
    assert "ad app delete --id app-two" in logged


# --------------------------------------------------------------------------------------
# Fix 2 (B-06): SQLite FD leak and schema-lock contention
# --------------------------------------------------------------------------------------


def _fds_for(db_path: Path) -> list[str]:
    needle = str(db_path)
    found: list[str] = []
    for entry in Path("/proc/self/fd").iterdir():
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        if target.startswith(needle):
            found.append(target)
    return found


@pytest.fixture
def lab_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("THREATFUSION_ENV", "lab")
    monkeypatch.setenv("THREATFUSION_DATA_DIR", str(tmp_path / "data"))
    db = tmp_path / "data" / "live.sqlite3"
    monkeypatch.setenv("THREATFUSION_LIVE_CONSOLE_DB", str(db))
    monkeypatch.setenv("THREATFUSION_SOAR_LEDGER_DB_PATH", str(tmp_path / "data" / "soar.sqlite3"))
    console._SCHEMA_READY.clear()
    return db


def test_b06_with_block_commits_and_closes_the_sqlite_connection(lab_env: Path) -> None:
    with console._connect(lab_env) as conn:
        conn.execute("INSERT INTO analyst_notes VALUES (NULL, 1, 'a', 'n', 't')")
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")
    assert _fds_for(lab_env) == []
    with console._connect(lab_env) as again:
        assert again.execute("SELECT COUNT(*) FROM analyst_notes").fetchone()[0] == 1


def test_b06_exception_inside_with_block_rolls_back_and_closes(lab_env: Path) -> None:
    with pytest.raises(RuntimeError):
        with console._connect(lab_env) as conn:
            conn.execute("INSERT INTO analyst_notes VALUES (NULL, 1, 'a', 'rolled', 't')")
            raise RuntimeError("boom")
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")
    assert _fds_for(lab_env) == []
    with console._connect(lab_env) as again:
        assert again.execute("SELECT COUNT(*) FROM analyst_notes").fetchone()[0] == 0


def test_b06_readonly_production_lookup_site_closes_connection(lab_env: Path) -> None:
    with console._connect(lab_env):
        pass
    for _ in range(25):
        with contextlib.closing(console._connect_readonly(lab_env)) as conn:
            conn.execute("SELECT 1").fetchone()
    assert _fds_for(lab_env) == []


def test_b06_failed_initialisation_closes_connection(
    lab_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _fail(_conn: sqlite3.Connection) -> None:
        raise sqlite3.OperationalError("simulated_ddl_failure")

    monkeypatch.setattr(console, "_init_live_schema", _fail)
    for _ in range(10):
        with pytest.raises(sqlite3.OperationalError):
            console._connect(lab_env)
    assert _fds_for(lab_env) == []


def test_b06_schema_ddl_runs_once_per_database_and_environment(
    lab_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []
    real = console._init_live_schema

    def _counting(conn: sqlite3.Connection) -> None:
        calls.append(1)
        real(conn)

    monkeypatch.setattr(console, "_init_live_schema", _counting)
    barrier = threading.Barrier(20)

    def _open() -> int:
        barrier.wait(timeout=10)
        with console._connect(lab_env) as conn:
            return int(conn.execute("SELECT COUNT(*) FROM rbac_accounts").fetchone()[0])

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        counts = [f.result(timeout=30) for f in [pool.submit(_open) for _ in range(20)]]
    assert len(calls) == 1
    assert len(set(counts)) == 1 and counts[0] > 0  # deterministic lab RBAC seeding

    for _ in range(5):
        with console._connect(lab_env):
            pass
    assert len(calls) == 1

    # A different seeding environment (lab -> production) re-runs seeding deterministically.
    monkeypatch.setenv("THREATFUSION_ENV", "production")
    monkeypatch.setenv("TF_ADMIN_EMAIL", "owner@example.org")
    monkeypatch.setenv("TF_ADMIN_SECRET", "wave5-test-secret-0123456789")
    with console._connect(lab_env):
        pass
    assert len(calls) == 2

    # Replacing the database file (new inode) re-initialises schema.
    monkeypatch.setenv("THREATFUSION_ENV", "lab")
    monkeypatch.delenv("TF_ADMIN_EMAIL")
    monkeypatch.delenv("TF_ADMIN_SECRET")
    for suffix in ("", "-wal", "-shm"):
        Path(str(lab_env) + suffix).unlink(missing_ok=True)
    with console._connect(lab_env) as conn:
        assert conn.execute("SELECT COUNT(*) FROM live_flows").fetchone()[0] == 0
    assert len(calls) == 3


def test_b06_schema_lock_is_not_held_while_a_connection_is_open(lab_env: Path) -> None:
    with console._connect(lab_env) as conn:
        assert console._SCHEMA_LOCK.acquire(blocking=False)
        console._SCHEMA_LOCK.release()
        conn.execute("SELECT 1").fetchone()
    assert console._SCHEMA_LOCK.acquire(blocking=False)
    console._SCHEMA_LOCK.release()


def test_b06_every_with_connect_site_uses_the_closing_connection_factory() -> None:
    source = (BACKEND_SRC / "threatfusion" / "api" / "live_soc_console.py").read_text()
    assert "factory=_ClosingConnection" in source
    assert "timeout=15.0" in source
    assert 'conn.execute("PRAGMA busy_timeout = 15000")' in source
    # No call site may hold the schema lock around queries any more.
    assert source.count("with _SCHEMA_LOCK:") == 1
    assert "with _connect_readonly(" not in source


def test_b06_twenty_way_concurrent_hydration_has_no_503_socket_errors_or_leaked_fds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from scripts.run_misp_and_callback_contract_server import (
        MispAndCallbackContractHandler,
        ThreatFusionThreadingHTTPServer,
    )
    from threatfusion.operations.commercial_hardening import reset_login_rate_limiter

    reset_login_rate_limiter()
    data = tmp_path / "data"
    live_db = data / "live.sqlite3"
    soar_db = data / "soar.sqlite3"
    monkeypatch.setenv("THREATFUSION_ENV", "lab")
    monkeypatch.setenv("THREATFUSION_DATA_DIR", str(data))
    monkeypatch.setenv("THREATFUSION_LIVE_CONSOLE_DB", str(live_db))
    monkeypatch.setenv("THREATFUSION_SOAR_LEDGER_DB_PATH", str(soar_db))
    monkeypatch.setattr(MispAndCallbackContractHandler, "soar_db_path", str(soar_db))
    console._SCHEMA_READY.clear()

    server = ThreatFusionThreadingHTTPServer(("127.0.0.1", 0), MispAndCallbackContractHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        login = urllib.request.Request(
            f"{base}/api/rbac/login",
            data=json.dumps(
                {"username": "approver@threatfusion.local", "access_code": "TF-Lab-Approver-01!"}
            ).encode(),
            headers={
                "Content-Type": "application/json",
                "X-ThreatFusion-Test-Client": "in-process",
            },
            method="POST",
        )
        with urllib.request.urlopen(login, timeout=15) as resp:
            cookie = (resp.headers.get("Set-Cookie") or "").split(";", 1)[0]
        assert cookie.startswith("tf_session=")

        paths = (
            "/api/rbac/session",
            "/api/v1/live/queue",
            "/api/v1/live/campaigns",
            "/api/v1/live/workspaces",
            "/api/v1/live/operators",
            "/api/v1/live/assets",
            "/api/v1/live/range/telemetry",
            "/api/v1/live/hunter/guides",
            "/api/v1/live/drift",
            "/api/v1/live/sensors",
        )
        baseline_fds = len(_fds_for(live_db))
        barrier = threading.Barrier(20)

        def _hydrate(index: int) -> tuple[str, Any]:
            path = paths[index % len(paths)]
            barrier.wait(timeout=15)
            request = urllib.request.Request(f"{base}{path}", headers={"Cookie": cookie})
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    response.read()
                    return path, int(response.status)
            except urllib.error.HTTPError as exc:
                exc.read()
                return path, int(exc.code)
            except (OSError, socket.error) as exc:  # noqa: UP024 - explicit socket error bucket
                return path, f"socket_error:{exc!r}"

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            results = [f.result(timeout=90) for f in [pool.submit(_hydrate, i) for i in range(20)]]

        socket_errors = [r for r in results if isinstance(r[1], str)]
        statuses = [r[1] for r in results if isinstance(r[1], int)]
        assert socket_errors == [], socket_errors
        assert len(statuses) == 20
        assert statuses.count(503) == 0, results
        assert all(status == 200 for status in statuses), [r for r in results if r[1] != 200]

        deadline = threading.Event()
        leaked = len(_fds_for(live_db))
        for _ in range(40):
            leaked = len(_fds_for(live_db))
            if leaked <= baseline_fds:
                break
            deadline.wait(0.1)
        assert leaked == 0, _fds_for(live_db)
    finally:
        server.shutdown()
        server.server_close()


# --------------------------------------------------------------------------------------
# Fix 3 (B-03): production loopback n8n webhook
# --------------------------------------------------------------------------------------

N8N_URL = "http://127.0.0.1:5678/webhook/threatfusion-live-console"


class _Resp:
    status = 200

    def __enter__(self) -> _Resp:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self, _n: int = -1) -> bytes:
        return json.dumps({"callback_recorded": True, "verify_status": 200}).encode()


def _spy_safe_urlopen(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    def _spy(request: Any, **kwargs: Any) -> _Resp:
        seen["url"] = request.full_url
        seen.update(kwargs)
        # Re-run the real SSRF validation with exactly the kwargs the console chose.
        _validate_and_resolve_egress(
            request.full_url,
            allowed_schemes=kwargs["allowed_schemes"],
            allow_loopback=kwargs["allow_loopback"],
            allowed_hosts=kwargs["allowed_hosts"],
        )
        return _Resp()

    monkeypatch.setattr(console, "safe_urlopen", _spy)
    return seen


def test_b03_production_allows_configured_loopback_n8n_webhook(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("THREATFUSION_ENV", "production")
    monkeypatch.setenv("THREATFUSION_N8N_WEBHOOK_URL", N8N_URL)
    seen = _spy_safe_urlopen(monkeypatch)
    status, result = console._post_n8n_webhook(N8N_URL, {"k": "v"}, hmac_secret="s")
    assert status == 200 and result
    assert seen["allow_loopback"] is True
    assert seen["allowed_hosts"] == ("127.0.0.1",)


def test_b03_production_allows_localhost_alias_for_configured_webhook(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    url = "http://localhost:5678/webhook/threatfusion-live-console"
    monkeypatch.setenv("THREATFUSION_ENV", "production")
    monkeypatch.setenv("THREATFUSION_N8N_WEBHOOK_URL", url)
    seen = _spy_safe_urlopen(monkeypatch)
    console._post_n8n_webhook(url, {"k": "v"}, hmac_secret="s")
    assert seen["allow_loopback"] is True


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://169.254.169.254:5678/webhook/x",
        "http://169.254.169.254/latest/meta-data/",
        "http://168.63.129.16:5678/webhook/x",
        "http://168.63.129.16/machine?comp=goalstate",
    ],
)
def test_b03_production_blocks_imds_and_wireserver_even_when_configured(
    monkeypatch: pytest.MonkeyPatch, blocked_url: str
) -> None:
    monkeypatch.setenv("THREATFUSION_ENV", "production")
    monkeypatch.setenv("THREATFUSION_N8N_WEBHOOK_URL", blocked_url)
    with pytest.raises(EgressBlockedError):
        console._post_n8n_webhook(blocked_url, {"k": "v"}, hmac_secret="s")


@pytest.mark.parametrize(
    "other_url",
    [
        "http://10.0.0.5:5678/webhook/x",
        "http://192.168.1.10:5678/webhook/x",
        "http://172.29.0.20:5678/webhook/x",
    ],
)
def test_b03_production_blocks_arbitrary_private_targets(
    monkeypatch: pytest.MonkeyPatch, other_url: str
) -> None:
    monkeypatch.setenv("THREATFUSION_ENV", "production")
    monkeypatch.setenv("THREATFUSION_N8N_WEBHOOK_URL", other_url)
    with pytest.raises(EgressBlockedError):
        console._post_n8n_webhook(other_url, {"k": "v"}, hmac_secret="s")


@pytest.mark.parametrize(
    ("configured", "requested"),
    [
        ("", N8N_URL),  # not operator-configured
        ("http://127.0.0.1:5678/webhook/other", N8N_URL),  # request differs from configuration
        ("http://127.0.0.1:9999/webhook/x", "http://127.0.0.1:9999/webhook/x"),  # wrong port
        ("http://127.0.0.2:5678/webhook/x", "http://127.0.0.2:5678/webhook/x"),  # other loopback
    ],
)
def test_b03_production_loopback_is_scoped_to_configured_n8n_port(
    monkeypatch: pytest.MonkeyPatch, configured: str, requested: str
) -> None:
    monkeypatch.setenv("THREATFUSION_ENV", "production")
    if configured:
        monkeypatch.setenv("THREATFUSION_N8N_WEBHOOK_URL", configured)
    else:
        monkeypatch.delenv("THREATFUSION_N8N_WEBHOOK_URL", raising=False)
    assert console._n8n_loopback_webhook_allowed(requested) is False
    with pytest.raises(EgressBlockedError):
        console._post_n8n_webhook(requested, {"k": "v"}, hmac_secret="s")


def test_b03_non_production_loopback_behaviour_is_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("THREATFUSION_ENV", "lab")
    monkeypatch.delenv("THREATFUSION_N8N_WEBHOOK_URL", raising=False)
    assert console._n8n_loopback_webhook_allowed("http://127.0.0.1:8123/hook") is True


def test_b03_dispatch_reaches_loopback_n8n_instead_of_contract_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A real loopback listener on a stand-in port proves safe_urlopen connects when allowed."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    hits: list[str] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            hits.append(self.path)
            body = json.dumps({"callback_recorded": True, "verify_status": 200}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            return None

    try:
        server = ThreadingHTTPServer(("127.0.0.1", 5678), _Handler)
    except OSError:
        pytest.skip("loopback port 5678 busy on this host")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("THREATFUSION_ENV", "production")
        monkeypatch.setenv("THREATFUSION_N8N_WEBHOOK_URL", N8N_URL)
        status, result = console._post_n8n_webhook(N8N_URL, {"k": "v"}, hmac_secret="s")
    finally:
        server.shutdown()
        server.server_close()
    assert status == 200
    assert result.get("callback_recorded") is True
    assert hits == ["/webhook/threatfusion-live-console"]


# --------------------------------------------------------------------------------------
# Fix 4 (B-05): static guard for the layout fixes (browser metrics are recorded in the report)
# --------------------------------------------------------------------------------------


def test_b05_layout_rules_constrain_hunter_table_wrappers_and_header_brand() -> None:
    unicorn = UNICORN_CSS.read_text(encoding="utf-8")
    dashboard = DASHBOARD_CSS.read_text(encoding="utf-8")
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert '<div class="brand-text">' in html
    wave5 = unicorn[unicorn.index("Wave 5 (B-05)") :]
    for fragment in (
        ".brand-block .brand-text",
        "#recommendedHuntingGuides",
        ".inv-table-scroll",
        "min-width: 0;",
        "max-width: 100%;",
        "text-overflow: ellipsis;",
        "overflow: hidden;",
    ):
        assert fragment in wave5, fragment
    dash5 = dashboard[dashboard.index("Wave 5 (B-05)") :]
    assert "#recommendedHuntingGuides" in dash5
    assert "min-width: 0;" in dash5 and "max-width: 100%;" in dash5
    assert (
        "#huntingGuidesTable {\n  min-width: 760px;" in unicorn
    )  # table keeps its own scroll width
