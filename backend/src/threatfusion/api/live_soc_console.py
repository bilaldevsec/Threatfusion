"""Live analyst console services.

Scores a 14-feature flow only when the frozen Random Forest artifact verifies and
its input width matches the canonical feature contract. The autoencoder never
changes the alert decision. Analyst notes, MITRE answers, drift, and the n8n
workbench read local files. Containment stays unauthorized.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import io
import ipaddress
import json
import math
import os
import re
import secrets
import shutil
import sqlite3
import stat
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from threatfusion.advisory.chromadb_mitre_rag import (
    CANONICAL_MITRE_AND_PLAYBOOK_CORPUS,
    ChromaDbMitrePlaybookRag,
)
from threatfusion.advisory.explanation_engine import _CONTAINMENT_ACTION_RE
from threatfusion.db.sqlite_permissions import (
    connect_sqlite_readonly,
    ensure_secure_parent_dir,
    harden_sqlite_permissions,
    precreate_sqlite_0600,
    scoped_umask_077,
)
from threatfusion.operations.bridge_noise import is_lab_bridge_noise
from threatfusion.operations.http_egress import EgressBlockedError, safe_urlopen
from threatfusion.models.drift_and_supply_chain import (
    CANONICAL_14_FEATURES,
    FROZEN_MODEL_SUPPLY_CHAIN_REGISTRY,
    TelemetryDriftError,
    evaluate_14_feature_telemetry_drift,
    verify_frozen_model_supply_chain,
)
from threatfusion.soar.playbook_ledger import (
    ApprovalGatedSoarEngine,
    SoarOptimisticConcurrencyError,
    SoarPlaybookSqliteRepository,
    SoarStateTransitionError,
)

UTC = timezone.utc


_CONTAINMENT_REQUEST = _CONTAINMENT_ACTION_RE
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_FLOW_EXTRA_COLUMNS: tuple[tuple[str, str], ...] = (
    ("campaign_id", "TEXT"),
    ("source_label", "TEXT"),
    ("case_title", "TEXT"),
    ("playbook_id", "TEXT"),
    ("ledger_state", "TEXT"),
    ("entry_sha256", "TEXT"),
    ("prev_entry_sha256", "TEXT"),
    ("audit_chain_verified", "INTEGER"),
    ("callback_signature", "TEXT"),
    ("thehive_case_id", "TEXT"),
    ("mttr_seconds", "REAL"),
    ("callback_recorded", "INTEGER"),
    ("triage_state", "TEXT"),
    ("src_entity_id", "TEXT"),
    ("dst_entity_id", "TEXT"),
    ("entity_namespace_id", "TEXT"),
    ("flow_protocol", "TEXT"),
    ("service_or_port", "TEXT"),
    ("clock_synchronized", "INTEGER"),
    ("analyst_verdict", "TEXT"),
    ("analyst_rationale", "TEXT"),
    ("analyst_verdict_actor", "TEXT"),
    ("analyst_verdict_at", "TEXT"),
    ("assignee_id", "TEXT"),
    ("review_status", "TEXT"),
    ("correlation_window_checked", "INTEGER"),
    ("source_event_id", "TEXT"),
    ("sensor_observation_json", "TEXT"),
    ("execution_path", "TEXT"),
    ("operator_id", "TEXT"),
    ("cert_sha256_prefix", "TEXT"),
    ("identity_verified", "INTEGER"),
    ("identity_label", "TEXT"),
    ("containment_state", "TEXT"),
    ("containment_at", "TEXT"),
    ("rollback_at", "TEXT"),
    ("containment_rule", "TEXT"),
    ("sensor_node", "TEXT"),
    ("burst_count", "INTEGER"),
    ("simhash_signature", "TEXT"),
    ("last_seen_at", "TEXT"),
    ("burst_key", "TEXT"),
)

_SCHEMA_LOCK = threading.Lock()
_ADVISORY_MODEL_CACHE: dict[str, Any] = {}
_ANALYST_VERDICTS = frozenset({"true_positive", "false_positive", "inconclusive"})
_REVIEW_STATUSES = frozenset({"unassigned", "in_review", "reviewed"})
_LOCAL_ACTOR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _add_missing_flow_columns(conn: sqlite3.Connection, existing: set[str]) -> None:
    for name, declaration in _FLOW_EXTRA_COLUMNS:
        if name not in existing:
            try:
                conn.execute(f"ALTER TABLE live_flows ADD COLUMN {name} {declaration}")
            except sqlite3.OperationalError as exc:
                if "duplicate column name" not in str(exc).lower():
                    raise


class _ClosingConnection(sqlite3.Connection):
    """SQLite connection whose ``with`` block commits/rolls back and then closes.

    The stdlib context manager only ends the transaction and leaves the file descriptor open,
    which leaked one descriptor per request under concurrent UI hydration. Every
    ``with _connect(...) as conn:`` call site now releases its descriptor deterministically.
    """

    def __exit__(self, exc_type, exc_value, traceback):  # type: ignore[no-untyped-def]
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


# Registry guard only: held for dictionary bookkeeping, never across queries or DDL.
_SCHEMA_READY: set[tuple[Any, ...]] = set()
_SCHEMA_INIT_LOCKS: dict[tuple[Any, ...], threading.Lock] = {}


def _schema_environment_fingerprint() -> str:
    """Digest of the environment inputs that drive lab/production RBAC seeding."""
    material = "\0".join(
        f"{name}={value}"
        for name, value in sorted(os.environ.items())
        if name.startswith(("TF_", "THREATFUSION_"))
    )
    return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()


def _schema_key(db_path: Path) -> tuple[Any, ...] | None:
    """Identity of the database file plus seeding environment, or None for an empty file."""
    try:
        info = os.stat(db_path)
    except OSError:
        return None
    if info.st_size == 0:
        return None
    return (str(db_path.resolve()), info.st_dev, info.st_ino, _schema_environment_fingerprint())


def _init_live_schema(conn: sqlite3.Connection) -> None:
    """Create/migrate the console schema and seed RBAC rows (idempotent DDL)."""
    previous = conn.isolation_level
    conn.isolation_level = None
    conn.execute("PRAGMA journal_mode=WAL")
    conn.isolation_level = previous
    conn.execute("""
        CREATE TABLE IF NOT EXISTS live_flows (
            flow_id INTEGER PRIMARY KEY AUTOINCREMENT,
            observed_at_utc TEXT NOT NULL,
            features_json TEXT NOT NULL,
            rf_attack_probability REAL,
            decision TEXT NOT NULL,
            evidence_state TEXT NOT NULL,
            reason TEXT NOT NULL,
            model_sha256 TEXT NOT NULL,
            production_fusion_enabled INTEGER NOT NULL
        )
        """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS analyst_notes (
            note_id INTEGER PRIMARY KEY AUTOINCREMENT,
            flow_id INTEGER,
            author_id TEXT NOT NULL,
            note_text TEXT NOT NULL,
            created_at_utc TEXT NOT NULL
        )
        """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS live_campaigns (
            campaign_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            source_label TEXT NOT NULL,
            created_at_utc TEXT NOT NULL,
            member_count INTEGER NOT NULL
        )
        """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS context_memory (
            memory_id INTEGER PRIMARY KEY AUTOINCREMENT,
            entity_ip_or_subnet TEXT NOT NULL,
            service_or_port TEXT NOT NULL DEFAULT '',
            expected_behavior_rule TEXT NOT NULL,
            created_from_flow_id INTEGER,
            operator_id TEXT NOT NULL,
            created_at_utc TEXT NOT NULL,
            UNIQUE(entity_ip_or_subnet, service_or_port)
        )
        """)
    existing = {row[1] for row in conn.execute("PRAGMA table_info(live_flows)")}
    _add_missing_flow_columns(conn, existing)
    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS live_flows_source_event_id
        ON live_flows(source_event_id)
        WHERE source_event_id IS NOT NULL
        """)
    _ensure_enterprise_catalog(conn)
    from threatfusion.operations.commercial_hardening import ensure_auth_audit_schema

    ensure_auth_audit_schema(conn)
    conn.commit()


def _connect(db_path: Path) -> sqlite3.Connection:
    ensure_secure_parent_dir(db_path.parent)
    try:
        info = db_path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise sqlite3.OperationalError("database path must be a regular file")
    except FileNotFoundError:
        precreate_sqlite_0600(db_path)
    with scoped_umask_077():
        conn = sqlite3.connect(str(db_path), timeout=15.0, factory=_ClosingConnection)
        try:
            conn.row_factory = sqlite3.Row
            previous = conn.isolation_level
            conn.isolation_level = None
            conn.execute("PRAGMA busy_timeout = 15000")
            conn.isolation_level = previous
            conn.execute("PRAGMA synchronous=NORMAL")
            key = _schema_key(db_path)
            if key is None or key not in _SCHEMA_READY:
                # Schema DDL and seeding run once per (path, inode, environment). Only first-time
                # initialisation of the same database serialises; read/query work never does.
                with _SCHEMA_LOCK:
                    init_lock = _SCHEMA_INIT_LOCKS.setdefault(
                        key or (str(db_path.resolve()),), threading.Lock()
                    )
                with init_lock:
                    key = _schema_key(db_path)
                    if key is None or key not in _SCHEMA_READY:
                        _init_live_schema(conn)
                        ready_key = _schema_key(db_path)
                        if ready_key is not None:
                            _SCHEMA_READY.add(ready_key)
        except BaseException:
            conn.close()
            raise
    harden_sqlite_permissions(db_path)
    return conn


def _finite_feature_vector(features: Mapping[str, Any]) -> tuple[list[float] | None, str]:
    ordered: list[float] = []
    for name in CANONICAL_14_FEATURES:
        if name not in features:
            return None, f"missing_feature:{name}"
        raw_val = features[name]
        if isinstance(raw_val, bool):
            return None, f"non_numeric_feature:{name}"
        try:
            value = float(raw_val)
        except (TypeError, ValueError):
            return None, f"non_numeric_feature:{name}"
        if not math.isfinite(value):
            return None, f"non_finite_feature:{name}"
        ordered.append(value)
    return ordered, ""


def score_canonical_flow(
    features: Mapping[str, Any],
    *,
    repo_root: Path,
    model: Any | None = None,
    supply_verified: bool | None = None,
) -> dict[str, Any]:
    """Score one canonical 14-feature flow without fusing the autoencoder."""
    expected = FROZEN_MODEL_SUPPLY_CHAIN_REGISTRY["random_forest"]["expected_sha256"]
    vector, reason = _finite_feature_vector(features)
    base = {
        "schema_version": "live_flow_score_v1",
        "production_fusion_enabled": False,
        "alert_authority": "frozen_random_forest",
        "model_sha256": expected,
        "ae_operational_role": "secondary_non_blocking_ranker",
        "ae_changes_alert_decision": False,
        "rf_attack_probability": None,
        "decision": "withheld",
        "evidence_state": "unavailable",
        "reason": reason or "unscored",
    }
    if vector is None:
        return base
    if supply_verified is None:
        supply = verify_frozen_model_supply_chain(repo_root, fail_closed=False)
        entries = supply.get("entries") if isinstance(supply, dict) else None
        rf_entry = entries.get("random_forest") if isinstance(entries, dict) else None
        supply_verified = bool(isinstance(rf_entry, dict) and rf_entry.get("verified") is True)
    if not supply_verified:
        base["reason"] = "frozen_random_forest_unverified"
        return base
    if model is None:
        model = _ADVISORY_MODEL_CACHE.get("rf_model")
    if model is None:
        model_path = repo_root / FROZEN_MODEL_SUPPLY_CHAIN_REGISTRY["random_forest"]["rel_path"]
        try:
            import joblib

            raw_bytes = model_path.read_bytes()
            digest = hashlib.sha256(raw_bytes).hexdigest()
            if digest != expected:
                base["reason"] = "frozen_random_forest_unverified"
                return base
            model = joblib.load(io.BytesIO(raw_bytes))
            _ADVISORY_MODEL_CACHE["rf_model"] = model
        except (OSError, ImportError, ValueError, EOFError, KeyError, Exception):
            base["reason"] = "frozen_random_forest_unreadable"
            return base
    width = getattr(model, "n_features_in_", None)
    if width != len(CANONICAL_14_FEATURES):
        base["reason"] = "feature_contract_mismatch"
        base["model_feature_width"] = width
        return base
    scaled_vector = _canonical_zscore_vector(vector, repo_root)
    if scaled_vector is None:
        base["reason"] = "preprocessor_state_unverified"
        return base
    try:
        probabilities = model.predict_proba([scaled_vector])
        attack_probability = float(probabilities[0][1])
    except (AttributeError, IndexError, TypeError, ValueError):
        base["reason"] = "frozen_random_forest_score_failed"
        return base
    if not math.isfinite(attack_probability):
        base["reason"] = "non_finite_score"
        return base
    decision = "Attack" if attack_probability >= 0.5 else "Benign"
    base.update(
        {
            "rf_attack_probability": attack_probability,
            "decision": decision,
            "evidence_state": "verified",
            "reason": "frozen_random_forest_scored",
        }
    )
    base.update(
        _advisory_model_fields(
            features,
            repo_root,
            rf_probability=attack_probability,
        )
    )
    base["feature_error_breakdown"] = _feature_error_breakdown(base.get("ae_feature_errors") or [])
    base["production_fusion_enabled"] = False
    return base


_DNN_FEATURES: tuple[str, ...] = (
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sttl",
    "dttl",
    "sload",
    "dload",
    "sinpkt",
    "dinpkt",
    "sjit",
    "djit",
)
_DNN_CATEGORIES: tuple[str, ...] = (
    "Analysis",
    "Backdoor",
    "DoS",
    "Exploits",
    "Fuzzers",
    "Generic",
    "Reconnaissance",
    "Shellcode",
    "Worms",
)
_AE_THRESHOLD = 0.1181361214680695
_AE_SHA256 = "c8675d13869308babf41f269f9437d083daf827781293357e1749d4df0af4b23"
_RF_SHA256_PREFIX = "bd2853a6f9d7f65038cc8bd2da282a2221cb73bda1f1e4c1c714098e8bfcffa9"
_AE_PREPROCESSOR_SHA256 = "30c955e3931dc010f8b4391a80fc0fbeddd17e14260701c8131d88f95b06ee49"
_AE_PREPROCESSOR_RELATIVE = (
    "data/processed/unsw_network_preprocessing/"
    "full-train-only-0141bde-v1/preprocessor_state.json"
)
_DNN_MODEL_RELATIVE = "artifacts/models/fyp2_dnn_same_split_v1/dnn_model.pt"
_DNN_REPORT_RELATIVE = "artifacts/models/fyp2_dnn_same_split_v1/evaluation_report.json"
_DNN_MODEL_SHA256 = "614850ad84fc4ab32dc6e6d2318900668d97cad6edba37290ed9fe2b2482df1f"
_DNN_CLASSIFICATION = (
    "Exploratory Non-Comparable Unfused Auxiliary "
    "(39.3% CSV duplicate overlap; 8/14 Argus features median-imputed on Suricata; "
    "Does not override Stage 3 Frozen RF)"
)
_DNN_ROLE = "exploratory_non_comparable_unfused_auxiliary"
_AE_INPUT_NAMES: tuple[str, ...] = (
    "duration_ms__zscore",
    "fwd_packets__zscore",
    "bwd_packets__zscore",
    "fwd_bytes__zscore",
    "bwd_bytes__zscore",
    "packets_per_second__zscore",
    "bytes_per_second__zscore",
    "fwd_packet_length_mean__zscore",
    "bwd_packet_length_mean__zscore",
    "dst_port__zscore",
    "protocol=tcp",
    "protocol=udp",
    "protocol=icmp",
    "protocol=other",
)
_CORPUS_TECHNIQUE_CVES: dict[str, tuple[str, ...]] = {
    "T1046": ("CVE-2017-0144",),
    "T1110": ("CVE-2023-48795",),
    "T1190": ("CVE-2021-44228", "CVE-2023-22515"),
    "T1498": ("CVE-2023-44487",),
}


def _console_repo_root() -> Path:
    return Path(__file__).resolve().parents[4]


def _dnn_module_type() -> Any:
    cached = _ADVISORY_MODEL_CACHE.get("dnn_type")
    if cached is not None:
        return cached
    from torch import nn

    class _ResidualTrunk(nn.Module):
        """Same 14 -> 128 -> 128 -> 64 residual trunk the training script saves."""

        def __init__(self) -> None:
            super().__init__()
            self.lift = nn.Sequential(
                nn.Linear(14, 128),
                nn.BatchNorm1d(128),
                nn.ReLU(),
            )
            self.skip = nn.Linear(128, 128)
            self.skip_norm = nn.BatchNorm1d(128)
            self.squeeze = nn.Sequential(
                nn.Linear(128, 64),
                nn.BatchNorm1d(64),
                nn.ReLU(),
            )

        def forward(self, features):  # type: ignore[no-untyped-def]
            hidden = self.lift(features)
            residual = self.skip_norm(self.skip(hidden))
            return self.squeeze(nn.functional.relu(hidden + residual))

    class ThreatFusionSameSplitDNN(nn.Module):
        """Same residual trunk the training script saves."""

        def __init__(self) -> None:
            super().__init__()
            self.trunk = _ResidualTrunk()
            self.binary_head = nn.Linear(64, 1)
            self.category_head = nn.Linear(64, 9)

    _ADVISORY_MODEL_CACHE["dnn_type"] = ThreatFusionSameSplitDNN
    return ThreatFusionSameSplitDNN


def _dnn_bundle(repo_root: Path) -> dict[str, Any] | None:
    if "dnn_bundle" in _ADVISORY_MODEL_CACHE:
        return _ADVISORY_MODEL_CACHE["dnn_bundle"]
    bundle: dict[str, Any] | None
    try:
        import torch

        path = repo_root / _DNN_MODEL_RELATIVE
        if path.is_symlink() or not path.is_file():
            raise OSError("dnn artifact is missing or a symlink")
        raw_bytes = path.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        if not hmac.compare_digest(digest, _DNN_MODEL_SHA256):
            raise ValueError("dnn artifact hash mismatch")
        payload = torch.load(io.BytesIO(raw_bytes), map_location="cpu", weights_only=True)
        if not isinstance(payload, dict):
            raise TypeError("dnn artifact is not a tensor dictionary")
        model = _dnn_module_type()()
        model.load_state_dict(payload["state_dict"])
        model.eval()
        report: dict[str, Any] = {}
        report_path = repo_root / _DNN_REPORT_RELATIVE
        if report_path.is_file():
            loaded = json.loads(report_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                report = loaded
        medians = report.get("train_feature_medians")
        bundle = {
            "model": model,
            "mean": payload["scaler_mean"].detach().cpu().float(),
            "std": payload["scaler_std"].detach().cpu().float(),
            "report": report,
            "medians": medians if isinstance(medians, dict) else {},
        }
    except (
        OSError,
        ValueError,
        KeyError,
        RuntimeError,
        TypeError,
        ImportError,
        json.JSONDecodeError,
    ):
        bundle = None
    _ADVISORY_MODEL_CACHE["dnn_bundle"] = bundle
    return bundle


def _ae_model(repo_root: Path) -> Any | None:
    if "ae_model" in _ADVISORY_MODEL_CACHE:
        return _ADVISORY_MODEL_CACHE["ae_model"]
    model: Any | None
    try:
        from threatfusion.models.network_autoencoder import load_verified_state

        path = repo_root / FROZEN_MODEL_SUPPLY_CHAIN_REGISTRY["autoencoder_v2"]["rel_path"]
        model = load_verified_state(path, _AE_SHA256)
    except (OSError, ValueError, RuntimeError, TypeError, ImportError, Exception):
        model = None
    _ADVISORY_MODEL_CACHE["ae_model"] = model
    return model


def _ae_scaler(repo_root: Path) -> tuple[list[float], list[float]] | None:
    path = repo_root / _AE_PREPROCESSOR_RELATIVE
    try:
        st = path.stat()
    except OSError:
        return None
    cache_key = f"ae_scaler:{path.resolve()}:{st.st_mtime_ns}:{st.st_size}"
    if cache_key in _ADVISORY_MODEL_CACHE:
        return _ADVISORY_MODEL_CACHE[cache_key]
    pair: tuple[list[float], list[float]] | None
    try:
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != _AE_PREPROCESSOR_SHA256:
            pair = None
        else:
            payload = json.loads(raw)
            means = [float(value) for value in payload["numeric_means"]]
            scales = [float(value) for value in payload["numeric_scales"]]
            if (
                len(means) == 10
                and len(scales) == 10
                and all(math.isfinite(m) for m in means)
                and all(math.isfinite(s) and s > 0.0 for s in scales)
            ):
                pair = (means, scales)
            else:
                pair = None
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        pair = None
    _ADVISORY_MODEL_CACHE[cache_key] = pair
    return pair


def _canonical_zscore_vector(
    canonical: Sequence[float],
    repo_root: Path,
) -> list[float] | None:
    """Apply SHA-256-verified population Z-score scaling to numeric indices 0..9.

    Fails closed (returns None) whenever preprocessor_state.json is missing,
    digest-mismatched, malformed, or yields non-finite values. One-hot protocol
    indicators (indices 10..13) are preserved unchanged.
    """
    try:
        values = [float(item) for item in canonical]
    except (TypeError, ValueError):
        return None
    if len(values) != 14 or not all(math.isfinite(v) for v in values):
        return None
    scaler = _ae_scaler(repo_root)
    if scaler is None:
        return None
    means, scales = scaler
    transformed: list[float] = []
    for value, mean, scale in zip(values[:10], means, scales, strict=True):
        if not math.isfinite(scale) or scale <= 0.0:
            return None
        z = (value - mean) / scale
        if not math.isfinite(z):
            return None
        transformed.append(z)
    transformed.extend(values[10:])
    return transformed


def _ae_input_vector(canonical: Sequence[float], repo_root: Path) -> list[float] | None:
    return _canonical_zscore_vector(canonical, repo_root)


def _score_autoencoder(canonical: Sequence[float], repo_root: Path) -> dict[str, Any]:
    empty = {
        "ae_loss": None,
        "ae_anomaly_flag": False,
        "ae_threshold": _AE_THRESHOLD,
        "ae_top_features": [],
        "ae_feature_errors": [],
        "ae_sha256": _AE_SHA256,
    }
    model = _ae_model(repo_root)
    if model is None:
        return empty
    try:
        import numpy as np
        import torch

        transformed = _ae_input_vector(canonical, repo_root)
        if transformed is None:
            return empty
        matrix = np.array(transformed, dtype=np.float32).reshape(1, 14)
        with torch.inference_mode():
            reconstruction = model(torch.from_numpy(matrix)).detach().cpu().numpy()
        residual = matrix.astype(np.float64) - reconstruction.astype(np.float64)
        squared = residual[0] * residual[0]
        loss = float(squared.sum() / 14.0)
        ranked = [
            {"feature": name, "squared_error": float(value)}
            for name, value in zip(_AE_INPUT_NAMES, squared, strict=True)
        ]
        ranked.sort(key=lambda item: item["squared_error"], reverse=True)
        return {
            "ae_loss": loss,
            "ae_anomaly_flag": bool(loss > _AE_THRESHOLD),
            "ae_threshold": _AE_THRESHOLD,
            "ae_top_features": ranked[:5],
            "ae_feature_errors": list(ranked),
            "ae_sha256": _AE_SHA256,
        }
    except (OSError, ValueError, RuntimeError, TypeError, ImportError):
        return empty


def dnn_display_labels(
    *,
    attack_probability: float,
    top_attack_class: str,
    top_attack_probability: float,
) -> dict[str, Any]:
    """Name a benign flow Normal. Keep the leading attack class beside it."""
    normal_probability = max(0.0, min(1.0, 1.0 - float(attack_probability)))
    benign = float(attack_probability) < 0.5
    predicted = "Normal" if benign else str(top_attack_class)
    return {
        "predicted_class": predicted,
        "dnn_class": predicted,
        "predicted_class_probability": normal_probability if benign else float(attack_probability),
        "top_attack_class": str(top_attack_class),
        "top_attack_probability": float(top_attack_probability),
    }


def _score_same_split_dnn(raw_features: Mapping[str, float], repo_root: Path) -> dict[str, Any]:
    empty = {
        "dnn_attack_probability": None,
        "dnn_binary_decision": None,
        "unsw_attack_category": None,
        "dnn_class_distribution": {},
    }
    bundle = _dnn_bundle(repo_root)
    if bundle is None:
        return empty
    try:
        import torch

        values = torch.tensor(
            [float(raw_features[name]) for name in _DNN_FEATURES],
            dtype=torch.float32,
        )
        scaled = (values - bundle["mean"]) / bundle["std"]
        model = bundle["model"]
        model.eval()
        with torch.inference_mode():
            hidden = model.trunk(scaled.unsqueeze(0))
            probability = float(torch.sigmoid(model.binary_head(hidden))[0, 0].item())
            category_logits = model.category_head(hidden)
            category_index = int(torch.argmax(category_logits, dim=1)[0].item())
            class_probabilities = torch.softmax(category_logits, dim=1)[0]
        normal_probability = max(0.0, min(1.0, 1.0 - probability))
        distribution: dict[str, float] = {}
        for index, name in enumerate(_DNN_CATEGORIES):
            joint = probability * float(class_probabilities[index].item())
            distribution[name] = joint
        distribution["Normal"] = normal_probability
        labels = dnn_display_labels(
            attack_probability=probability,
            top_attack_class=_DNN_CATEGORIES[category_index],
            top_attack_probability=float(distribution[_DNN_CATEGORIES[category_index]]),
        )
        return {
            "dnn_attack_probability": probability,
            "dnn_binary_decision": "Attack" if probability >= 0.5 else "Normal",
            "unsw_attack_category": _DNN_CATEGORIES[category_index],
            "dnn_class_distribution": distribution,
            **labels,
        }
    except (OSError, ValueError, RuntimeError, TypeError, ImportError, KeyError, IndexError):
        return empty


def dnn_features_from_flow(features: Mapping[str, Any], repo_root: Path) -> dict[str, float] | None:
    """Project a stored flow onto the 14 UNSW columns the same-split DNN expects."""
    if all(name in features for name in _DNN_FEATURES):
        try:
            return {name: float(features[name]) for name in _DNN_FEATURES}
        except (TypeError, ValueError):
            return None
    vector, _reason = _finite_feature_vector(features)
    if vector is None:
        return None
    canonical = dict(zip(CANONICAL_14_FEATURES, vector, strict=True))
    medians: Mapping[str, Any] = {}
    bundle = _dnn_bundle(repo_root)
    if bundle is not None and isinstance(bundle.get("medians"), Mapping):
        medians = bundle["medians"]
    projected = {
        "dur": canonical["duration_ms"] / 1000.0,
        "spkts": canonical["fwd_packets"],
        "dpkts": canonical["bwd_packets"],
        "sbytes": canonical["fwd_bytes"],
        "dbytes": canonical["bwd_bytes"],
        "rate": canonical["packets_per_second"],
    }
    for name in ("sttl", "dttl", "sload", "dload", "sinpkt", "dinpkt", "sjit", "djit"):
        try:
            projected[name] = float(medians.get(name, 0.0))
        except (TypeError, ValueError):
            projected[name] = 0.0
    return projected


def canonical_from_dnn_features(
    raw_features: Mapping[str, float],
    base_features: Mapping[str, Any] | None = None,
    changed: set[str] | None = None,
) -> dict[str, float]:
    """Map edited UNSW columns back onto the 14-feature contract used by RF and the AE."""
    vector, _reason = _finite_feature_vector(base_features or {})
    if vector is None:
        canonical = {name: 0.0 for name in CANONICAL_14_FEATURES}
        canonical["protocol_tcp"] = 1.0
    else:
        canonical = dict(zip(CANONICAL_14_FEATURES, vector, strict=True))

    def _touched(name: str) -> bool:
        return changed is None or name in changed

    if _touched("dur"):
        canonical["duration_ms"] = float(raw_features["dur"]) * 1000.0
    if _touched("spkts"):
        canonical["fwd_packets"] = float(raw_features["spkts"])
    if _touched("dpkts"):
        canonical["bwd_packets"] = float(raw_features["dpkts"])
    if _touched("sbytes"):
        canonical["fwd_bytes"] = float(raw_features["sbytes"])
    if _touched("dbytes"):
        canonical["bwd_bytes"] = float(raw_features["dbytes"])
    if _touched("rate"):
        canonical["packets_per_second"] = float(raw_features["rate"])
    elif changed is not None and any(k in changed for k in ("dur", "spkts", "dpkts")):
        dur_s = float(raw_features["dur"])
        canonical["packets_per_second"] = (
            (float(raw_features["spkts"]) + float(raw_features["dpkts"])) / dur_s
            if dur_s > 0.0
            else 0.0
        )
    if _touched("spkts") or _touched("sbytes"):
        spkts = float(raw_features["spkts"])
        canonical["fwd_packet_length_mean"] = (
            float(raw_features["sbytes"]) / spkts if spkts else 0.0
        )
    if _touched("dpkts") or _touched("dbytes"):
        dpkts = float(raw_features["dpkts"])
        canonical["bwd_packet_length_mean"] = (
            float(raw_features["dbytes"]) / dpkts if dpkts else 0.0
        )
    if _touched("sload") or _touched("dload"):
        canonical["bytes_per_second"] = (
            float(raw_features["sload"]) + float(raw_features["dload"])
        ) / 8.0
    elif changed is not None and any(k in changed for k in ("dur", "sbytes", "dbytes")):
        dur_s = float(raw_features["dur"])
        canonical["bytes_per_second"] = (
            (float(raw_features["sbytes"]) + float(raw_features["dbytes"])) / dur_s
            if dur_s > 0.0
            else 0.0
        )
    return canonical


def _finite_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number):
        return None
    return number


def _canonical_override(payload: Mapping[str, Any]) -> dict[str, float] | None:
    """Return a caller-supplied canonical vector. Missing fields stay unset."""
    if any(name not in payload for name in CANONICAL_14_FEATURES):
        return None
    parsed: dict[str, float] = {}
    for name in CANONICAL_14_FEATURES:
        number = _finite_number(payload.get(name))
        if number is None:
            return None
        parsed[name] = number
    return parsed


_DNN_IMPUTED_FEATURES: tuple[str, ...] = (
    "sttl",
    "dttl",
    "sload",
    "dload",
    "sinpkt",
    "dinpkt",
    "sjit",
    "djit",
)


def _advisory_model_fields(
    features: Mapping[str, Any],
    repo_root: Path,
    *,
    rf_probability: float | None,
    raw_features: Mapping[str, float] | None = None,
) -> dict[str, Any]:
    """Score the v2 autoencoder and the same-split DNN without changing the RF decision."""
    vector, _reason = _finite_feature_vector(features)
    ae = (
        _score_autoencoder(vector, repo_root)
        if vector is not None
        else {
            "ae_loss": None,
            "ae_anomaly_flag": False,
            "ae_threshold": _AE_THRESHOLD,
            "ae_top_features": [],
            "ae_feature_errors": [],
            "ae_sha256": _AE_SHA256,
        }
    )
    has_direct_raw = raw_features is not None or all(name in features for name in _DNN_FEATURES)
    raw = raw_features if raw_features is not None else dnn_features_from_flow(features, repo_root)
    imputed_features: list[str] = (
        [] if (raw is None or has_direct_raw) else list(_DNN_IMPUTED_FEATURES)
    )
    dnn = (
        _score_same_split_dnn(raw, repo_root)
        if raw is not None
        else {
            "dnn_attack_probability": None,
            "dnn_binary_decision": None,
            "unsw_attack_category": None,
            "dnn_class_distribution": {},
        }
    )
    dnn["imputed_feature_count"] = len(imputed_features)
    dnn["imputed_features"] = list(imputed_features)
    dnn["dnn_imputed_feature_count"] = len(imputed_features)
    dnn["dnn_imputed_features"] = list(imputed_features)
    scored_raw = (
        _finite_number(ae.get("ae_loss")) is not None
        or _finite_number(dnn.get("dnn_attack_probability")) is not None
    )
    return {
        "ae_loss": ae.get("ae_loss"),
        "ae_anomaly_flag": ae.get("ae_anomaly_flag"),
        "ae_threshold": _AE_THRESHOLD,
        "ae_top_features": ae.get("ae_top_features") or [],
        "ae_sha256": _AE_SHA256,
        "dnn_attack_probability": dnn.get("dnn_attack_probability"),
        "dnn_binary_decision": dnn.get("dnn_binary_decision"),
        "unsw_attack_category": dnn.get("unsw_attack_category"),
        "predicted_class": dnn.get("predicted_class"),
        "dnn_class": dnn.get("dnn_class"),
        "predicted_class_probability": dnn.get("predicted_class_probability"),
        "top_attack_class": dnn.get("top_attack_class"),
        "top_attack_probability": dnn.get("top_attack_probability"),
        "dnn_class_distribution": dnn.get("dnn_class_distribution") or {},
        "dnn_classification": _DNN_CLASSIFICATION,
        "dnn_role": _DNN_ROLE,
        "imputed_feature_count": dnn.get("imputed_feature_count", 0),
        "imputed_features": dnn.get("imputed_features") or [],
        "dnn_imputed_feature_count": dnn.get("imputed_feature_count", 0),
        "dnn_imputed_features": dnn.get("dnn_imputed_features") or [],
        "ae_feature_errors": ae.get("ae_feature_errors") or [],
        "measurement_source": "raw_model_inference" if scored_raw else "unavailable",
        "authority": "advisory_non_governing",
        "ae_changes_alert_decision": False,
        "production_fusion_enabled": False,
    }


def _model_proof_block(
    canonical: Mapping[str, Any],
    raw_features: Mapping[str, float],
    repo_root: Path,
) -> dict[str, Any]:
    scored = score_canonical_flow(canonical, repo_root=repo_root)
    advisory = _advisory_model_fields(
        canonical,
        repo_root,
        rf_probability=scored.get("rf_attack_probability"),
        raw_features=raw_features,
    )
    return {
        "features": {name: float(raw_features[name]) for name in _DNN_FEATURES},
        "canonical_features": {
            name: float(canonical[name]) for name in CANONICAL_14_FEATURES if name in canonical
        },
        "rf_attack_probability": scored.get("rf_attack_probability"),
        "rf_decision": scored.get("decision"),
        "dnn_attack_probability": advisory.get("dnn_attack_probability"),
        "dnn_binary_decision": advisory.get("dnn_binary_decision"),
        "unsw_attack_category": advisory.get("unsw_attack_category"),
        "predicted_class": advisory.get("predicted_class"),
        "dnn_class": advisory.get("dnn_class"),
        "predicted_class_probability": advisory.get("predicted_class_probability"),
        "top_attack_class": advisory.get("top_attack_class"),
        "top_attack_probability": advisory.get("top_attack_probability"),
        "ae_loss": advisory.get("ae_loss"),
        "ae_anomaly_flag": advisory.get("ae_anomaly_flag"),
        "ae_top_features": advisory.get("ae_top_features"),
        "dnn_classification": _DNN_CLASSIFICATION,
        "dnn_role": _DNN_ROLE,
        "alert_authority": "frozen_random_forest",
        "production_fusion_enabled": False,
        "dnn_class_distribution": advisory.get("dnn_class_distribution") or {},
        "feature_error_breakdown": _feature_error_breakdown(
            advisory.get("ae_feature_errors") or []
        ),
    }


def run_live_model_proof(
    live_db_path: Path,
    *,
    flow_id: int,
    features_override: Mapping[str, Any] | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Score the stored 14 features and an edit. The live database is not updated."""
    root = repo_root or _console_repo_root()
    refused = {
        "schema_version": "live_model_proof_v1",
        "evidence_state": "unavailable",
        "production_fusion_enabled": False,
        "alert_authority": "frozen_random_forest",
        "http_status": 404,
        "reason": "flow_not_stored",
    }
    if flow_id <= 0 or not live_db_path.is_file():
        return refused
    try:
        conn = connect_sqlite_readonly(live_db_path)
    except (sqlite3.Error, OSError):
        return refused
    try:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT features_json FROM live_flows WHERE flow_id = ?",
            (flow_id,),
        ).fetchone()
    except sqlite3.Error:
        return refused
    finally:
        conn.close()
    if row is None:
        return refused
    try:
        stored = json.loads(str(row["features_json"]))
    except json.JSONDecodeError:
        refused["http_status"] = 400
        refused["reason"] = "invalid_feature_contract"
        return refused
    if not isinstance(stored, dict):
        refused["http_status"] = 400
        refused["reason"] = "invalid_feature_contract"
        return refused
    original_raw = dnn_features_from_flow(stored, root)
    if original_raw is None:
        refused["http_status"] = 400
        refused["reason"] = "invalid_feature_contract"
        return refused
    perturbed_raw = dict(original_raw)
    override_keys: set[str] = set()
    if features_override is not None:
        if not isinstance(features_override, Mapping):
            refused["http_status"] = 400
            refused["reason"] = "invalid_feature_contract"
            return refused
        for name in _DNN_FEATURES:
            if name not in features_override:
                continue
            raw_override = features_override[name]
            if isinstance(raw_override, bool) or not isinstance(raw_override, (int, float)):
                refused["http_status"] = 400
                refused["reason"] = "invalid_feature_contract"
                return refused
            value = float(raw_override)
            if not math.isfinite(value) or value < 0.0:
                refused["http_status"] = 400
                refused["reason"] = "invalid_feature_contract"
                return refused
            override_keys.add(name)
            perturbed_raw[name] = value
    supplied_canonical = _canonical_override(features_override) if features_override else None
    if supplied_canonical is not None and any(
        val < 0.0 for key, val in supplied_canonical.items() if not key.startswith("protocol_")
    ):
        refused["http_status"] = 400
        refused["reason"] = "invalid_feature_contract"
        return refused
    import time

    started = time.perf_counter()
    if _finite_feature_vector(stored)[0] is not None:
        original_canonical = stored
    else:
        original_canonical = canonical_from_dnn_features(original_raw, stored)
    changed = {
        name for name in _DNN_FEATURES if float(perturbed_raw[name]) != float(original_raw[name])
    }
    original = _model_proof_block(original_canonical, original_raw, root)
    if supplied_canonical is not None:
        perturbed_canonical = supplied_canonical
    else:
        perturbed_canonical = (
            dict(original_canonical)
            if not changed
            else canonical_from_dnn_features(perturbed_raw, stored, changed | override_keys)
        )
    perturbed = _model_proof_block(perturbed_canonical, perturbed_raw, root)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    contributions = [
        {
            "feature": name,
            "absolute_delta": abs(float(perturbed_raw[name]) - float(original_raw[name])),
        }
        for name in _DNN_FEATURES
    ]
    contributions.sort(key=lambda item: item["absolute_delta"], reverse=True)
    if contributions and contributions[0]["absolute_delta"] == 0.0:
        contributions = list(original.get("ae_top_features") or [])
    scorecard = _benchmark_scorecard(root)
    return {
        "schema_version": "live_model_proof_v1",
        "evidence_state": "advisory_simulation",
        "production_fusion_enabled": False,
        "alert_authority": "frozen_random_forest",
        "dnn_classification": _DNN_CLASSIFICATION,
        "dnn_role": _DNN_ROLE,
        "flow_id": flow_id,
        "original": original,
        "perturbed": perturbed,
        "top_contributing_features": contributions[:5],
        "inference_latency_ms": elapsed_ms,
        "rf_sha256": _RF_SHA256_PREFIX,
        "ae_sha256": _AE_SHA256,
        "dnn_sha256": _DNN_MODEL_SHA256,
        "dnn_class_distribution": perturbed.get("dnn_class_distribution") or {},
        "predicted_class": perturbed.get("predicted_class"),
        "dnn_class": perturbed.get("dnn_class"),
        "predicted_class_probability": perturbed.get("predicted_class_probability"),
        "top_attack_class": perturbed.get("top_attack_class"),
        "top_attack_probability": perturbed.get("top_attack_probability"),
        "feature_error_breakdown": perturbed.get("feature_error_breakdown") or [],
        "dnn_evaluation_summary": scorecard,
        "benchmark_scorecard": scorecard,
        "http_status": 200,
    }


def _coerce_observed_at(value: str | None) -> str | None:
    """Return a UTC timestamp. An empty value means now. An invalid value is refused."""
    if value is None or not str(value).strip():
        return datetime.now(UTC).isoformat()
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat()


def _provenance_fields(
    provenance: Mapping[str, Any] | None,
) -> tuple[str | None, str | None, str | None, str | None, str | None, int | None]:
    """Copy caller-supplied entity fields. Missing fields stay empty and fail closed later."""
    if provenance is None:
        return None, None, None, None, None, None

    def _text(key: str) -> str | None:
        raw = provenance.get(key)
        if raw is None:
            return None
        text = str(raw).strip()
        return text or None

    clock = 1 if provenance.get("clock_synchronized") is True else 0
    return (
        _text("entity_namespace_id"),
        _text("src_entity_id"),
        _text("dst_entity_id"),
        _text("protocol"),
        _text("service_or_port"),
        clock,
    )


SENSOR_BRIDGE_SOURCE = "suricata_bridge"
SENSOR_BRIDGE_NAMESPACE = "lab:range-bridge-01"
_SENSOR_NODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SENSOR_EVENT_ID = re.compile(r"^suricata_flow_v1:[0-9a-f]{64}$")
_ENTITY_ID_PREFIXES = (
    "attacker:",
    "victim:",
    "client:",
    "server:",
    "sensor:",
    "node:",
    "host:",
    "vm:",
)
_SENSOR_PROTOCOLS = frozenset({"tcp", "udp", "icmp", "other"})


def _normalize_sensor_node(value: str | None) -> str | None:
    """Default a missing tag to the lab bridge. Refuse tags outside the local alphabet."""
    if value is None or not str(value).strip():
        return SENSOR_BRIDGE_SOURCE
    text = str(value).strip()
    if _SENSOR_NODE.fullmatch(text) is None:
        return None
    return text


def sensor_ingest_auth_status(authorization_header: str | None) -> str:
    """Return ok, unauthorized, or unconfigured.

    A pytest process with no configured token stays open in non-production so existing
    fixtures can post ingest bodies. Production always requires an explicit token.
    """
    from threatfusion.operations.commercial_hardening import threatfusion_environment

    required = os.environ.get("THREATFUSION_REQUIRE_SENSOR_TOKEN", "").strip() == "1"
    expected = os.environ.get("THREATFUSION_SENSOR_INGEST_TOKEN", "").strip()
    under_test = (
        bool(os.environ.get("PYTEST_CURRENT_TEST"))
        and ("pytest" in sys.modules)
        and threatfusion_environment() != "production"
    )
    if not expected:
        if under_test and not required:
            return "ok"
        return "unconfigured"
    presented = ""
    if isinstance(authorization_header, str):
        prefix, separator, token = authorization_header.partition(" ")
        if separator and prefix.lower() == "bearer":
            presented = token.strip()
    presented_bytes = presented.encode("utf-8")
    expected_bytes = expected.encode("utf-8")
    if len(presented_bytes) != len(expected_bytes) or not hmac.compare_digest(
        presented_bytes, expected_bytes
    ):
        return "unauthorized"
    return "ok"


def authorize_sensor_ingest(authorization_header: str | None) -> bool:
    """Fail closed when a sensor token is required or the presented bearer does not match."""
    return sensor_ingest_auth_status(authorization_header) == "ok"


def canonical_feature_contract_error(features: Any) -> str | None:
    """Reject a feature map that is missing a canonical name or a finite number."""
    if not isinstance(features, dict):
        return "invalid_feature_contract"
    for name in CANONICAL_14_FEATURES:
        if name not in features:
            return "invalid_feature_contract"
        value = features[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return "invalid_feature_contract"
        if not math.isfinite(float(value)):
            return "invalid_feature_contract"
    return None


def _probability_text(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "unavailable"
    number = float(value)
    if not math.isfinite(number):
        return "unavailable"
    return format(number, ".17g")


def _bare_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or any(text.startswith(prefix) for prefix in _ENTITY_ID_PREFIXES):
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _sensor_observation_body(
    observation: Mapping[str, Any], score: Mapping[str, Any]
) -> dict[str, Any]:
    proto = str(observation["proto"])
    src = str(observation["src_ip"])
    dst = str(observation["dst_ip"])
    src_port = int(observation["src_port"])
    dst_port = int(observation["dst_port"])
    signature = observation.get("signature")
    signature_text = signature.strip() if isinstance(signature, str) and signature.strip() else ""
    suffix = signature_text or "flow only, no signature"

    def _endpoint(host: str, port: int) -> str:
        if ":" in host:
            return f"[{host}]:{port}"
        return f"{host}:{port}"

    return {
        "proto": proto,
        "src_ip": src,
        "src_port": src_port,
        "dst_ip": dst,
        "dst_port": dst_port,
        "signature": signature_text or None,
        "suricata_line": f"{proto} {_endpoint(src, src_port)} -> {_endpoint(dst, dst_port)}, {suffix}",
        "forest_line": (
            f"{score.get('decision')}, {_probability_text(score.get('rf_attack_probability'))}, "
            f"{score.get('reason')}"
        ),
    }


def _validate_sensor_request(
    features: Any,
    provenance: Any,
    observation: Any,
    source_event_id: Any,
) -> str | None:
    if not isinstance(features, Mapping):
        return "features_required"
    if not isinstance(observation, Mapping):
        return "sensor_observation_required"
    if not isinstance(provenance, Mapping):
        return "provenance_required"
    if provenance.get("entity_namespace_id") != SENSOR_BRIDGE_NAMESPACE:
        return "namespace_mismatch"
    if provenance.get("clock_synchronized") is not True:
        return "clock_not_synchronized"
    src = _bare_ip(provenance.get("src_entity_id"))
    dst = _bare_ip(provenance.get("dst_entity_id"))
    obs_src = _bare_ip(observation.get("src_ip"))
    obs_dst = _bare_ip(observation.get("dst_ip"))
    if src is None or dst is None or obs_src is None or obs_dst is None:
        return "prefixed_or_invalid_address"
    if src != obs_src or dst != obs_dst:
        return "address_mismatch"
    proto = observation.get("proto")
    if proto not in _SENSOR_PROTOCOLS or str(provenance.get("protocol") or "") != proto:
        return "invalid_sensor_observation"
    try:
        src_port = int(observation["src_port"])
        dst_port = int(observation["dst_port"])
    except (KeyError, TypeError, ValueError):
        return "invalid_sensor_observation"
    if src_port < 0 or src_port > 65535 or dst_port < 0 or dst_port > 65535:
        return "invalid_sensor_observation"
    if str(provenance.get("service_or_port") or "") != str(dst_port):
        return "invalid_sensor_observation"
    if not isinstance(source_event_id, str) or _SENSOR_EVENT_ID.fullmatch(source_event_id) is None:
        return "invalid_source_event_id"
    signature = observation.get("signature")
    if signature is not None and not isinstance(signature, str):
        return "invalid_sensor_observation"
    if is_lab_bridge_noise(src, dst, src_port, dst_port):
        return "bridge_noise_ignored"
    return None


def _refused_sensor(reason: str) -> dict[str, Any]:
    return {
        "schema_version": "live_sensor_flow_v1",
        "evidence_state": "unavailable",
        "reason": reason,
        "decision": "withheld",
        "rf_attack_probability": None,
        "production_fusion_enabled": False,
        "source_label": SENSOR_BRIDGE_SOURCE,
        "duplicate": False,
    }


def _burst_fields_for_flow(
    *,
    src_entity: str | None,
    dst_entity: str | None,
    protocol: str | None,
    service: str | None,
    case_title: str | None,
    technique_id: str | None = None,
    alert_signature: str | None = None,
) -> dict[str, Any]:
    """Compute SimHash burst metadata for one live flow observation."""
    from threatfusion.advisory.telemetry_shield import observe_burst

    payload = {
        "src_ip": src_entity or "",
        "dst_ip": dst_entity or "",
        "dst_port": service or "0",
        "proto": protocol or "tcp",
        "technique_id": technique_id or "",
        "alert_signature": alert_signature or case_title or "",
        "case_title": case_title or "",
    }
    burst = observe_burst(payload)
    return {
        "burst_count": int(burst.get("burst_count") or 1),
        "simhash_signature": str(burst.get("simhash_signature") or ""),
        "last_seen_at": datetime.fromtimestamp(
            float(burst.get("last_seen_at") or time.time()), tz=UTC
        ).isoformat(),
        "burst_key": str(burst.get("burst_key") or ""),
        "reused_advisory": bool(burst.get("reused_advisory")),
    }


def persist_scored_flow(
    db_path: Path,
    features: Mapping[str, Any],
    score: Mapping[str, Any],
    *,
    campaign_id: str | None = None,
    source_label: str | None = None,
    case_title: str | None = None,
    observed_at_utc: str | None = None,
    provenance: Mapping[str, Any] | None = None,
    source_event_id: str | None = None,
    sensor_observation_json: str | None = None,
    sensor_node: str | None = None,
    technique_id: str | None = None,
) -> dict[str, Any]:
    """Append one scored flow to the live WAL queue."""
    observed = _coerce_observed_at(observed_at_utc)
    if observed is None:
        return {
            "schema_version": "live_flow_score_v1",
            "evidence_state": "unavailable",
            "reason": "invalid_observed_at",
            "decision": "withheld",
            "rf_attack_probability": None,
            "production_fusion_enabled": False,
        }
    namespace, src_entity, dst_entity, protocol, service, clock = _provenance_fields(provenance)
    signature = None
    if sensor_observation_json:
        try:
            observation = json.loads(sensor_observation_json)
            if isinstance(observation, dict):
                signature = observation.get("signature") or observation.get("suricata_line")
        except json.JSONDecodeError:
            signature = None
    burst = _burst_fields_for_flow(
        src_entity=src_entity,
        dst_entity=dst_entity,
        protocol=protocol,
        service=service,
        case_title=case_title,
        technique_id=technique_id,
        alert_signature=str(signature) if signature else None,
    )
    feature_payload = {name: features.get(name) for name in CANONICAL_14_FEATURES}
    for name in _DNN_FEATURES:
        if name in features:
            feature_payload[name] = features[name]
    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO live_flows (
                observed_at_utc, features_json, rf_attack_probability, decision,
                evidence_state, reason, model_sha256, production_fusion_enabled,
                campaign_id, source_label, case_title,
                entity_namespace_id, src_entity_id, dst_entity_id,
                flow_protocol, service_or_port, clock_synchronized,
                source_event_id, sensor_observation_json, sensor_node,
                burst_count, simhash_signature, last_seen_at, burst_key
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                observed,
                json.dumps(feature_payload),
                score.get("rf_attack_probability"),
                str(score.get("decision")),
                str(score.get("evidence_state")),
                str(score.get("reason")),
                str(score.get("model_sha256")),
                0,
                campaign_id,
                source_label,
                case_title,
                namespace,
                src_entity,
                dst_entity,
                protocol,
                service,
                clock,
                source_event_id,
                sensor_observation_json,
                sensor_node,
                burst["burst_count"],
                burst["simhash_signature"],
                burst["last_seen_at"],
                burst["burst_key"],
            ),
        )
        flow_id = int(cursor.lastrowid)
        if burst.get("burst_key") and int(burst.get("burst_count") or 1) > 1:
            # Keep sibling rows within the same 60s burst coherent without mutating older windows.
            seen_epoch = _epoch_seconds(burst.get("last_seen_at"))
            window_floor = (
                datetime.fromtimestamp(seen_epoch - 60.0, UTC).isoformat()
                if seen_epoch is not None
                else ""
            )
            conn.execute(
                """
                UPDATE live_flows
                SET burst_count = ?, last_seen_at = ?, simhash_signature = ?
                WHERE burst_key = ?
                  AND (last_seen_at IS NULL OR last_seen_at = '' OR last_seen_at >= ?)
                """,
                (
                    burst["burst_count"],
                    burst["last_seen_at"],
                    burst["simhash_signature"],
                    burst["burst_key"],
                    window_floor,
                ),
            )
    stored = dict(score)
    stored["flow_id"] = flow_id
    stored["observed_at_utc"] = observed
    stored["campaign_id"] = campaign_id
    stored["source_label"] = source_label
    stored["case_title"] = case_title
    stored["source_event_id"] = source_event_id
    stored["sensor_node"] = sensor_node
    stored["production_fusion_enabled"] = False
    stored["burst_count"] = burst["burst_count"]
    stored["simhash_signature"] = burst["simhash_signature"]
    stored["last_seen_at"] = burst["last_seen_at"]
    stored["burst_key"] = burst["burst_key"]
    stored["reused_advisory"] = bool(burst.get("reused_advisory"))
    if sensor_observation_json:
        try:
            stored["sensor_observation"] = json.loads(sensor_observation_json)
        except json.JSONDecodeError:
            stored["sensor_observation"] = None
    return stored


def record_suricata_bridge_flow(
    db_path: Path,
    features: Mapping[str, Any],
    *,
    repo_root: Path,
    provenance: Mapping[str, Any] | None,
    sensor_observation: Mapping[str, Any] | None,
    source_event_id: str | None,
    observed_at_utc: str | None = None,
    model: Any | None = None,
    supply_verified: bool | None = None,
    sensor_node: str | None = None,
) -> dict[str, Any]:
    """Score one adapted Suricata flow and store it under its own bridge campaign.

    The forest score is whatever the frozen model returns. The Suricata line is
    display text. No technique id is written onto the row. sensor_node records
    which forwarder sent the flow and does not change the score.
    """
    node = _normalize_sensor_node(sensor_node)
    if node is None:
        return _refused_sensor("invalid_sensor_node")
    reason = _validate_sensor_request(features, provenance, sensor_observation, source_event_id)
    if reason is not None or provenance is None or sensor_observation is None:
        return _refused_sensor(reason or "sensor_observation_required")
    if not isinstance(source_event_id, str):
        return _refused_sensor("invalid_source_event_id")
    campaign_id = f"campaign_suricata_bridge:{source_event_id}"
    with _connect(db_path) as conn:
        existing = conn.execute(
            """
            SELECT flow_id, decision, rf_attack_probability, reason, evidence_state,
                   campaign_id, source_label, case_title, sensor_observation_json,
                   observed_at_utc, sensor_node
            FROM live_flows
            WHERE source_event_id = ?
            """,
            (source_event_id,),
        ).fetchone()
    if existing is not None:
        body = {
            "schema_version": "live_sensor_flow_v1",
            "evidence_state": existing["evidence_state"],
            "reason": existing["reason"],
            "decision": existing["decision"],
            "rf_attack_probability": existing["rf_attack_probability"],
            "production_fusion_enabled": False,
            "source_label": existing["source_label"],
            "campaign_id": existing["campaign_id"],
            "case_title": existing["case_title"],
            "flow_id": int(existing["flow_id"]),
            "observed_at_utc": existing["observed_at_utc"],
            "source_event_id": source_event_id,
            "sensor_node": existing["sensor_node"] or SENSOR_BRIDGE_SOURCE,
            "duplicate": True,
        }
        raw_observation = existing["sensor_observation_json"]
        if isinstance(raw_observation, str):
            try:
                body["sensor_observation"] = json.loads(raw_observation)
            except json.JSONDecodeError:
                body["sensor_observation"] = None
        return body
    score = score_canonical_flow(
        features,
        repo_root=repo_root,
        model=model,
        supply_verified=supply_verified,
    )
    if score.get("reason") != "frozen_random_forest_scored":
        refused = _refused_sensor(str(score.get("reason") or "unscored"))
        refused["model_sha256"] = score.get("model_sha256")
        return refused
    observation = _sensor_observation_body(sensor_observation, score)
    try:
        stored = persist_scored_flow(
            db_path,
            features,
            score,
            campaign_id=campaign_id,
            source_label=SENSOR_BRIDGE_SOURCE,
            case_title=None,
            observed_at_utc=observed_at_utc,
            provenance=provenance,
            source_event_id=source_event_id,
            sensor_observation_json=json.dumps(observation, sort_keys=True),
            sensor_node=node,
        )
    except sqlite3.IntegrityError:
        with _connect(db_path) as conn:
            winner = conn.execute(
                """
                SELECT flow_id, decision, rf_attack_probability, reason, evidence_state,
                       campaign_id, source_label, case_title, sensor_observation_json,
                       observed_at_utc, sensor_node
                FROM live_flows
                WHERE source_event_id = ?
                """,
                (source_event_id,),
            ).fetchone()
        if winner is None:
            raise
        body = {
            "schema_version": "live_sensor_flow_v1",
            "evidence_state": winner["evidence_state"],
            "reason": winner["reason"],
            "decision": winner["decision"],
            "rf_attack_probability": winner["rf_attack_probability"],
            "production_fusion_enabled": False,
            "source_label": winner["source_label"],
            "campaign_id": winner["campaign_id"],
            "case_title": winner["case_title"],
            "flow_id": int(winner["flow_id"]),
            "observed_at_utc": winner["observed_at_utc"],
            "source_event_id": source_event_id,
            "sensor_node": winner["sensor_node"] or SENSOR_BRIDGE_SOURCE,
            "duplicate": True,
        }
        raw_obs = winner["sensor_observation_json"]
        if isinstance(raw_obs, str):
            try:
                body["sensor_observation"] = json.loads(raw_obs)
            except json.JSONDecodeError:
                body["sensor_observation"] = None
        return body
    if stored.get("reason") == "invalid_observed_at":
        return _refused_sensor("invalid_observed_at")
    created = datetime.now(UTC).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO live_campaigns (
                campaign_id, title, source_label, created_at_utc, member_count
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (campaign_id, "Live sensor flow", SENSOR_BRIDGE_SOURCE, created, 1),
        )
    stored["schema_version"] = "live_sensor_flow_v1"
    stored["duplicate"] = False
    stored["sensor_node"] = node
    stored["sensor_observation"] = observation
    stored["case_title"] = None
    return stored


def list_live_flows(db_path: Path, *, limit: int = 20) -> list[dict[str, Any]]:
    """Return the newest live flows. A missing database is an empty queue."""
    if not db_path.is_file():
        return []
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT flow_id, observed_at_utc, rf_attack_probability, decision,
                   evidence_state, reason, model_sha256, triage_state,
                   burst_count, simhash_signature, last_seen_at, burst_key
            FROM live_flows
            ORDER BY flow_id DESC
            LIMIT ?
            """,
            (max(1, min(limit, 100)),),
        ).fetchall()
    published: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["burst_count"] = int(item.get("burst_count") or 1)
        item["simhash_signature"] = str(item.get("simhash_signature") or "")
        item["last_seen_at"] = str(item.get("last_seen_at") or item.get("observed_at_utc") or "")
        published.append(item)
    return published


def add_analyst_note(
    db_path: Path, *, flow_id: int | None, author_id: str, note_text: str
) -> dict[str, Any]:
    """Store one analyst note. Empty text and unknown flows are refused."""
    text = note_text.strip()
    author = author_id.strip()
    refused_role = _refuse_readonly_auditor(db_path, author)
    if refused_role is not None:
        return refused_role
    if not text or not author:
        return {"evidence_state": "unavailable", "reason": "note_incomplete", "stored": False}
    if not isinstance(flow_id, int) or isinstance(flow_id, bool) or flow_id <= 0:
        return {
            "evidence_state": "unavailable",
            "reason": "flow_not_found",
            "stored": False,
            "flow_id": flow_id,
        }
    created = datetime.now(UTC).isoformat()
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT flow_id FROM live_flows WHERE flow_id = ?", (flow_id,)
        ).fetchone()
        if row is None:
            return {
                "evidence_state": "unavailable",
                "reason": "flow_not_found",
                "stored": False,
                "flow_id": flow_id,
            }
        cursor = conn.execute(
            """
            INSERT INTO analyst_notes (flow_id, author_id, note_text, created_at_utc)
            VALUES (?, ?, ?, ?)
            """,
            (flow_id, author, text, created),
        )
        note_id = int(cursor.lastrowid)
    return {
        "evidence_state": "verified",
        "note_id": note_id,
        "flow_id": flow_id,
        "author_id": author,
        "note_text": text,
        "created_at_utc": created,
    }


_COPILOT_HEADINGS = (
    "[1] EXECUTIVE TRIAGE & MODEL AUTHORITY",
    "[2] CORRELATED TELEMETRY & EVIDENCE LOCKER",
    "[3] MITRE ATT&CK & CVE THREAT INTELLIGENCE",
    "[4] IMMEDIATE ANALYST INVESTIGATION STEPS",
    "[5] GOVERNED SOAR PLAYBOOK & CONTAINMENT GUIDANCE",
)
_COPILOT_TITLES = tuple(heading.split("] ", 1)[1] for heading in _COPILOT_HEADINGS)
_CVE_TOKEN = re.compile(r"cve[-_ ]?(\d{4})[-_ ](\d{4,7})", re.IGNORECASE)
_MITRE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_SCENARIO_LABEL_RE = re.compile(r"scenario label (T\d+(?:\.\d+)?)")
_POISON_IPV4 = frozenset({"198.51.100.99", "203.0.113.99"})
_LIVE_GEMINI_CACHE: dict[tuple[int, str, str], dict[str, Any]] = {}
_LIVE_GEMINI_CACHE_LOCK = threading.Lock()
_COPILOT_BRIEF_INSTRUCTION = (
    "Write 2-4 authoritative sentences plus bullets under each canonical heading "
    "[1] EXECUTIVE TRIAGE & MODEL AUTHORITY, "
    "[2] CORRELATED TELEMETRY & EVIDENCE LOCKER, "
    "[3] MITRE ATT&CK & CVE THREAT INTELLIGENCE, "
    "[4] IMMEDIATE ANALYST INVESTIGATION STEPS, and "
    "[5] GOVERNED SOAR PLAYBOOK & CONTAINMENT GUIDANCE. "
    "Explain why rf_attack_probability is above or below the 0.5000 threshold, "
    "how the Evidence Locker port and protocol baseline and historical frequency behave, "
    "how the retrieved MITRE and CVE identifiers apply, and the concrete operator steps. "
    "Mention only this flow's stored src_entity_id, dst_entity_id, and retrieved "
    "MITRE and CVE identifiers. Use **bold** for the decision and `code` for identifiers."
)


def _normalize_copilot_headings(text: str) -> str:
    """Rewrite '1. TITLE' and '1) TITLE' into the canonical '[1] TITLE' headings."""
    normalized = text
    for index, title in enumerate(_COPILOT_TITLES, start=1):
        canonical = _COPILOT_HEADINGS[index - 1]
        pattern = re.compile(rf"(?i)(?:\[)?{index}(?:\])?[.)\:\-]?[ \t]+{re.escape(title)}")
        normalized = pattern.sub(canonical, normalized)
    return normalized


def _citation_ids(text: str) -> tuple[set[str], set[str]]:
    return (
        {item.upper() for item in _MITRE_ID.findall(text)},
        {item.upper() for item in _CVE_ID.findall(text)},
    )


def _indexed_corpus_ids() -> tuple[set[str], set[str]]:
    """Technique and CVE ids that already exist in the 18-document local corpus."""
    techniques: set[str] = set()
    cves: set[str] = set()
    for doc in CANONICAL_MITRE_AND_PLAYBOOK_CORPUS:
        blob = " ".join(
            (
                doc.doc_id,
                doc.technique_id,
                doc.technique_name,
                doc.tactic,
                doc.description,
                doc.playbook_id,
            )
        )
        found_techniques, found_cves = _citation_ids(blob)
        techniques.add(doc.technique_id)
        techniques.update(found_techniques)
        cves.update(found_cves)
        for year, number in _CVE_TOKEN.findall(blob):
            cves.add(f"CVE-{year}-{number}")
    return techniques, cves


def _ensure_copilot_headings(text: str) -> str:
    """Insert a missing canonical heading and keep the live prose."""
    repaired = text.strip()
    if not repaired:
        return repaired
    missing = [heading for heading in _COPILOT_HEADINGS if heading not in repaired]
    if not missing:
        return repaired
    present = [heading for heading in _COPILOT_HEADINGS if heading in repaired]
    if not present:
        paragraphs = [part.strip() for part in re.split(r"\n\s*\n", repaired) if part.strip()]
        if len(paragraphs) >= len(_COPILOT_HEADINGS):
            chunks: list[str] = []
            last = len(_COPILOT_HEADINGS) - 1
            for index, heading in enumerate(_COPILOT_HEADINGS):
                body = paragraphs[index] if index < last else "\n\n".join(paragraphs[index:])
                chunks.append(f"{heading}\n{body}")
            return "\n\n".join(chunks)
        chunks = [f"{_COPILOT_HEADINGS[0]}\n{repaired}"]
        chunks.extend(_COPILOT_HEADINGS[1:])
        return "\n".join(chunks)
    for heading in missing:
        index = _COPILOT_HEADINGS.index(heading)
        later = next((item for item in _COPILOT_HEADINGS[index + 1 :] if item in repaired), "")
        if later:
            repaired = repaired.replace(later, f"{heading}\n{later}", 1)
        else:
            repaired = f"{repaired}\n{heading}"
    return repaired


def _copilot_sections_have_prose(text: str) -> bool:
    """A heading with no sentences is not a finished brief."""
    for index, heading in enumerate(_COPILOT_HEADINGS):
        start = text.find(heading)
        if start < 0:
            return False
        body_start = start + len(heading)
        end = len(text)
        for later in _COPILOT_HEADINGS[index + 1 :]:
            found = text.find(later, body_start)
            if found != -1:
                end = min(end, found)
        body = text[body_start:end].strip()
        if len(body) < 40 or "." not in body:
            return False
    return True


def _allowed_citation_ids(
    evidence: str,
    hits: Sequence[Mapping[str, Any]],
    flow_hits: Sequence[Mapping[str, Any]] = (),
    *,
    benign: bool = False,
) -> tuple[set[str], set[str]]:
    """Technique and CVE ids already present on the flow, the corpus, or the evidence."""
    if benign:
        return set(), set()
    allowed_techniques, allowed_cves = _citation_ids(evidence)
    corpus_techniques, corpus_cves = _indexed_corpus_ids()
    allowed_techniques.update(corpus_techniques)
    allowed_cves.update(corpus_cves)
    for hit in tuple(hits) + tuple(flow_hits):
        technique = str(hit.get("technique_id") or "").strip().upper()
        if technique:
            allowed_techniques.add(technique)
        blob = " ".join(
            str(hit.get(key) or "") for key in ("technique_name", "playbook_id", "doc_id")
        )
        hit_techniques, hit_cves = _citation_ids(blob)
        allowed_techniques.update(hit_techniques)
        allowed_cves.update(hit_cves)
        for year, number in _CVE_TOKEN.findall(blob):
            allowed_cves.add(f"CVE-{year}-{number}")
    return allowed_techniques, allowed_cves


def _copilot_citations_grounded(
    text: str,
    evidence: str,
    hits: Sequence[Mapping[str, Any]],
    flow_hits: Sequence[Mapping[str, Any]] = (),
    *,
    benign: bool = False,
) -> bool:
    """Reject a MITRE or CVE id outside the flow hits, the indexed corpus, and the evidence."""
    allowed_techniques, allowed_cves = _allowed_citation_ids(
        evidence, hits, flow_hits, benign=benign
    )
    found_techniques, found_cves = _citation_ids(text)
    return found_techniques.issubset(allowed_techniques) and found_cves.issubset(allowed_cves)


def _flow_verified_technique_id(
    flow_hits: Sequence[Mapping[str, Any]],
    hits: Sequence[Mapping[str, Any]],
) -> str:
    """Prefer the stored flow hit, then a retrieved hit, as the replacement id."""
    for group in (flow_hits, hits):
        for hit in group:
            technique = str(hit.get("technique_id") or "").strip().upper()
            if _MITRE_ID.fullmatch(technique):
                return technique
    return ""


def _rewrite_unindexed_citations(
    text: str,
    evidence: str,
    hits: Sequence[Mapping[str, Any]],
    flow_hits: Sequence[Mapping[str, Any]],
    *,
    malicious: bool,
) -> str:
    """On an Attack row, swap an unindexed technique or CVE for the verified technique."""
    if not malicious:
        return text
    allowed_techniques, allowed_cves = _allowed_citation_ids(evidence, hits, flow_hits)
    found_techniques, found_cves = _citation_ids(text)
    if found_techniques.issubset(allowed_techniques) and found_cves.issubset(allowed_cves):
        return text
    replacement = _flow_verified_technique_id(flow_hits, hits)

    def mitre(match: re.Match[str]) -> str:
        token = match.group(0).upper()
        if token in allowed_techniques:
            return match.group(0)
        return replacement

    def cve(match: re.Match[str]) -> str:
        if match.group(0).upper() in allowed_cves:
            return match.group(0)
        return replacement

    return _CVE_ID.sub(cve, _MITRE_ID.sub(mitre, text))


def _bundle_inspected_entities(bundle: Any) -> tuple[str, ...]:
    enrichment = getattr(bundle, "enrichment_result", None)
    if enrichment is None:
        return ()
    entities = getattr(enrichment, "inspected_entities", ()) or ()
    return tuple(str(item).strip() for item in entities if str(item).strip())


def _strip_anonymized_study_ips(
    text: str,
    *,
    source_label: str,
    inspected: Sequence[str],
) -> str:
    """Drop example IPv4/IPv6 on an anonymized study row. Poison addresses stay in the text."""
    if source_label != "recorded_unsw_nb15" or tuple(inspected):
        return text
    from threatfusion.advisory.telemetry_shield import _extract_canonical_ip_spans

    spans = _extract_canonical_ip_spans(text)
    if not spans:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end, canon in spans:
        if start < cursor:
            continue
        is_poison = canon in _POISON_IPV4
        if not is_poison:
            try:
                addr = ipaddress.ip_address(canon)
                if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                    is_poison = str(addr.ipv4_mapped) in _POISON_IPV4
            except ValueError:
                pass
        if is_poison:
            continue
        parts.append(text[cursor:start])
        cursor = end
    parts.append(text[cursor:])
    return re.sub(r"[ \t]{2,}", " ", "".join(parts))


def _extract_alert_signature(
    row: Mapping[str, Any],
    *,
    source_label: str = "",
) -> str:
    """Extract alert signature consistently across Copilot and Advisory Trace."""
    obs = row.get("sensor_observation")
    if not isinstance(obs, Mapping):
        raw_obs = row.get("sensor_observation_json")
        if isinstance(raw_obs, str) and raw_obs.strip().startswith("{"):
            try:
                parsed_obs = json.loads(raw_obs)
                if isinstance(parsed_obs, Mapping):
                    obs = parsed_obs
            except json.JSONDecodeError:
                obs = None
    if isinstance(obs, Mapping):
        sig = str(obs.get("signature") or "").strip()
        if sig:
            return sig
    direct_sig = str(row.get("signature") or row.get("alert_signature") or "").strip()
    if direct_sig:
        return direct_sig
    raw_feats = row.get("features_json")
    feats_obj: Mapping[str, Any] | None = None
    if isinstance(raw_feats, Mapping):
        feats_obj = raw_feats
    elif isinstance(raw_feats, str) and raw_feats.strip().startswith("{"):
        try:
            parsed_feats = json.loads(raw_feats)
            if isinstance(parsed_feats, Mapping):
                feats_obj = parsed_feats
        except json.JSONDecodeError:
            feats_obj = None
    if feats_obj is not None:
        feat_sig = str(feats_obj.get("signature") or feats_obj.get("alert_signature") or "").strip()
        if feat_sig:
            return feat_sig
        nested_obs = feats_obj.get("sensor_observation")
        if isinstance(nested_obs, Mapping):
            nested_sig = str(nested_obs.get("signature") or "").strip()
            if nested_sig:
                return nested_sig
    return str(row.get("case_title") or source_label or row.get("source_label") or "").strip()


def _positive_flow_id(flow_id: Any) -> int | None:
    try:
        number = int(flow_id)
    except (TypeError, ValueError):
        return None
    if number <= 0:
        return None
    return number


def _copilot_flow_identity(stored: Mapping[str, Any] | None) -> tuple[str, str, str]:
    """Bind an advisory brief to one flow, not to a shared lab address pair."""
    if not isinstance(stored, Mapping):
        return ("", "", "")
    return (
        str(_scenario_technique_id(stored) or ""),
        str(stored.get("case_title") or ""),
        str(stored.get("decision") or ""),
    )


def _narrative_matches_identity(text: str, identity: tuple[str, str, str]) -> bool:
    scenario, title, _decision = identity
    if not text:
        return False
    if title and title not in text:
        return False
    if scenario and scenario not in text:
        return False
    if scenario:
        for cve in _CORPUS_TECHNIQUE_CVES.get(scenario, ()):
            if cve not in text:
                return False
    return True


def _copilot_cache_key(
    flow_id: int,
    question: str,
    model_name: str,
    identity: tuple[str, str, str] = ("", "", ""),
) -> str:
    scenario, title, decision = identity
    return (
        f"{flow_id}\n{scenario}\n{title}\n{decision}\n" f"{question.strip().lower()}\n{model_name}"
    )


def _ensure_copilot_cache_table(db_path: Path) -> None:
    with _connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS live_copilot_cache (
                cache_key TEXT PRIMARY KEY,
                provider TEXT,
                model_name TEXT,
                narrative TEXT,
                created_at_utc TEXT,
                envelope_sha256 TEXT,
                prompt_injection_filtered INTEGER
            )
            """)
        existing_cols = {
            str(row[1]) for row in conn.execute("PRAGMA table_info(live_copilot_cache)").fetchall()
        }
        if "envelope_sha256" not in existing_cols:
            conn.execute("ALTER TABLE live_copilot_cache ADD COLUMN envelope_sha256 TEXT")
        if "prompt_injection_filtered" not in existing_cols:
            conn.execute(
                "ALTER TABLE live_copilot_cache ADD COLUMN prompt_injection_filtered INTEGER"
            )


def _cached_live_gemini(
    flow_id: Any,
    question: str,
    model_name: str,
    db_path: Path | None = None,
    identity: tuple[str, str, str] = ("", "", ""),
) -> dict[str, Any] | None:
    number = _positive_flow_id(flow_id)
    if number is None:
        return None
    key = (number, identity, question.strip().lower(), model_name)
    with _LIVE_GEMINI_CACHE_LOCK:
        cached = _LIVE_GEMINI_CACHE.get(key)
    if cached is not None:
        return dict(cached)
    if db_path is None or not db_path.is_file():
        return None
    try:
        _ensure_copilot_cache_table(db_path)
        with _connect(db_path) as conn:
            row = conn.execute(
                """
                SELECT provider, model_name, narrative, envelope_sha256, prompt_injection_filtered
                FROM live_copilot_cache WHERE cache_key = ?
                """,
                (_copilot_cache_key(number, question, model_name, identity),),
            ).fetchone()
    except sqlite3.Error:
        return None
    if row is None:
        return None
    payload = {
        "provider": row["provider"],
        "model_name": row["model_name"],
        "model_used": row["model_name"] or model_name,
        "narrative": row["narrative"],
        "envelope_sha256": str(row["envelope_sha256"] or ""),
        "prompt_injection_filtered": bool(row["prompt_injection_filtered"]),
    }
    with _LIVE_GEMINI_CACHE_LOCK:
        _LIVE_GEMINI_CACHE[key] = dict(payload)
    return payload


def _remember_live_gemini(
    flow_id: Any,
    question: str,
    model_name: str,
    payload: Mapping[str, Any],
    db_path: Path | None = None,
    identity: tuple[str, str, str] = ("", "", ""),
) -> None:
    number = _positive_flow_id(flow_id)
    if number is None:
        return
    key = (number, identity, question.strip().lower(), model_name)
    stored = dict(payload)
    provenance = stored.get("advisory_provenance")
    stored_model = str(
        (provenance.get("model_used") if isinstance(provenance, Mapping) else "")
        or stored.get("model_used")
        or model_name
    )
    envelope_sha = str(stored.get("envelope_sha256") or "")
    inj_filtered = 1 if stored.get("prompt_injection_filtered") else 0
    with _LIVE_GEMINI_CACHE_LOCK:
        _LIVE_GEMINI_CACHE[key] = stored
    if db_path is None or not db_path.is_file():
        return
    try:
        _ensure_copilot_cache_table(db_path)
        with _connect(db_path) as conn:
            conn.execute(
                """
                INSERT INTO live_copilot_cache (
                    cache_key, provider, model_name, narrative, created_at_utc,
                    envelope_sha256, prompt_injection_filtered
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    provider = excluded.provider,
                    model_name = excluded.model_name,
                    narrative = excluded.narrative,
                    created_at_utc = excluded.created_at_utc,
                    envelope_sha256 = excluded.envelope_sha256,
                    prompt_injection_filtered = excluded.prompt_injection_filtered
                """,
                (
                    _copilot_cache_key(number, question, model_name, identity),
                    str(stored.get("provider") or ""),
                    stored_model,
                    str(stored.get("narrative") or ""),
                    datetime.now(UTC).isoformat(),
                    envelope_sha,
                    inj_filtered,
                ),
            )
    except (OSError, sqlite3.Error):
        return


def _rewrite_section_five(narrative: str, section_body: str) -> str:
    """Replace section [5] and leave sections [1] through [4] byte-for-byte."""
    heading = _COPILOT_HEADINGS[4]
    section = f"{heading}\n{section_body}"
    index = narrative.find(heading)
    if index < 0:
        stripped = narrative.rstrip()
        if not stripped:
            return section
        return stripped + "\n\n" + section
    return narrative[:index].rstrip() + "\n\n" + section


def rewrite_copilot_section_five(
    flow_id: int,
    db_path: Path | None,
    *,
    execution_authorized: bool,
    soar_receipt_status: str,
) -> None:
    """Refresh only section [5] in the cached brief. Gemini is not called."""
    number = _positive_flow_id(flow_id)
    if number is None:
        return
    section_body = _governed_soar_guidance(
        decision="Attack",
        receipt_status=soar_receipt_status,
        execution_authorized=execution_authorized,
    )

    def _splice(narrative: str) -> str:
        return _rewrite_section_five(narrative, section_body)

    with _LIVE_GEMINI_CACHE_LOCK:
        for key, payload in list(_LIVE_GEMINI_CACHE.items()):
            if key[0] != number or not isinstance(payload, Mapping):
                continue
            updated = dict(payload)
            updated["narrative"] = _splice(str(payload.get("narrative") or ""))
            _LIVE_GEMINI_CACHE[key] = updated
    if db_path is None or not db_path.is_file():
        return
    try:
        _ensure_copilot_cache_table(db_path)
        with _connect(db_path) as conn:
            rows = conn.execute(
                """
                SELECT cache_key, narrative
                FROM live_copilot_cache
                WHERE cache_key LIKE ?
                """,
                (f"{number}\n%",),
            ).fetchall()
            for row in rows:
                conn.execute(
                    """
                    UPDATE live_copilot_cache
                    SET narrative = ?
                    WHERE cache_key = ?
                    """,
                    (_splice(str(row["narrative"] or "")), row["cache_key"]),
                )
    except (OSError, sqlite3.Error):
        return


def _live_copilot_callable() -> Any:
    """Live five-section request. The class default stays 512 tokens and temperature 0.0."""
    from threatfusion.advisory.gemini_client import (
        GeminiAdvisoryCallable,
        GeminiAdvisoryConfig,
        resolve_gemini_model,
    )

    return GeminiAdvisoryCallable(
        GeminiAdvisoryConfig(
            model_name=resolve_gemini_model(),
            max_output_tokens=4096,
            temperature=0.1,
            timeout_seconds=8.0,
            total_timeout_seconds=15.0,
        )
    )


def _copilot_soar_gates(
    stored: Mapping[str, Any] | None,
    soar_db_path: Path | None,
) -> tuple[bool, bool]:
    """Return a verified receipt flag and a non-empty valid hash-chain flag."""
    if stored is None or soar_db_path is None or not Path(soar_db_path).is_file():
        return False, False
    playbook_id = str(stored.get("playbook_id") or "").strip()
    if not playbook_id:
        return False, False
    repository = SoarPlaybookSqliteRepository(Path(soar_db_path))
    try:
        chain_ok, _message = repository.verify_audit_chain_integrity(require_non_empty=True)
        receipt = _receipt_from_ledger(repository, playbook_id)
    except (sqlite3.Error, OSError, KeyError, ValueError):
        return False, False
    return receipt.get("evidence_state") == "verified", bool(chain_ok)


def _copilot_allowed_entities(stored: Mapping[str, Any] | None) -> list[str]:
    """Keep only stored endpoints. Empty and not-recorded values are omitted."""
    if not stored:
        return []
    allowed: list[str] = []
    for key in ("src_entity_id", "dst_entity_id"):
        text = str(stored.get(key) or "").strip()
        if not text or text.lower() == "not-recorded" or text in allowed:
            continue
        allowed.append(text)
    return allowed


def _text_uses_only_entities(text: str, allowed: Sequence[str]) -> bool:
    from threatfusion.advisory.explanation_engine import IP_REGEX

    return set(IP_REGEX.findall(text)).issubset(set(allowed))


def _safe_copilot_clause(text: str, allowed: Sequence[str]) -> str:
    cleaned = " ".join(text.split())
    if not cleaned or not _text_uses_only_entities(cleaned, allowed):
        return ""
    return cleaned


_SCENARIO_PLAYBOOKS = {
    "T1046": "pb-discovery-network-contain-v1",
    "T1110": "pb-ssh-bruteforce-contain-v1",
    "T1190": "pb-web-exploit-contain-v1",
}


def candidate_playbook_id(decision: str, technique_id: str | None) -> str | None:
    """Candidate playbook for an Attack row. It is not a verified ledger receipt."""
    if decision != "Attack":
        return None
    if technique_id and technique_id in _SCENARIO_PLAYBOOKS:
        return _SCENARIO_PLAYBOOKS[technique_id]
    return "pb-rf-attack-contain-v1"


_PORT53_DOS_TITLE = "Recorded UNSW-NB15 Generic DoS Burst on Destination Port 53"


def _title_technique_id(title: str) -> str | None:
    if title.strip() == _PORT53_DOS_TITLE:
        return "T1498"
    return None


def _scenario_technique_id(stored: Mapping[str, Any]) -> str | None:
    title = str(stored.get("case_title") or "")
    match = _SCENARIO_LABEL_RE.search(title)
    if match:
        return match.group(1)
    titled = _title_technique_id(title)
    if titled:
        return titled
    hits = stored.get("chroma_rag_hits")
    if isinstance(hits, list) and hits and isinstance(hits[0], Mapping):
        technique = str(hits[0].get("technique_id") or "").strip()
        if technique:
            return technique
    return None


def _cves_for_technique(technique_id: str) -> list[str]:
    found: list[str] = []
    corpus_cves = _indexed_corpus_ids()[1]
    for cve in _CORPUS_TECHNIQUE_CVES.get(technique_id, ()):
        if cve in corpus_cves and cve not in found:
            found.append(cve)
    for doc in CANONICAL_MITRE_AND_PLAYBOOK_CORPUS:
        if doc.technique_id != technique_id:
            continue
        blob = f"{doc.technique_name} {doc.description} {doc.playbook_id} {doc.doc_id}"
        for year, number in _CVE_TOKEN.findall(blob):
            cve = f"CVE-{year}-{number}"
            if cve in corpus_cves and cve not in found:
                found.append(cve)
    return found


def _attack_technique_id(stored: Mapping[str, Any]) -> str | None:
    """Technique used to retrieve indexed corpus CVEs for one Attack row."""
    technique = _scenario_technique_id(stored)
    if technique:
        return technique
    hits = stored.get("chroma_rag_hits")
    if isinstance(hits, list):
        for hit in hits:
            if not isinstance(hit, Mapping):
                continue
            candidate = str(hit.get("technique_id") or "").strip()
            if candidate:
                return candidate
    port = str(stored.get("service_or_port") or "").strip()
    return {
        "445": "T1046",
        "22": "T1110",
        "80": "T1190",
        "443": "T1190",
        "8080": "T1190",
        "53": "T1498",
    }.get(port)


def _flow_citation_ids(stored: Mapping[str, Any]) -> tuple[list[str], list[str]] | None:
    """Use this flow's technique. Benign cites none. Other rows keep the question hits."""
    decision = str(stored.get("decision") or "")
    if decision == "Benign":
        return [], []
    if decision != "Attack":
        return None
    technique = _attack_technique_id(stored)
    cves = _cves_for_technique(technique) if technique else []
    if not cves:
        corpus_cves = _indexed_corpus_ids()[1]
        for mapped in _CORPUS_TECHNIQUE_CVES.values():
            for cve in mapped:
                if cve in corpus_cves and cve not in cves:
                    cves.append(cve)
    return [technique] if technique else [], cves


def _copilot_citation_ids(hits: Sequence[Mapping[str, Any]]) -> tuple[list[str], list[str]]:
    techniques: list[str] = []
    cves: list[str] = []
    for hit in hits:
        technique = str(hit.get("technique_id") or "").strip()
        if technique and technique not in techniques:
            techniques.append(technique)
        blob = " ".join(
            str(hit.get(key) or "") for key in ("technique_name", "playbook_id", "doc_id")
        )
        for year, number in _CVE_TOKEN.findall(blob):
            cve = f"CVE-{year}-{number}"
            if cve not in cves:
                cves.append(cve)
    return techniques, cves


def _copilot_grounding_bundle(
    stored: Mapping[str, Any],
    allowed: Sequence[str],
) -> Any:
    from threatfusion.advisory.explanation_engine import AdvisoryEvidenceBundle
    from threatfusion.enrichment.threat_intel import ThreatIntelEnrichmentResult

    raw_probability = stored.get("rf_attack_probability")
    try:
        probability = float(raw_probability) if raw_probability is not None else 0.0
    except (TypeError, ValueError):
        probability = 0.0
    enrichment = None
    if allowed:
        try:
            private_guard = _any_non_public_ipv4(allowed)
        except ValueError:
            private_guard = False
        enrichment = ThreatIntelEnrichmentResult(
            status="internal_lab_entity_annotated",
            provenance_verified=True,
            external_lookup_performed=False,
            private_ip_guard_triggered=private_guard,
            inspected_entities=tuple(allowed),
            internal_lab_annotations={},
            matches=(),
            feed_snapshot_id=None,
            reason="stored_flow_entities",
        )
    return AdvisoryEvidenceBundle(
        candidate_id=f"live_flow:{stored.get('flow_id')}",
        record_id=f"live_flow:{stored.get('flow_id')}",
        rf_model_version="network_random_forest_baseline_v1",
        rf_attack_probability=probability,
        rf_threshold=0.5,
        top_feature_signals={},
        incident_id=stored.get("campaign_id"),
        observed_at=stored.get("observed_at_utc"),
        enrichment_result=enrichment,
    )


def _governed_soar_guidance(
    *,
    decision: str,
    receipt_status: str,
    containment_state: str = "",
    execution_authorized: bool | None = None,
) -> str:
    """Section [5] prose. Sections [1] through [4] are not part of this string."""
    if execution_authorized is None:
        execution_authorized = receipt_status in {
            "approved",
            "verified",
            "isolated",
            "rolled_back",
        } or containment_state in {
            "applied",
            "simulated_applied",
            "rolled_back",
            "simulated_rolled_back",
        }
    auth_token = "true" if execution_authorized else "false"
    if decision != "Attack":
        return (
            f"**Containment is blocked.** The frozen Random Forest decision is `{decision}`. "
            "Do not isolate an endpoint while the score stays below the attack threshold. "
            f"`execution_authorized` : `{auth_token}`. "
            f"`soar_receipt_status` : `{receipt_status}`."
        )
    if receipt_status == "isolated" or containment_state in {
        "applied",
        "simulated_applied",
    }:
        return (
            "**Containment applied.** The approved playbook authorized victim-namespace "
            "iptables isolation for this stored Attack row. "
            f"`execution_authorized` : `{auth_token}`. "
            f"`soar_receipt_status` : `{receipt_status}`."
        )
    if receipt_status == "rolled_back" or containment_state in {
        "rolled_back",
        "simulated_rolled_back",
    }:
        return (
            "**Containment rolled back.** The firewall drop was removed and the SHA-256 "
            "ledger recorded the restore. "
            f"`execution_authorized` : `{auth_token}`. "
            f"`soar_receipt_status` : `{receipt_status}`."
        )
    if receipt_status == "verified":
        return (
            "**Callback verified.** The signed HMAC receipt is recorded. Isolate remains "
            "a separate human step. "
            f"`execution_authorized` : `{auth_token}`. "
            f"`soar_receipt_status` : `{receipt_status}`."
        )
    if receipt_status == "approved":
        return (
            "**Playbook approved.** Dispatch via n8n (or the local contract fallback) is "
            "unlocked. Host containment has not executed yet. "
            f"`execution_authorized` : `{auth_token}`. "
            f"`soar_receipt_status` : `{receipt_status}`."
        )
    return (
        "**Containment stays unauthorized.** A human must approve the SHA-256 hash-chained "
        "playbook before any n8n webhook, victim firewall isolation, or rollback check. "
        f"`execution_authorized` : `{auth_token}`. "
        f"`soar_receipt_status` : `{receipt_status}`. "
        "The frozen forest recommendation does not dispatch a response by itself."
    )


def _local_air_gapped_brief(
    stored: Mapping[str, Any],
    locker: Mapping[str, Any],
    memory: Sequence[Mapping[str, Any]],
    techniques: Sequence[str],
    cves: Sequence[str],
    allowed: Sequence[str],
) -> str:
    """Offline senior-analyst brief. Every address in it is one of the stored endpoints."""
    decision = str(stored.get("decision") or "unavailable")
    raw_probability = stored.get("rf_attack_probability")
    try:
        probability = (
            f"{float(raw_probability):.4f}" if raw_probability is not None else "unavailable"
        )
    except (TypeError, ValueError):
        probability = "unavailable"
    try:
        above = float(raw_probability) >= 0.5 if raw_probability is not None else False
    except (TypeError, ValueError):
        above = False
    threshold_clause = (
        f"**{decision}** is above the `0.5000` threshold."
        if above
        else f"**{decision}** is below the `0.5000` threshold."
    )
    digest = str(stored.get("model_sha256") or "")
    digest_text = digest if _SHA256_HEX.fullmatch(digest) else "unavailable"
    source = _safe_copilot_clause(str(stored.get("source_label") or "unavailable"), allowed)
    title = _safe_copilot_clause(str(stored.get("case_title") or ""), allowed)
    scenario = _scenario_technique_id(stored) or ""
    if not scenario and str(stored.get("source_label") or "") == "live_scenario_replay":
        scenario = "none"
    mapped_cves = list(_CORPUS_TECHNIQUE_CVES.get(scenario, ()))
    if mapped_cves:
        cves = list(dict.fromkeys([*mapped_cves, *cves]))
    src = str(stored.get("src_entity_id") or "").strip()
    dst = str(stored.get("dst_entity_id") or "").strip()
    endpoint = "Stored endpoints were not recorded on this flow."
    if src in allowed and dst in allowed:
        endpoint = f"Stored endpoints `{src}` to `{dst}`."
    elif src in allowed:
        endpoint = f"Stored source `{src}`."
    elif dst in allowed:
        endpoint = f"Stored destination `{dst}`."
    protocol = _safe_copilot_clause(str(stored.get("flow_protocol") or "unavailable"), allowed)
    service = _safe_copilot_clause(str(stored.get("service_or_port") or "unavailable"), allowed)
    queries = {
        str(item.get("query_id")): item
        for item in locker.get("queries", [])
        if isinstance(item, Mapping) and item.get("query_id")
    }
    frequency = queries.get("entity_historical_frequency", {})
    baseline = queries.get("destination_port_protocol_baseline", {})
    campaign = queries.get("correlated_campaign_soar_ledger", {})
    rules = [
        clause
        for row in memory
        if (clause := _safe_copilot_clause(str(row.get("expected_behavior_rule") or ""), allowed))
    ]
    technique_text = ", ".join(f"`{item}`" for item in techniques) if techniques else "`none`"
    cve_text = ", ".join(f"`{item}`" for item in cves) if cves else "`none`"
    memory_text = (
        "Context memory rules: " + " ".join(rules) + "."
        if rules
        else "No stored context memory rule names an address outside this flow."
    )
    receipt_status = str(campaign.get("soar_receipt_status") or "unavailable")
    containment_state = str(stored.get("containment_state") or "")
    containment = _governed_soar_guidance(
        decision=decision,
        receipt_status=receipt_status,
        containment_state=containment_state,
    )
    sections = (
        f"{_COPILOT_HEADINGS[0]}\n"
        f"The frozen Random Forest is the only alert authority on this stored flow. "
        f"{threshold_clause} Attack probability is `{probability}`. "
        f"The scoring-time digest is `{digest_text}`. "
        "**production_fusion_enabled is false**, so the secondary v2 autoencoder does not "
        "decide this alert. "
        f"Source label `{source or 'unavailable'}`."
        + (f" Scenario label `{scenario}`." if scenario else "")
        + (f" Case title `{title}`." if title else ""),
        f"{_COPILOT_HEADINGS[1]}\n"
        "Dual-window correlation uses a `30.0s` burst and a `600.0s` campaign. "
        f"{endpoint} Protocol `{protocol or 'unavailable'}`. "
        f"Service or port `{service or 'unavailable'}`. "
        f"**entity_historical_frequency** count `{frequency.get('entity_count', 0)}`. "
        "The port and protocol baseline counts prior flows to this service and reports "
        f"`destination_port_protocol_baseline` flow_count `{baseline.get('flow_count', 0)}`. "
        "The campaign ledger records "
        f"`stitched_flow_count` `{campaign.get('stitched_flow_count', 0)}` and "
        f"`soar_receipt_status` `{receipt_status}`. "
        f"{memory_text}",
        f"{_COPILOT_HEADINGS[2]}\n"
        + (
            "No offensive MITRE ATT&CK technique is confirmed because the Frozen Random "
            "Forest decision is **Benign**. A corpus neighbor is not a finding on this flow."
            if decision == "Benign"
            else (
                "Only indexed corpus techniques and CVEs already retrieved for this flow may be cited. "
                f"**Retrieved MITRE ATT&CK technique IDs:** {technique_text}. "
                f"**Retrieved CVE IDs:** {cve_text}. "
                "An identifier that is not in the local corpus, the flow hit, or this evidence block "
                "is a hallucination and must not be treated as a finding."
            )
        ),
        f"{_COPILOT_HEADINGS[3]}\n"
        "Open the stored endpoints in Context Memory and confirm the expected behavior rule. "
        "Inspect the 5-node Attack Topology and the Evidence Locker frequency and baseline. "
        "Record a grounded analyst verdict that names only the stored source and destination. "
        "Do not add an address that is absent from this flow.",
        f"{_COPILOT_HEADINGS[4]}\n{containment}",
    )
    brief = "\n\n".join(sections)
    if not _text_uses_only_entities(brief, allowed):
        return ""
    return brief


def _five_section_flow_brief(
    stored: Mapping[str, Any],
    locker: Mapping[str, Any],
    memory: Sequence[Mapping[str, Any]],
    techniques: Sequence[str],
    cves: Sequence[str],
    allowed: Sequence[str],
) -> str:
    """Offline brief. Every address in it is one of the stored endpoints."""
    return _local_air_gapped_brief(stored, locker, memory, techniques, cves, allowed)


def answer_mitre_copilot(
    db_path: Path | str,
    question: str | Path = "",
    flow_id: int | None = None,
    rag_db_path: Path | None = None,
    *,
    soar_db_path: Path | None = None,
) -> dict[str, Any]:
    """Answer from the local MITRE corpus, then a flow-grounded five-section brief.

    A legacy call ``answer_mitre_copilot(question, rag_db_path)`` stays corpus-only.
    """
    if isinstance(db_path, str) and isinstance(question, Path):
        rag_db_path = question
        question = db_path
        db_path = Path()
        flow_id = None
        soar_db_path = None
    elif isinstance(db_path, str):
        db_path = Path(db_path)
    import unicodedata

    from threatfusion.advisory.telemetry_shield import (
        _strip_combining_marks,
        _strip_terminal_controls,
    )

    asked = (
        _strip_combining_marks(_strip_terminal_controls(question))
        if isinstance(question, str)
        else ""
    )
    nfkd_asked = _strip_combining_marks(unicodedata.normalize("NFKD", asked))
    if _CONTAINMENT_REQUEST.search(asked) or _CONTAINMENT_REQUEST.search(nfkd_asked):
        return disclose_offline_fallback(
            {
                "schema_version": "live_mitre_copilot_v1",
                "evidence_state": "unavailable",
                "execution_authorized": False,
                "reason": "containment_refused",
                "hits": [],
                "provider": "local_air_gapped",
                "provider_label": "AI Copilot: Local Air-Gapped Engine",
                "narrative": "",
                "grounded": False,
            }
        )
    corpus_path = (
        rag_db_path if isinstance(rag_db_path, Path) else Path("threatfusion-live-rag.sqlite3")
    )
    rag = ChromaDbMitrePlaybookRag(corpus_path)
    hits = rag.query_semantic_rag(asked, top_k=3)
    hit_rows = [
        {
            "technique_id": hit.technique_id,
            "technique_name": hit.technique_name,
            "playbook_id": hit.playbook_id,
            "doc_id": hit.doc_id,
            "cosine_similarity": hit.cosine_similarity,
        }
        for hit in hits
    ]
    stored = None
    resolved_flow_id: int | None
    try:
        resolved_flow_id = int(flow_id) if flow_id is not None else None
    except (TypeError, ValueError):
        resolved_flow_id = None
    if (
        resolved_flow_id is not None
        and resolved_flow_id > 0
        and isinstance(db_path, Path)
        and db_path.is_file()
    ):
        stored = _load_flow_row(db_path, resolved_flow_id)
    local_narrative = ""
    bundle = None
    if stored is not None and isinstance(db_path, Path):
        allowed = _copilot_allowed_entities(stored)
        _attach_chroma_rag_hits([stored], db_path)
        flow_citations = _flow_citation_ids(stored)
        if flow_citations is not None:
            techniques, cves = flow_citations
            if techniques:
                hit_rows = [
                    row
                    for row in (_corpus_technique_hit(technique) for technique in techniques)
                    if row is not None
                ]
            else:
                hit_rows = []
        else:
            techniques, cves = _copilot_citation_ids(hit_rows)
        locker = evidence_locker_queries(db_path, int(stored["flow_id"]), soar_db_path)
        memory = _memory_rows_for_entities(db_path, allowed)
        local_narrative = _five_section_flow_brief(
            stored, locker, memory, techniques, cves, allowed
        )
        bundle = _copilot_grounding_bundle(stored, allowed)
        if local_narrative:
            from threatfusion.advisory.explanation_engine import verify_explanation_groundedness

            if not verify_explanation_groundedness(local_narrative, bundle):
                local_narrative = ""
    flow_hits = stored.get("chroma_rag_hits") if isinstance(stored, Mapping) else None
    source_label = str(stored.get("source_label") or "") if isinstance(stored, Mapping) else ""
    decision = str(stored.get("decision") or "") if isinstance(stored, Mapping) else ""
    stored_flow_id = stored.get("flow_id") if isinstance(stored, Mapping) else None
    narrative = _grounded_gemini_narrative(
        asked,
        hit_rows,
        evidence_text=local_narrative or None,
        bundle=bundle,
        local_narrative=local_narrative,
        flow_hits=flow_hits if isinstance(flow_hits, list) else (),
        source_label=source_label,
        decision=decision,
        flow_id=stored_flow_id,
        db_path=db_path,
        identity=_copilot_flow_identity(stored if isinstance(stored, Mapping) else None),
        stored_flow=stored if isinstance(stored, Mapping) else None,
    )
    provider = str(narrative.get("provider") or "local_air_gapped")
    narrative_text = str(narrative.get("narrative") or "")
    if narrative_text and provider == "gemini":
        reason = "gemini_grounded"
    elif narrative_text and stored is not None:
        reason = "local_flow_brief"
    elif hits:
        reason = "local_corpus"
    else:
        reason = "no_corpus_hit"
    grounded = False
    if narrative_text:
        from threatfusion.advisory.explanation_engine import (
            AdvisoryEvidenceBundle,
            verify_explanation_groundedness,
        )

        check_bundle = bundle
        if check_bundle is None:
            check_bundle = AdvisoryEvidenceBundle(
                candidate_id="live_copilot",
                record_id="live_copilot",
                rf_model_version="network_random_forest_baseline_v1",
                rf_attack_probability=0.0,
                rf_threshold=0.5,
                top_feature_signals={},
            )
        grounded = bool(verify_explanation_groundedness(narrative_text, check_bundle))
    receipt_ok, chain_ok = _copilot_soar_gates(
        stored if isinstance(stored, Mapping) else None,
        soar_db_path if isinstance(soar_db_path, Path) else None,
    )
    from threatfusion.api.analyst_dashboard import evidence_state_from_gates

    bound_flow_id = None if stored is None else stored.get("flow_id")
    soar_receipt = {"status": "unavailable"}
    if isinstance(bound_flow_id, int) and bound_flow_id > 0 and isinstance(db_path, Path):
        soar_receipt = _soar_receipt_status(
            soar_db_path if isinstance(soar_db_path, Path) else None,
            bound_flow_id,
            live_db_path=db_path,
        )
    execution_authorized = soar_receipt.get("status") in {
        "approved",
        "verified",
        "isolated",
        "rolled_back",
    }
    if (
        resolved_flow_id is not None
        and resolved_flow_id > 0
        and (stored is None or int(bound_flow_id or 0) != resolved_flow_id)
    ):
        return disclose_offline_fallback(
            {
                "schema_version": "live_mitre_copilot_v1",
                "evidence_state": "unavailable",
                "grounded": False,
                "execution_authorized": False,
                "reason": "flow_not_stored",
                "hits": [],
                "provider": "local_air_gapped",
                "provider_label": "AI Copilot: Local Air-Gapped Engine",
                "narrative": "",
                "production_fusion_enabled": False,
                "flow_id": resolved_flow_id,
                "decision": None,
                "rf_attack_probability": None,
                "src_entity_id": None,
                "dst_entity_id": None,
            }
        )
    return disclose_offline_fallback(
        {
            "schema_version": "live_mitre_copilot_v1",
            "evidence_state": evidence_state_from_gates(receipt_ok, chain_ok, grounded),
            "grounded": grounded,
            "execution_authorized": execution_authorized,
            "soar_receipt_status": soar_receipt.get("status"),
            "reason": reason,
            "hits": hit_rows,
            "provider": provider,
            "provider_label": narrative.get("provider_label"),
            "narrative": narrative_text,
            "evidence_envelope": narrative.get("evidence_envelope"),
            "prompt_injection_filtered": bool(narrative.get("prompt_injection_filtered")),
            "envelope_sha256": str(narrative.get("envelope_sha256") or ""),
            "ledger_verification": narrative.get("ledger_verification"),
            "production_fusion_enabled": False,
            "flow_id": bound_flow_id,
            "decision": None if stored is None else stored.get("decision"),
            "rf_attack_probability": (
                None if stored is None else stored.get("rf_attack_probability")
            ),
            "src_entity_id": None if stored is None else stored.get("src_entity_id"),
            "dst_entity_id": None if stored is None else stored.get("dst_entity_id"),
            "case_title": None if stored is None else stored.get("case_title"),
            "scenario_label": (
                None
                if stored is None
                else (_scenario_technique_id(stored) or stored.get("scenario_label"))
            ),
        }
    )


def _handoff_brief_or_local(
    default_brief: str,
    addresses: list[str],
    bundle: Any,
) -> str:
    """Use a grounded Gemini brief when a key is configured. Otherwise keep the local brief."""
    from threatfusion.advisory.explanation_engine import verify_explanation_groundedness
    from threatfusion.advisory.gemini_client import (
        GeminiAdvisoryUnavailableError,
        advisory_provider_status,
    )

    if not advisory_provider_status().get("live_call_allowed"):
        return default_brief
    evidence = default_brief
    if addresses:
        evidence = f"{default_brief} Stored addresses: {', '.join(addresses)}."
    try:
        text = _live_copilot_callable().generate_copilot_text(evidence)
    except (GeminiAdvisoryUnavailableError, OSError, TimeoutError):
        return default_brief
    if verify_explanation_groundedness(text, bundle):
        return text
    return default_brief


def _grounded_gemini_narrative(
    question: str,
    hits: list[dict[str, Any]],
    *,
    evidence_text: str | None = None,
    bundle: Any | None = None,
    local_narrative: str = "",
    flow_hits: Sequence[Mapping[str, Any]] = (),
    source_label: str = "",
    decision: str = "",
    flow_id: Any = None,
    db_path: Path | None = None,
    identity: tuple[str, str, str] = ("", "", ""),
    stored_flow: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a Gemini brief after stripping unindexed ids and anonymized example addresses."""
    from threatfusion.advisory.explanation_engine import (
        AdvisoryEvidenceBundle,
        verify_explanation_groundedness,
    )
    from threatfusion.advisory.gemini_client import (
        GeminiAdvisoryUnavailableError,
        advisory_provider_status,
        resolve_gemini_model,
    )

    from threatfusion.advisory.telemetry_shield import (
        build_fenced_advisory_prompt,
        neutralize_prompt_injection,
        verify_advisory_against_ledger,
    )

    status = advisory_provider_status()
    local = {
        "provider": "local_air_gapped",
        "provider_label": "AI Copilot: Local Air-Gapped Engine",
        "narrative": local_narrative,
    }
    row = stored_flow if isinstance(stored_flow, Mapping) else {}
    real_src_ip = str(row.get("src_entity_id") or row.get("src_ip") or "").strip()
    real_dst_ip = str(row.get("dst_entity_id") or row.get("dst_ip") or "").strip()
    real_proto = str(row.get("flow_protocol") or row.get("proto") or "").strip()
    raw_port = row.get("service_or_port")
    if raw_port in (None, ""):
        raw_port = row.get("dst_port")
    try:
        real_dst_port = int(float(raw_port)) if raw_port not in (None, "") else 0
    except (TypeError, ValueError):
        real_dst_port = 0
    if decision == "Benign":
        real_technique = ""
        real_cves = []
    else:
        real_technique = str(
            _scenario_technique_id(row)
            or _attack_technique_id(row)
            or (identity[0] if identity else "")
            or ""
        ).strip()
        real_cves = list(row.get("cve_ids") or ())
        if real_technique:
            for cve in _CORPUS_TECHNIQUE_CVES.get(real_technique, ()):
                if cve not in real_cves:
                    real_cves.append(cve)
    alert_sig = _extract_alert_signature(row, source_label=source_label)
    untrusted = {
        "src_ip": real_src_ip,
        "dst_ip": real_dst_ip,
        "alert_signature": alert_sig,
        "payload_excerpt": str(question or ""),
        "dns_query": "",
        "http_uri": "",
    }
    ledger_flow: dict[str, Any] = {
        "src_ip": real_src_ip,
        "dst_ip": real_dst_ip,
        "dst_port": real_dst_port,
        "proto": real_proto,
        "technique_id": real_technique,
        "cve_ids": real_cves,
    }
    fence = build_fenced_advisory_prompt(
        trusted_preamble=_COPILOT_BRIEF_INSTRUCTION,
        untrusted_fields=untrusted,
    )
    local["evidence_envelope"] = fence["evidence_envelope"]
    local["prompt_injection_filtered"] = fence["prompt_injection_filtered"]
    local["envelope_sha256"] = fence["envelope_sha256"]
    if not status.get("live_call_allowed"):
        fallback = disclose_offline_fallback(local)
        ledger = verify_advisory_against_ledger(
            str(fallback.get("narrative") or local_narrative),
            ledger_flow,
            () if decision == "Benign" else hits,
        )
        fallback["ledger_verification"] = ledger
        if local_narrative:
            _remember_live_gemini(
                flow_id,
                question,
                "local_air_gapped",
                fallback,
                db_path,
                identity,
            )
        return fallback
    model_name = str(status.get("model_name") or resolve_gemini_model())
    cached = _cached_live_gemini(flow_id, question, model_name, db_path, identity)
    if cached is not None and _narrative_matches_identity(
        str(cached.get("narrative") or ""), identity
    ):
        cached = dict(cached)
        effective_sha = str(cached.get("envelope_sha256") or fence["envelope_sha256"])
        effective_filtered = bool(fence["prompt_injection_filtered"]) or bool(
            cached.get("prompt_injection_filtered")
        )
        envelope_copy = dict(fence["evidence_envelope"])
        envelope_copy["envelope_sha256"] = effective_sha
        envelope_copy["prompt_injection_filtered"] = effective_filtered
        cached["evidence_envelope"] = envelope_copy
        cached["prompt_injection_filtered"] = effective_filtered
        cached["envelope_sha256"] = effective_sha
        cached["ledger_verification"] = verify_advisory_against_ledger(
            str(cached.get("narrative") or ""),
            ledger_flow,
            () if decision == "Benign" else hits,
        )
        cached["reused_advisory"] = True
        return cached
    if evidence_text:
        evidence = evidence_text
    else:
        lines = []
        for hit in hits:
            lines.append(
                f"Retrieved candidate technique {hit.get('technique_id')} "
                f"{hit.get('technique_name')} playbook {hit.get('playbook_id')}."
            )
        if not hits:
            lines.append("No local corpus hit.")
        evidence = "\n".join(lines)
    sanitized_evidence, evidence_filtered = neutralize_prompt_injection(evidence)
    if evidence_filtered:
        fence["prompt_injection_filtered"] = True
        fence["evidence_envelope"]["prompt_injection_filtered"] = True
    fenced_prompt = (
        f"{fence['prompt']}\n\n"
        f"<trusted_evidence_context>\n{sanitized_evidence}\n</trusted_evidence_context>"
    )
    copilot = _live_copilot_callable()
    try:
        text = copilot.generate_copilot_text(fenced_prompt)
    except (GeminiAdvisoryUnavailableError, OSError, TimeoutError):
        return local
    provenance = getattr(copilot, "advisory_provenance", None)
    text = _ensure_copilot_headings(_normalize_copilot_headings(text))
    check_bundle = bundle
    if check_bundle is None:
        check_bundle = AdvisoryEvidenceBundle(
            candidate_id="live_copilot",
            record_id="live_copilot",
            rf_model_version="network_random_forest_baseline_v1",
            rf_attack_probability=0.0,
            rf_threshold=0.5,
            top_feature_signals={},
        )
    inspected = _bundle_inspected_entities(check_bundle)
    text = _strip_anonymized_study_ips(text, source_label=source_label, inspected=inspected)
    text = _rewrite_unindexed_citations(
        text,
        evidence,
        hits,
        flow_hits,
        malicious=decision == "Attack",
    )
    if not verify_explanation_groundedness(text, check_bundle):
        return local
    if not _copilot_citations_grounded(
        text,
        evidence,
        hits,
        flow_hits,
        benign=(decision == "Benign"),
    ):
        return local
    if evidence_text and not _copilot_sections_have_prose(text):
        return local
    if decision == "Benign":
        ledger_rag: list[Mapping[str, Any]] = []
    else:
        ledger_rag = list(hits) + [h for h in flow_hits if isinstance(h, Mapping)]
        if stored_flow is None and not hits and not flow_hits:
            ledger_rag.extend({"technique_id": tid} for tid in _indexed_corpus_ids()[0])
    ledger = verify_advisory_against_ledger(
        text,
        ledger_flow,
        ledger_rag,
    )
    if ledger["status"] != "VERIFIED":
        fallback_local = disclose_offline_fallback(dict(local))
        fallback_local["ledger_verification"] = ledger
        return fallback_local
    actual_model = str(
        (provenance.get("model_used") if isinstance(provenance, Mapping) else "") or model_name
    )
    live = {
        "provider": "gemini",
        "provider_label": status.get("label"),
        "model_used": actual_model,
        "narrative": text,
        "evidence_envelope": fence["evidence_envelope"],
        "prompt_injection_filtered": fence["prompt_injection_filtered"],
        "envelope_sha256": fence["envelope_sha256"],
        "ledger_verification": ledger,
        "reused_advisory": False,
        "advisory_provenance": dict(provenance) if isinstance(provenance, Mapping) else {},
    }
    if not _narrative_matches_identity(text, identity):
        return local
    _remember_live_gemini(flow_id, question, model_name, live, db_path, identity)
    return live


def drift_for_stored_flows(db_path: Path) -> dict[str, Any]:
    """Run the read-only 14-feature drift monitor on stored live flows."""
    if not db_path.is_file():
        return {"evidence_state": "unavailable", "reason": "no_live_flows"}
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT features_json FROM live_flows").fetchall()
    records = []
    for row in rows:
        payload = json.loads(row["features_json"])
        if all(name in payload and payload[name] is not None for name in CANONICAL_14_FEATURES):
            records.append({name: float(payload[name]) for name in CANONICAL_14_FEATURES})
    if not records:
        return {"evidence_state": "unavailable", "reason": "no_complete_feature_rows"}
    try:
        report = evaluate_14_feature_telemetry_drift(records)
    except TelemetryDriftError as exc:
        return {"evidence_state": "unavailable", "reason": str(exc)}
    body = (
        report.to_dict()
        if hasattr(report, "to_dict")
        else {"drift_status": getattr(report, "drift_status", None)}
    )
    body["evidence_state"] = "verified"
    body["changes_model_weights"] = False
    return body


def read_n8n_workbench(workflow_path: Path) -> dict[str, Any]:
    """List the workflow nodes. This does not dispatch a playbook."""
    if not workflow_path.is_file():
        return {
            "evidence_state": "unavailable",
            "reason": "workflow_missing",
            "execution_authorized": False,
            "nodes": [],
        }
    document = json.loads(workflow_path.read_text(encoding="utf-8"))
    doc_obj = (
        document[0]
        if isinstance(document, list) and document
        else (document if isinstance(document, dict) else {})
    )
    if not isinstance(doc_obj, dict):
        doc_obj = {}
    nodes = [
        {"name": node.get("name"), "type": node.get("type")}
        for node in doc_obj.get("nodes", [])
        if isinstance(node, dict) and str(node.get("type", "")).startswith("n8n-nodes-base.")
    ]
    return {
        "schema_version": "n8n_workbench_v1",
        "evidence_state": "verified",
        "execution_authorized": False,
        "node_count": len(nodes),
        "nodes": nodes,
        "reason": "local_workflow_definition",
    }


_FLOW_ROW_COLUMNS: tuple[str, ...] = (
    "flow_id",
    "observed_at_utc",
    "rf_attack_probability",
    "decision",
    "evidence_state",
    "reason",
    "model_sha256",
    "campaign_id",
    "source_label",
    "case_title",
    "playbook_id",
    "ledger_state",
    "entry_sha256",
    "prev_entry_sha256",
    "audit_chain_verified",
    "callback_signature",
    "thehive_case_id",
    "mttr_seconds",
    "callback_recorded",
    "triage_state",
    "src_entity_id",
    "dst_entity_id",
    "entity_namespace_id",
    "flow_protocol",
    "service_or_port",
    "clock_synchronized",
    "features_json",
    "analyst_verdict",
    "analyst_rationale",
    "analyst_verdict_actor",
    "analyst_verdict_at",
    "assignee_id",
    "review_status",
    "correlation_window_checked",
    "source_event_id",
    "sensor_observation_json",
    "execution_path",
    "operator_id",
    "cert_sha256_prefix",
    "identity_verified",
    "identity_label",
    "containment_state",
    "containment_rule",
    "containment_at",
    "rollback_at",
    "sensor_node",
    "burst_count",
    "simhash_signature",
    "last_seen_at",
    "burst_key",
)


def _connect_readonly(db_path: Path) -> sqlite3.Connection:
    conn = connect_sqlite_readonly(Path(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def _live_flow_select_sql(conn: sqlite3.Connection, columns: Sequence[str]) -> str | None:
    tables = {
        str(row[0])
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
    if "live_flows" not in tables:
        return None
    available = {str(row[1]) for row in conn.execute("PRAGMA table_info(live_flows)").fetchall()}
    if not available:
        return None
    return ", ".join(col if col in available else f"NULL AS {col}" for col in columns)


def _flow_rows(db_path: Path, *, limit: int, flow_id: int | None = None) -> list[dict[str, Any]]:
    path = Path(db_path)
    if not path.is_file():
        return []
    if flow_id is not None:
        where_sql = "WHERE flow_id = ?"
        query_params: tuple[Any, ...] = (int(flow_id), max(1, min(limit, 100)))
    else:
        where_sql = ""
        query_params = (max(1, min(limit, 100)),)
    try:
        conn = _connect_readonly(path)
    except (sqlite3.Error, OSError):
        return []
    try:
        select_list = _live_flow_select_sql(conn, _FLOW_ROW_COLUMNS)
        if not select_list:
            return []
        rows = conn.execute(
            f"""
            SELECT {select_list}
            FROM live_flows
            {where_sql}
            ORDER BY flow_id DESC
            LIMIT ?
            """,
            query_params,
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    published: list[dict[str, Any]] = []
    repo_root = _console_repo_root()
    for row in rows:
        item = dict(row)
        if item.get("burst_count") is None:
            item["burst_count"] = 1
        else:
            item["burst_count"] = int(item["burst_count"] or 1)
        item["simhash_signature"] = str(item.get("simhash_signature") or "")
        item["last_seen_at"] = str(item.get("last_seen_at") or item.get("observed_at_utc") or "")
        item["glass_box"] = build_glass_box_checklist(item)
        _annotate_soar_state(item)
        raw_observation = item.pop("sensor_observation_json", None)
        raw_features = item.pop("features_json", None)
        parsed_features: Any = None
        if isinstance(raw_features, str) and raw_features:
            try:
                parsed_features = json.loads(raw_features)
            except json.JSONDecodeError:
                parsed_features = None
        if isinstance(parsed_features, dict):
            item["canonical_features"] = {
                name: parsed_features.get(name) for name in CANONICAL_14_FEATURES
            }
            projected = dnn_features_from_flow(parsed_features, repo_root)
            if projected is not None:
                item["dnn_features"] = projected
            if _finite_feature_vector(parsed_features)[0] is not None:
                scored = score_canonical_flow(parsed_features, repo_root=repo_root)
                for key in (
                    "ae_loss",
                    "ae_anomaly_flag",
                    "ae_threshold",
                    "ae_top_features",
                    "ae_feature_errors",
                    "dnn_attack_probability",
                    "dnn_binary_decision",
                    "unsw_attack_category",
                    "dnn_class",
                    "predicted_class",
                    "predicted_class_probability",
                    "top_attack_class",
                    "top_attack_probability",
                    "dnn_class_distribution",
                    "dnn_classification",
                    "dnn_role",
                ):
                    item[key] = scored.get(key)
        if isinstance(raw_observation, str) and raw_observation:
            try:
                parsed_observation = json.loads(raw_observation)
            except json.JSONDecodeError:
                parsed_observation = None
            item["sensor_observation"] = (
                parsed_observation if isinstance(parsed_observation, dict) else None
            )
        else:
            item["sensor_observation"] = None
        if not item.get("review_status"):
            item["review_status"] = "unassigned"
        containment = str(item.get("containment_state") or "")
        if containment in {"simulated_applied", "simulated_rolled_back"}:
            item["containment_evidence_state"] = "simulated"
        elif containment in {"applied", "rolled_back"}:
            item["containment_evidence_state"] = "verified"
        else:
            item["containment_evidence_state"] = "unavailable"
        published.append(item)
    return published


def _read_stored_incidents(incidents_db_path: Path | None, *, limit: int) -> list[dict[str, Any]]:
    """Read incident rows when a database already exists. A missing file stays empty."""
    if incidents_db_path is None or not incidents_db_path.is_file():
        return []
    try:
        conn = connect_sqlite_readonly(incidents_db_path)
    except (sqlite3.Error, OSError):
        return []
    try:
        conn.row_factory = sqlite3.Row
        tables = {
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if "incidents" not in tables:
            return []
        available = {str(row[1]) for row in conn.execute("PRAGMA table_info(incidents)").fetchall()}
        selected = [
            name
            for name in (
                "incident_id",
                "window_type",
                "constituent_alert_count",
                "max_probability_score",
                "escalated_decision",
                "earliest_observed_at",
                "provenance_status",
                "campaign_key",
                "campaign_id",
            )
            if name in available
        ]
        if "incident_id" not in selected:
            return []
        rows = conn.execute(
            f"""
            SELECT {", ".join(selected)}
            FROM incidents
            ORDER BY earliest_observed_at DESC
            LIMIT ?
            """,
            (max(1, min(limit, 100)),),
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    unique: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows:
        item = dict(row)
        incident_id = str(item.get("incident_id") or "")
        if not incident_id or incident_id in seen:
            continue
        seen.add(incident_id)
        unique.append(item)
    return unique


def _flow_entities(stored: Mapping[str, Any] | sqlite3.Row) -> list[str]:
    entities: list[str] = []
    for key in ("src_entity_id", "dst_entity_id"):
        if hasattr(stored, "get"):
            value = stored.get(key)
        else:
            value = stored[key] if key in stored.keys() else None
        if isinstance(value, str):
            text = value.strip()
            if text and text not in entities:
                entities.append(text)
    return entities


def _memory_rows_for_entities(db_path: Path, entities: Sequence[str]) -> list[dict[str, Any]]:
    if not entities or not db_path.is_file():
        return []
    placeholders = ",".join("?" for _ in entities)
    with _connect(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT memory_id, entity_ip_or_subnet, service_or_port,
                   expected_behavior_rule, created_from_flow_id, operator_id,
                   created_at_utc
            FROM context_memory
            WHERE entity_ip_or_subnet IN ({placeholders})
            ORDER BY memory_id ASC
            """,
            tuple(entities),
        ).fetchall()
    return [dict(row) for row in rows]


def _upsert_context_memory_rows(
    db_path: Path,
    *,
    entities: Sequence[str],
    service_or_port: str,
    rule: str,
    flow_id: int,
    operator_id: str,
    recorded_at: str,
) -> list[dict[str, Any]]:
    """Remember one rule per entity and service. The forest columns are not written."""
    service = service_or_port.strip()
    with _connect(db_path) as conn:
        for entity in entities:
            conn.execute(
                """
                INSERT INTO context_memory (
                    entity_ip_or_subnet, service_or_port, expected_behavior_rule,
                    created_from_flow_id, operator_id, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(entity_ip_or_subnet, service_or_port) DO UPDATE SET
                    expected_behavior_rule = excluded.expected_behavior_rule,
                    created_from_flow_id = excluded.created_from_flow_id,
                    operator_id = excluded.operator_id,
                    created_at_utc = excluded.created_at_utc
                """,
                (entity, service, rule, flow_id, operator_id, recorded_at),
            )
    return _memory_rows_for_entities(db_path, entities)


def list_context_memory(db_path: Path, flow_id: int) -> dict[str, Any]:
    """Return institutional rules whose entity is on the stored flow."""
    refused = {
        "schema_version": "context_memory_v1",
        "evidence_state": "unavailable",
        "production_fusion_enabled": False,
        "entries": [],
    }
    if flow_id <= 0 or not db_path.is_file():
        refused["reason"] = "flow_not_stored"
        return refused
    stored = _load_flow_row(db_path, flow_id)
    if stored is None:
        refused["reason"] = "flow_not_stored"
        return refused
    entities = _flow_entities(stored)
    return {
        "schema_version": "context_memory_v1",
        "evidence_state": "verified",
        "reason": "stored_context_memory",
        "flow_id": flow_id,
        "production_fusion_enabled": False,
        "frozen_rf_decision": stored["decision"],
        "rf_attack_probability": stored["rf_attack_probability"],
        "entries": _memory_rows_for_entities(db_path, entities),
    }


def _latest_flow_id_for_entity(db_path: Path, entity: str) -> int | None:
    """Return the newest stored flow that names this source or destination entity."""
    if not db_path.is_file():
        return None
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT flow_id FROM live_flows
            WHERE src_entity_id = ? OR dst_entity_id = ?
            ORDER BY flow_id DESC
            LIMIT 1
            """,
            (entity, entity),
        ).fetchone()
    if row is None:
        return None
    return int(row["flow_id"])


def save_context_memory(
    db_path: Path,
    *,
    flow_id: int,
    rule: str,
    operator_id: str = "",
    entity_ip_or_subnet: str | None = None,
    service_or_port: str | None = None,
    actor_id: str | None = None,
) -> dict[str, Any]:
    """Store one institutional rule for entities already on the flow."""
    text = rule.strip()
    actor = (operator_id or actor_id or "").strip()
    entity_text = str(entity_ip_or_subnet or "").strip()
    refused = {
        "schema_version": "context_memory_v1",
        "evidence_state": "unavailable",
        "production_fusion_enabled": False,
        "execution_authorized": False,
        "entries": [],
        "stored": False,
    }
    if actor:
        refused_role = _refuse_readonly_auditor(db_path, actor)
        if refused_role is not None:
            return {**refused, **refused_role, "entries": [], "stored": False}
    if flow_id <= 0 and entity_text:
        found = _latest_flow_id_for_entity(db_path, entity_text)
        if found is None:
            refused["reason"] = "entity_not_on_flow"
            return refused
        flow_id = found
    if flow_id <= 0 or not text or len(text) > 500 or _LOCAL_ACTOR.match(actor) is None:
        refused["reason"] = "context_memory_incomplete"
        return refused
    if not db_path.is_file():
        refused["reason"] = "flow_not_stored"
        return refused
    stored = _load_flow_row(db_path, flow_id)
    if stored is None:
        refused["reason"] = "flow_not_stored"
        return refused
    if not _rationale_stays_on_stored_flow(text, stored):
        refused["reason"] = "explanation_not_grounded"
        return refused
    known = _flow_entities(stored)
    if entity_ip_or_subnet is None or not str(entity_ip_or_subnet).strip():
        entities = known
    else:
        chosen = str(entity_ip_or_subnet).strip()
        if chosen not in known:
            refused["reason"] = "entity_not_on_flow"
            return refused
        entities = [chosen]
    if not entities:
        refused["reason"] = "entity_not_on_flow"
        return refused
    if service_or_port is None:
        service = str(stored.get("service_or_port") or "")
    else:
        service = str(service_or_port).strip()
        if len(service) > 64:
            refused["reason"] = "context_memory_incomplete"
            return refused
    recorded_at = datetime.now(UTC).isoformat()
    entries = _upsert_context_memory_rows(
        db_path,
        entities=entities,
        service_or_port=service,
        rule=text,
        flow_id=flow_id,
        operator_id=actor,
        recorded_at=recorded_at,
    )
    confirmed = _load_flow_row(db_path, flow_id) or stored
    return {
        "schema_version": "context_memory_v1",
        "evidence_state": "verified",
        "reason": "context_memory_stored",
        "flow_id": flow_id,
        "production_fusion_enabled": False,
        "execution_authorized": False,
        "frozen_rf_decision": confirmed["decision"],
        "rf_attack_probability": confirmed["rf_attack_probability"],
        "decision_unchanged": confirmed["decision"] == stored["decision"],
        "entries": entries,
    }


def _soar_receipt_status(
    soar_db_path: Path | None,
    flow_id: int,
    *,
    live_db_path: Path | None = None,
) -> dict[str, str]:
    """Read the current playbook / containment receipt for this flow.

    Status advances as the operator walks 1-2-3-4:
    approved -> verified (callback) -> isolated -> rolled_back.
    """
    unavailable = {"status": "unavailable", "evidence_state": "unavailable"}
    containment_state = ""
    callback_recorded = False
    mttr_seconds = 0.0
    if live_db_path is not None and live_db_path.is_file():
        try:
            with _connect(live_db_path) as live_conn:
                live_row = live_conn.execute(
                    """
                    SELECT containment_state, callback_recorded, mttr_seconds
                    FROM live_flows WHERE flow_id = ?
                    """,
                    (flow_id,),
                ).fetchone()
            if live_row is not None:
                containment_state = str(live_row["containment_state"] or "")
                callback_recorded = bool(live_row["callback_recorded"])
                try:
                    mttr_seconds = float(live_row["mttr_seconds"] or 0.0)
                except (TypeError, ValueError):
                    mttr_seconds = 0.0
        except sqlite3.Error:
            containment_state = ""
            callback_recorded = False
            mttr_seconds = 0.0
    if soar_db_path is None or not soar_db_path.is_file():
        if containment_state in {"applied", "simulated_applied"}:
            return {"status": "isolated", "evidence_state": "verified"}
        if containment_state in {"rolled_back", "simulated_rolled_back"}:
            return {"status": "rolled_back", "evidence_state": "verified"}
        return unavailable
    conn: sqlite3.Connection | None = None
    has_audit_rows = False
    row = None
    try:
        conn = connect_sqlite_readonly(soar_db_path)
        conn.row_factory = sqlite3.Row
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if "soar_audit_events" in tables:
            cnt = conn.execute("SELECT COUNT(*) FROM soar_audit_events").fetchone()
            has_audit_rows = bool(cnt and int(cnt[0] or 0) > 0)
        if "soar_playbook_records" in tables:
            row = conn.execute(
                """
                SELECT state FROM soar_playbook_records
                WHERE candidate_id = ?
                ORDER BY updated_at_utc DESC
                LIMIT 1
                """,
                (f"live_flow:{flow_id}",),
            ).fetchone()
    except (sqlite3.Error, OSError):
        return unavailable
    finally:
        if conn is not None:
            conn.close()
    chain_verified = _snapshot_chain_status(soar_db_path) == "verified" if has_audit_rows else False
    if has_audit_rows and not chain_verified:
        return unavailable
    if containment_state in {"applied", "simulated_applied"}:
        return {"status": "isolated", "evidence_state": "verified"}
    if containment_state in {"rolled_back", "simulated_rolled_back"}:
        return {"status": "rolled_back", "evidence_state": "verified"}
    if row is None:
        return {"status": "no_receipt", "evidence_state": "unavailable"}
    ledger_state = str(row["state"] or "")
    if callback_recorded and ledger_state in {"approved", "executed_simulated"}:
        if chain_verified and mttr_seconds > 0.0:
            return {"status": "verified", "evidence_state": "verified"}
        return {"status": "callback_recorded", "evidence_state": "unavailable"}
    evidence_state = "verified" if chain_verified else "unavailable"
    if ledger_state == "executed_simulated":
        return {"status": "approved", "evidence_state": evidence_state}
    return {"status": ledger_state, "evidence_state": evidence_state}


def evidence_locker_queries(
    db_path: Path, flow_id: int, soar_db_path: Path | None = None
) -> dict[str, Any]:
    """Run the three stored-flow queries for one Evidence Locker tab."""
    refused: dict[str, Any] = {
        "schema_version": "evidence_locker_queries_v1",
        "evidence_state": "unavailable",
        "production_fusion_enabled": False,
        "queries": [],
    }
    if flow_id <= 0 or not db_path.is_file():
        refused["reason"] = "flow_not_stored"
        return refused
    with _connect(db_path) as conn:
        flow = conn.execute(
            """
            SELECT flow_id, src_entity_id, dst_entity_id, service_or_port,
                   flow_protocol, campaign_id, decision, rf_attack_probability
            FROM live_flows
            WHERE flow_id = ?
            """,
            (flow_id,),
        ).fetchone()
        if flow is None:
            refused["reason"] = "flow_not_stored"
            return refused
        entities = _flow_entities(flow)
        if entities:
            placeholders = ",".join("?" for _ in entities)
            entity_count = int(
                conn.execute(
                    f"""
                    SELECT COUNT(*) FROM live_flows
                    WHERE src_entity_id IN ({placeholders})
                       OR dst_entity_id IN ({placeholders})
                    """,
                    (*entities, *entities),
                ).fetchone()[0]
            )
        else:
            entity_count = 0
        baseline = conn.execute(
            """
            SELECT COUNT(*) AS flow_count, AVG(rf_attack_probability) AS avg_rf
            FROM live_flows
            WHERE service_or_port IS ? AND flow_protocol IS ?
            """,
            (flow["service_or_port"], flow["flow_protocol"]),
        ).fetchone()
        campaign_id = flow["campaign_id"]
        if isinstance(campaign_id, str) and campaign_id:
            campaign_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM live_flows WHERE campaign_id = ?",
                    (campaign_id,),
                ).fetchone()[0]
            )
        else:
            campaign_count = 0
        frozen_decision = flow["decision"]
        frozen_score = flow["rf_attack_probability"]
        service = flow["service_or_port"]
        protocol = flow["flow_protocol"]
        baseline_count = int(baseline["flow_count"] or 0)
        average = baseline["avg_rf"]
        if average is not None:
            average = float(average)
    receipt = _soar_receipt_status(soar_db_path, flow_id, live_db_path=db_path)
    return {
        "schema_version": "evidence_locker_queries_v1",
        "evidence_state": "verified",
        "reason": "stored_flow_queries",
        "flow_id": flow_id,
        "production_fusion_enabled": False,
        "frozen_rf_decision": frozen_decision,
        "rf_attack_probability": frozen_score,
        "queries": [
            {
                "query_id": "entity_historical_frequency",
                "title": "Entity Historical Frequency",
                "entity_count": entity_count,
                "entities": entities,
            },
            {
                "query_id": "destination_port_protocol_baseline",
                "title": "Destination Port & Protocol Baseline",
                "flow_count": baseline_count,
                "average_rf_attack_probability": average,
                "service_or_port": service,
                "flow_protocol": protocol,
            },
            {
                "query_id": "correlated_campaign_soar_ledger",
                "title": "Correlated Campaign & SOAR Ledger State",
                "campaign_id": campaign_id,
                "stitched_flow_count": campaign_count,
                "soar_receipt_status": receipt["status"],
                "soar_evidence_state": receipt["evidence_state"],
            },
        ],
    }


def _asset_classification(entity: str) -> str:
    from threatfusion.soar.n8n_thehive_misp_stack import is_rfc1918_or_loopback_ip

    if is_rfc1918_or_loopback_ip(entity):
        return "RFC1918 Internal"
    return "External WAN"


def list_digital_assets(db_path: Path) -> dict[str, Any]:
    """Inventory every stored source and destination entity."""
    if not db_path.is_file():
        return {
            "schema_version": "digital_asset_inventory_v1",
            "evidence_state": "unavailable",
            "reason": "no_stored_flows",
            "production_fusion_enabled": False,
            "assets": [],
            "entities": [],
        }
    with _connect(db_path) as conn:
        rows = conn.execute("""
            SELECT entity AS entity_ip,
                   MIN(observed_at_utc) AS first_seen_utc,
                   MAX(observed_at_utc) AS last_seen_utc,
                   COUNT(DISTINCT flow_id) AS flow_count
            FROM (
                SELECT flow_id, src_entity_id AS entity, observed_at_utc
                FROM live_flows
                WHERE src_entity_id IS NOT NULL AND TRIM(src_entity_id) != ''
                UNION
                SELECT flow_id, dst_entity_id AS entity, observed_at_utc
                FROM live_flows
                WHERE dst_entity_id IS NOT NULL AND TRIM(dst_entity_id) != ''
            )
            GROUP BY entity
            ORDER BY entity ASC
            """).fetchall()
    assets: list[dict[str, Any]] = []
    for row in rows:
        entity = str(row["entity_ip"])
        guard_status, _payload = private_ip_guard_response(entity)
        assets.append(
            {
                "entity_ip": entity,
                "classification": _asset_classification(entity),
                "first_seen_utc": row["first_seen_utc"],
                "last_seen_utc": row["last_seen_utc"],
                "flow_count": int(row["flow_count"]),
                "misp_guard_status": guard_status,
                "context_memory_count": len(_memory_rows_for_entities(db_path, [entity])),
            }
        )
    return {
        "schema_version": "digital_asset_inventory_v1",
        "evidence_state": "verified" if assets else "unavailable",
        "reason": "stored_entities" if assets else "no_stored_entities",
        "production_fusion_enabled": False,
        "assets": assets,
        "entities": assets,
    }


def _corpus_technique_hit(technique_id: str) -> dict[str, Any] | None:
    for doc in CANONICAL_MITRE_AND_PLAYBOOK_CORPUS:
        if doc.technique_id == technique_id:
            return {
                "technique_id": doc.technique_id,
                "technique_name": doc.technique_name,
                "tactic": doc.tactic,
                "playbook_id": doc.playbook_id,
                "cosine_similarity": 1.0,
                "cve_ids": _cves_for_technique(doc.technique_id),
            }
    return None


def _attach_chroma_rag_hits(flows: list[dict[str, Any]], db_path: Path) -> None:
    """Attach one receipt-shaped Chroma hit from a scenario label or the local corpus."""
    if not flows:
        return
    pending: list[dict[str, Any]] = []
    for row in flows:
        if str(row.get("decision") or "") != "Attack":
            row["chroma_rag_hits"] = []
            continue
        title = str(row.get("case_title") or "")
        match = _SCENARIO_LABEL_RE.search(title)
        titled = _title_technique_id(title)
        labelled = _corpus_technique_hit(match.group(1) if match else titled or "")
        if labelled is not None:
            row["chroma_rag_hits"] = [labelled]
        else:
            pending.append(row)
    if not pending:
        return
    try:
        rag = ChromaDbMitrePlaybookRag(db_path.with_name("threatfusion-live-rag.sqlite3"))
    except (OSError, sqlite3.Error):
        for row in pending:
            row["chroma_rag_hits"] = []
        return
    for row in pending:
        query = str(row.get("case_title") or row.get("source_label") or "stored flow")
        try:
            hits = rag.query_semantic_rag(query, top_k=1)
        except (OSError, sqlite3.Error, TypeError, ValueError):
            row["chroma_rag_hits"] = []
            continue
        if not hits:
            row["chroma_rag_hits"] = []
            continue
        top = hits[0]
        similarity = float(top.cosine_similarity)
        if similarity < 0.55 or similarity > 1.0 or not top.playbook_id:
            row["chroma_rag_hits"] = []
            continue
        row["chroma_rag_hits"] = [
            {
                "technique_id": top.technique_id,
                "technique_name": top.technique_name,
                "tactic": top.tactic,
                "playbook_id": top.playbook_id,
                "cosine_similarity": similarity,
            }
        ]


_INCIDENT_FLOW_FIELDS = (
    "flow_id",
    "src_entity_id",
    "dst_entity_id",
    "ae_loss",
    "ae_anomaly_flag",
    "dnn_attack_probability",
    "dnn_binary_decision",
    "unsw_attack_category",
    "dnn_features",
    "decision",
    "playbook_id",
    "ledger_state",
    "entry_sha256",
    "audit_chain_verified",
    "callback_recorded",
    "callback_signature",
    "containment_state",
    "execution_path",
    "technique_id",
    "technique_name",
    "tactic",
    "cve_ids",
    "rag_recommendations",
)


def _flow_alert_candidate_id(flow: Mapping[str, Any]) -> str | None:
    """Rebuild the correlation id used when this Attack row was stitched."""
    try:
        flow_id = int(flow.get("flow_id") or 0)
    except (TypeError, ValueError):
        return None
    model_sha = str(flow.get("model_sha256") or "")
    if flow_id <= 0 or _SHA256_HEX.fullmatch(model_sha) is None:
        return None
    from threatfusion.features.network_behavior import UNSW_NB15_ARGUS_RAW_REPRESENTATION_V1
    from threatfusion.schemas.alert_candidate import (
        DECISION_POLICY_VERSION,
        DETECTOR_IDENTITY,
        DETECTOR_VERSION,
        derive_alert_candidate_id,
        derive_source_event_id,
    )

    try:
        source_event_id = derive_source_event_id(
            source_representation=UNSW_NB15_ARGUS_RAW_REPRESENTATION_V1,
            manifest_sha256="b" * 64,
            source_member_sha256=f"{flow_id:064x}",
            row_number=flow_id,
        )
        return derive_alert_candidate_id(
            source_event_id=source_event_id,
            detector_identity=DETECTOR_IDENTITY,
            detector_version=DETECTOR_VERSION,
            model_identity="random_forest",
            model_version="network_random_forest_baseline_v1",
            model_artifact_sha256=model_sha,
            decision_policy_version=DECISION_POLICY_VERSION,
        )
    except (TypeError, ValueError):
        return None


def _constituent_alert_ids(incidents_db_path: Path | None) -> dict[str, list[str]]:
    if incidents_db_path is None or not incidents_db_path.is_file():
        return {}
    try:
        conn = connect_sqlite_readonly(incidents_db_path)
    except (sqlite3.Error, OSError):
        return {}
    try:
        tables = {
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if "incident_constituent_alerts" not in tables:
            return {}
        rows = conn.execute("""
            SELECT incident_id, alert_candidate_id
            FROM incident_constituent_alerts
            ORDER BY rowid ASC
            LIMIT 2000
            """).fetchall()
    except sqlite3.Error:
        return {}
    finally:
        conn.close()
    grouped: dict[str, list[str]] = {}
    for incident_id, alert_id in rows:
        grouped.setdefault(str(incident_id), []).append(str(alert_id))
    return grouped


def _attack_context_fields(flow: Mapping[str, Any]) -> dict[str, Any]:
    """Technique, playbook, CVEs, and RAG hits copied onto an incident_v1 row."""
    technique = _attack_technique_id(flow)
    hits = flow.get("chroma_rag_hits")
    hit = hits[0] if isinstance(hits, list) and hits and isinstance(hits[0], Mapping) else None
    if not technique and hit is not None:
        labelled = str(hit.get("technique_id") or "").strip()
        technique = labelled or None
    corpus = _corpus_technique_hit(technique) if technique else None
    name = str(hit.get("technique_name") or "") if hit is not None else ""
    tactic = str(hit.get("tactic") or "") if hit is not None else ""
    playbook = str(flow.get("playbook_id") or "").strip()
    if not playbook and hit is not None:
        playbook = str(hit.get("playbook_id") or "").strip()
    if corpus is not None:
        name = name or str(corpus.get("technique_name") or "")
        tactic = tactic or str(corpus.get("tactic") or "")
        playbook = playbook or str(corpus.get("playbook_id") or "")
    if isinstance(hits, list) and hits:
        recommendations = [item for item in hits if isinstance(item, Mapping)]
    elif corpus is not None:
        recommendations = [corpus]
    else:
        recommendations = []
    return {
        "technique_id": technique or "",
        "technique_name": name,
        "tactic": tactic,
        "playbook_id": playbook,
        "cve_ids": _cves_for_technique(technique) if technique else [],
        "rag_recommendations": recommendations,
    }


def _bind_incidents_to_attack_flows(
    incidents: list[dict[str, Any]],
    flows: Sequence[Mapping[str, Any]],
    incidents_db_path: Path | None,
) -> None:
    """Point each correlated incident at its first constituent Attack flow."""
    if not incidents:
        return
    attack_flows = [flow for flow in flows if str(flow.get("decision") or "") == "Attack"]
    by_candidate: dict[str, Mapping[str, Any]] = {}
    for flow in attack_flows:
        candidate_id = _flow_alert_candidate_id(flow)
        if candidate_id:
            by_candidate[candidate_id] = flow
    by_flow_id = {str(flow.get("flow_id")): flow for flow in attack_flows}
    by_campaign: dict[str, Mapping[str, Any]] = {}
    for flow in attack_flows:
        campaign_key = str(flow.get("campaign_id") or "")
        if campaign_key and campaign_key not in by_campaign:
            by_campaign[campaign_key] = flow
    members = _constituent_alert_ids(incidents_db_path)
    for incident in incidents:
        chosen: Mapping[str, Any] | None = None
        constituent_ids = list(members.get(str(incident.get("incident_id") or ""), []))
        embedded = incident.get("constituent_alert_ids")
        if isinstance(embedded, str) and embedded.strip():
            constituent_ids.append(embedded.strip())
        elif isinstance(embedded, (list, tuple)):
            constituent_ids.extend(str(item) for item in embedded)
        for alert_id in constituent_ids:
            text = str(alert_id)
            match = by_candidate.get(text) or by_flow_id.get(text)
            if match is not None:
                chosen = match
                break
        if chosen is None:
            campaign_key = str(incident.get("campaign_key") or incident.get("campaign_id") or "")
            if campaign_key:
                chosen = by_campaign.get(campaign_key)
        if chosen is None:
            incident["flow_id"] = None
            continue
        incident["flow_id"] = chosen.get("flow_id")
        context = _attack_context_fields(chosen)
        for key in _INCIDENT_FLOW_FIELDS:
            if key in context and context[key] not in ("", None, []):
                incident[key] = context[key]
            elif key in chosen:
                incident[key] = chosen[key]
        incident["scenario_label"] = _scenario_technique_id(chosen)
        incident["case_title"] = chosen.get("case_title") or ""
        incident["mitre_technique_id"] = (
            chosen.get("technique_id")
            or incident.get("technique_id")
            or incident["scenario_label"]
            or ""
        )
        incident["dnn_category"] = chosen.get("unsw_attack_category") or ""
        incident["canonical_features"] = chosen.get("canonical_features")
        incident["dnn_features"] = chosen.get("dnn_features")
        _annotate_soar_state(incident)


def _attach_advisory_traces(db_path: Path, flows: list[dict[str, Any]]) -> None:
    """Attach a read-only advisory trace. This does not write the flow row."""
    from threatfusion.advisory.advisory_trace import (
        build_advisory_trace,
        read_cached_narratives,
    )

    narratives = read_cached_narratives(db_path)
    for row in flows:
        try:
            flow_id = int(row.get("flow_id") or 0)
        except (TypeError, ValueError):
            flow_id = 0
        cached = narratives.get(flow_id, {})
        narrative = cached.get("narrative") or None
        payload = build_advisory_trace(
            row,
            narrative=narrative,
            narrative_recorded_at=cached.get("recorded_at_utc") or None,
        )
        row["advisory_trace"] = _attach_trace_governance(
            row,
            payload,
            narrative=narrative,
            cached=cached,
        )


def list_live_campaigns(
    db_path: Path,
    *,
    incidents_db_path: Path | None = None,
    soar_db_path: Path | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Return stored flow campaigns and any incident rows already on disk."""
    flows = _flow_rows(db_path, limit=limit)
    _attach_chroma_rag_hits(flows, db_path)
    _attach_candidate_playbooks(flows)
    _attach_advisory_traces(db_path, flows)
    for row in flows:
        flow_id = int(row["flow_id"])
        row["evidence_locker"] = evidence_locker_queries(db_path, flow_id, soar_db_path)
        row["context_memory"] = _memory_rows_for_entities(db_path, _flow_entities(row))
    incidents = _read_stored_incidents(incidents_db_path, limit=limit)
    _bind_incidents_to_attack_flows(incidents, flows, incidents_db_path)
    for incident in incidents:
        _annotate_soar_state(incident)
    grouped: dict[str, list[dict[str, Any]]] = {}
    order: list[str] = []
    for row in flows:
        key = str(row.get("campaign_id") or f"flow:{row['flow_id']}")
        if key not in grouped:
            order.append(key)
            grouped[key] = []
        grouped[key].append(row)
    campaigns = []
    for key in order:
        members = grouped[key]
        campaigns.append(
            {
                "campaign_id": key,
                "title": members[0].get("case_title") or key,
                "source_label": members[0].get("source_label") or "live_flow",
                "member_count": len(members),
                "flows": members,
                "production_fusion_enabled": False,
            }
        )
    populated = bool(campaigns or incidents)
    return {
        "schema_version": "live_campaign_queue_v1",
        "evidence_state": "verified" if populated else "unavailable",
        "reason": "stored_rows" if populated else "no_stored_campaigns",
        "production_fusion_enabled": False,
        "execution_authorized": False,
        "campaigns": campaigns,
        "incidents": incidents,
        "flow_count": len(flows),
        "bridge_flow_count": sum(
            1 for row in flows if row.get("source_label") == SENSOR_BRIDGE_SOURCE
        ),
        "campaign_count": len(campaigns),
        "incident_count": len(incidents),
        "queue_count": len(flows) + len(incidents),
        "playbook_hash_chain_status": _snapshot_chain_status(soar_db_path),
        "operator_enrollment": _snapshot_operator_enrollment(),
    }


def replay_benchmark_attack_burst(
    db_path: Path,
    *,
    repo_root: Path,
    model: Any | None = None,
    supply_verified: bool | None = None,
    actor_id: str | None = None,
) -> dict[str, Any]:
    """Score the recorded UNSW-NB15 study vectors and store them as one campaign.

    The decision is the frozen Random Forest score. The study card's printed
    probability is not copied onto the row.
    """
    from threatfusion.evaluation.study_runner import STUDY_TRIAGE_CASES

    if actor_id is not None:
        refused_role = _refuse_soar_role(db_path, actor_id)
        if refused_role is not None:
            refused_role["schema_version"] = "live_campaign_replay_v1"
            return refused_role

    selected = [case for case in STUDY_TRIAGE_CASES if case.source == "recorded_unsw_nb15"]
    if not selected:
        return {
            "schema_version": "live_campaign_replay_v1",
            "evidence_state": "unavailable",
            "reason": "no_recorded_unsw_fixtures",
            "production_fusion_enabled": False,
            "execution_authorized": False,
            "ae_changes_alert_decision": False,
            "member_count": 0,
            "flows": [],
        }
    campaign_id = "campaign_recorded_unsw_nb15:" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    created = datetime.now(UTC).isoformat()
    stored: list[dict[str, Any]] = []
    for case in selected:
        features = {name: float(case.raw_features_14[name]) for name in CANONICAL_14_FEATURES}
        score = score_canonical_flow(
            features,
            repo_root=repo_root,
            model=model,
            supply_verified=supply_verified,
        )
        stored.append(
            persist_scored_flow(
                db_path,
                features,
                score,
                campaign_id=campaign_id,
                source_label="recorded_unsw_nb15",
                case_title=case.title,
            )
        )
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO live_campaigns (
                campaign_id, title, source_label, created_at_utc, member_count
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                campaign_id,
                "Recorded UNSW-NB15 study burst",
                "recorded_unsw_nb15",
                created,
                len(stored),
            ),
        )
    return {
        "schema_version": "live_campaign_replay_v1",
        "evidence_state": "verified" if stored else "unavailable",
        "reason": "study_fixture_scored_by_frozen_random_forest",
        "campaign_id": campaign_id,
        "source_label": "recorded_unsw_nb15",
        "fixture_origin": "study_triage_cases",
        "production_fusion_enabled": False,
        "execution_authorized": False,
        "ae_changes_alert_decision": False,
        "changes_model_weights": False,
        "member_count": len(stored),
        "flows": stored,
    }


# Recorded UNSW-NB15 Row 1 benign study profile. Raw frozen RF scores below 0.50
# and raw frozen v2 AE reconstruction MSE stays inside 0.0058–0.0149.
_BENIGN_ROW1_CANONICAL: dict[str, float] = {
    "duration_ms": 12.0,
    "fwd_packets": 2.0,
    "bwd_packets": 0.0,
    "fwd_bytes": 148.0,
    "bwd_bytes": 0.0,
    "packets_per_second": 166.67,
    "bytes_per_second": 12333.33,
    "fwd_packet_length_mean": 74.0,
    "bwd_packet_length_mean": 0.0,
    "dst_port": 53.0,
    "protocol_tcp": 0.0,
    "protocol_udp": 1.0,
    "protocol_icmp": 0.0,
    "protocol_other": 0.0,
}
_BENIGN_ROW1_RAW: dict[str, float] = {
    "dur": 0.012,
    "spkts": 2.0,
    "dpkts": 0.0,
    "sbytes": 148.0,
    "dbytes": 0.0,
    "rate": 166.67,
    "sttl": 31.0,
    "dttl": 29.0,
    "sload": 12333.33,
    "dload": 0.0,
    "sinpkt": 0.006,
    "dinpkt": 0.0,
    "sjit": 0.0,
    "djit": 0.0,
}
_ATTACK_PROFILE_CANONICAL: dict[str, dict[str, float]] = {
    "T1190": {
        "duration_ms": 8904.231,
        "fwd_packets": 2.0,
        "bwd_packets": 800.0,
        "fwd_bytes": 120.0,
        "bwd_bytes": 60800.0,
        "packets_per_second": 90.06954109793423,
        "bytes_per_second": 6841.6913262919625,
        "fwd_packet_length_mean": 60.0,
        "bwd_packet_length_mean": 76.0,
        "dst_port": 53.0,
        "protocol_tcp": 0.0,
        "protocol_udp": 1.0,
        "protocol_icmp": 0.0,
        "protocol_other": 0.0,
    },
    "T1110": {
        "duration_ms": 0.01,
        "fwd_packets": 2.0,
        "bwd_packets": 0.0,
        "fwd_bytes": 104.0,
        "bwd_bytes": 0.0,
        "packets_per_second": 199999.99999999997,
        "bytes_per_second": 10400000.0,
        "fwd_packet_length_mean": 52.0,
        "bwd_packet_length_mean": 0.0,
        "dst_port": 0.0,
        "protocol_tcp": 0.0,
        "protocol_udp": 0.0,
        "protocol_icmp": 0.0,
        "protocol_other": 1.0,
    },
    "T1046": {
        "duration_ms": 59055.560999999994,
        "fwd_packets": 44.0,
        "bwd_packets": 0.0,
        "fwd_bytes": 11968.0,
        "bwd_bytes": 0.0,
        "packets_per_second": 0.7450610790065986,
        "bytes_per_second": 202.6566134897948,
        "fwd_packet_length_mean": 272.0,
        "bwd_packet_length_mean": 0.0,
        "dst_port": 0.0,
        "protocol_tcp": 0.0,
        "protocol_udp": 0.0,
        "protocol_icmp": 0.0,
        "protocol_other": 1.0,
    },
    "T1498": {
        "duration_ms": 59833.561,
        "fwd_packets": 298.0,
        "bwd_packets": 298.0,
        "fwd_bytes": 168228.0,
        "bwd_bytes": 230574.0,
        "packets_per_second": 9.960964883905204,
        "bytes_per_second": 6665.18912354222,
        "fwd_packet_length_mean": 564.5234899328859,
        "bwd_packet_length_mean": 773.738255033557,
        "dst_port": 5060.0,
        "protocol_tcp": 0.0,
        "protocol_udp": 1.0,
        "protocol_icmp": 0.0,
        "protocol_other": 0.0,
    },
}
_ATTACK_PROFILE_RAW: dict[str, dict[str, float]] = {
    "T1190": {
        "dur": 8.904231,
        "spkts": 2.0,
        "dpkts": 800.0,
        "sbytes": 120.0,
        "dbytes": 60800.0,
        "rate": 90.06954109793423,
        "sttl": 62.0,
        "dttl": 252.0,
        "sload": 53.906956,
        "dload": 54557.43359,
        "sinpkt": 0.009,
        "dinpkt": 11.081117,
        "sjit": 0.0,
        "djit": 42.961195,
    },
    "T1110": {
        "dur": 1e-05,
        "spkts": 2.0,
        "dpkts": 0.0,
        "sbytes": 104.0,
        "dbytes": 0.0,
        "rate": 199999.99999999997,
        "sttl": 254.0,
        "dttl": 0.0,
        "sload": 41600000.0,
        "dload": 0.0,
        "sinpkt": 0.01,
        "dinpkt": 0.0,
        "sjit": 0.0,
        "djit": 0.0,
    },
    "T1046": {
        "dur": 59.055561,
        "spkts": 44.0,
        "dpkts": 0.0,
        "sbytes": 11968.0,
        "dbytes": 0.0,
        "rate": 0.7450610790065986,
        "sttl": 254.0,
        "dttl": 0.0,
        "sload": 1584.40625,
        "dload": 0.0,
        "sinpkt": 1373.385125,
        "dinpkt": 0.0,
        "sjit": 1665.184375,
        "djit": 0.0,
    },
    "T1498": {
        "dur": 59.833561,
        "spkts": 298.0,
        "dpkts": 298.0,
        "sbytes": 168228.0,
        "dbytes": 230574.0,
        "rate": 9.960964883905204,
        "sttl": 254.0,
        "dttl": 60.0,
        "sload": 22417.38477,
        "dload": 30725.36523,
        "sinpkt": 199.909547,
        "dinpkt": 201.078859,
        "sjit": 249.509641,
        "djit": 249.842109,
    },
}


def _stored_profile(canonical: Mapping[str, float], raw: Mapping[str, float]) -> dict[str, float]:
    """Keep the canonical contract and the raw DNN columns on one stored row."""
    stored = {name: float(canonical[name]) for name in CANONICAL_14_FEATURES}
    stored.update({name: float(raw[name]) for name in _DNN_FEATURES})
    return stored


def _benign_study_profile() -> dict[str, float]:
    return _stored_profile(_BENIGN_ROW1_CANONICAL, _BENIGN_ROW1_RAW)


def _attack_study_profile(technique_id: str) -> dict[str, float]:
    if technique_id in _ATTACK_PROFILE_CANONICAL and technique_id in _ATTACK_PROFILE_RAW:
        return _stored_profile(
            _ATTACK_PROFILE_CANONICAL[technique_id],
            _ATTACK_PROFILE_RAW[technique_id],
        )
    report = _read_dnn_evaluation_report(_console_repo_root())
    vectors = report.get("scenario_vectors") if isinstance(report, dict) else None
    item = vectors.get(technique_id) if isinstance(vectors, dict) else None
    canonical = item.get("canonical_features") if isinstance(item, dict) else None
    raw = item.get("raw_features") if isinstance(item, dict) else None
    if isinstance(canonical, Mapping) and isinstance(raw, Mapping):
        if all(name in canonical for name in CANONICAL_14_FEATURES) and all(
            name in raw for name in _DNN_FEATURES
        ):
            return _stored_profile(canonical, raw)
    return _stored_profile(
        _ATTACK_PROFILE_CANONICAL[technique_id],
        _ATTACK_PROFILE_RAW[technique_id],
    )


def _lab_scenario_provenance(port: int, protocol: str) -> dict[str, Any]:
    """RFC1918 lab pair used by the four labeled scenario replays."""
    return {
        "entity_namespace_id": "lab:edge-01",
        "src_entity_id": "10.0.0.4",
        "dst_entity_id": "10.0.0.5",
        "protocol": protocol,
        "service_or_port": str(port),
        "clock_synchronized": True,
    }


def _range_scenario_provenance(port: int, protocol: str) -> dict[str, Any]:
    """Bind seeded attack rows to the live cyber-range endpoints when the range is up."""
    return {
        "entity_namespace_id": "lab:range-bridge-01",
        "src_entity_id": RANGE_CONTAINMENT_SOURCE,
        "dst_entity_id": RANGE_VICTIM_ADDRESS,
        "protocol": protocol,
        "service_or_port": str(port),
        "clock_synchronized": True,
    }


def _pytest_isolates_live_range() -> bool:
    """Unit tests must not hit a live Docker range unless explicitly opted in."""
    if not os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    return os.environ.get("THREATFUSION_ALLOW_LIVE_RANGE") != "1"


def _range_lab_active() -> bool:
    """True when the private range attacker and victim containers are running."""
    if _pytest_isolates_live_range():
        return False
    return _container_is_running(RANGE_VICTIM_CONTAINER) and _container_is_running(
        RANGE_ATTACKER_CONTAINER
    )


def _scenario_provenance(port: int, protocol: str) -> dict[str, Any]:
    """Use live-range endpoints when the range is active; otherwise the offline lab pair."""
    if _range_lab_active():
        return _range_scenario_provenance(port, protocol)
    return _lab_scenario_provenance(port, protocol)


def _seed_scenario_provenance(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Bind a seeded scenario using its stored transport metadata."""
    protocol = str(spec.get("protocol") or ("tcp" if int(spec.get("protocol_tcp") or 0) else "udp"))
    port = int(spec["dst_port"])
    return _scenario_provenance(port, protocol)


# The technique id is the scenario label. The frozen forest does not emit it.
# Provenance is resolved at seed time via _scenario_provenance so a live range
# binds T1046/T1110/T1190/T1498 rows to 172.29.0.10 -> 172.29.0.20.
LIVE_SCENARIO_REPLAYS: tuple[dict[str, Any], ...] = (
    {
        "scenario_id": "web_exploit",
        "title": "Web exploit replay",
        "scenario_label": "T1190",
        "dst_port": 443,
        "protocol_tcp": 0,
        "protocol_udp": 1,
        "protocol": "udp",
    },
    {
        "scenario_id": "ssh_brute",
        "title": "SSH brute replay",
        "scenario_label": "T1110",
        "dst_port": 22,
        "protocol_tcp": 0,
        "protocol_udp": 1,
        "protocol": "udp",
    },
    {
        "scenario_id": "internal_recon",
        "title": "Internal recon replay",
        "scenario_label": "T1046",
        "dst_port": 445,
        "protocol_tcp": 0,
        "protocol_udp": 1,
        "protocol": "udp",
        "guard_value": "10.0.0.4",
    },
    {
        "scenario_id": "benign_false_alarm",
        "title": "Benign false alarm",
        "scenario_label": None,
        "dst_port": 8080,
        "protocol_tcp": 1,
        "protocol_udp": 0,
        "protocol": "tcp",
    },
)


def constitutional_health(repo_root: Path) -> dict[str, Any]:
    """Run the boundary preflight and the seven repository-truth checks.

    The digest list is the supply-chain result. A dirty worktree fails check 1.
    """
    from threatfusion.evaluation.boundary_preflight import run_boundary_preflight
    from threatfusion.evaluation.repo_truth_audit import run_repository_truth_audit

    boundary = run_boundary_preflight(active=repo_root, venv=repo_root / "threatfusion-venv")
    audit = run_repository_truth_audit(repo_root)
    digests = {
        name: {
            "sha256": entry.get("actual_sha256") or entry.get("expected_sha256"),
            "verified": entry.get("matched") is True,
        }
        for name, entry in audit.model_digests.items()
    }
    return {
        "schema_version": "live_constitutional_health_v1",
        "evidence_state": (
            "verified" if audit.all_checks_passed and boundary.passed else "unavailable"
        ),
        "boundary_verdict": boundary.decision_verdict,
        "truth_verdict": audit.decision_verdict,
        "checks_passed": sum(1 for check in audit.checks if check.passed),
        "checks_total": len(audit.checks),
        "checks": [
            {"check_id": check.check_id, "name": check.name, "passed": check.passed}
            for check in audit.checks
        ],
        "model_digests": digests,
        "receipt_sha256": audit.receipt_digest,
        "production_fusion_enabled": False,
        "tf_008_through_tf_011": "open",
        "containment_executed": False,
    }


def _scenario_case_title(spec: Mapping[str, Any]) -> str:
    label = spec.get("scenario_label")
    title = str(spec.get("title") or "")
    if label is None:
        return title
    return f"{title} (scenario label {label})"


def _reuse_scenario_row(
    db_path: Path, title: str, provenance: Mapping[str, Any]
) -> sqlite3.Row | None:
    """Keep one stored scenario row and bind it to the current lab or range endpoints."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE live_flows
            SET src_entity_id = ?,
                dst_entity_id = ?,
                entity_namespace_id = COALESCE(?, entity_namespace_id),
                flow_protocol = ?,
                service_or_port = ?
            WHERE source_label = 'live_scenario_replay' AND case_title = ?
            """,
            (
                provenance.get("src_entity_id"),
                provenance.get("dst_entity_id"),
                provenance.get("entity_namespace_id"),
                provenance.get("protocol"),
                provenance.get("service_or_port"),
                title,
            ),
        )
        kept = conn.execute(
            """
            SELECT flow_id, decision, reason, rf_attack_probability, evidence_state,
                   model_sha256, campaign_id, case_title, src_entity_id, dst_entity_id,
                   service_or_port, playbook_id
            FROM live_flows
            WHERE source_label = 'live_scenario_replay' AND case_title = ?
            ORDER BY flow_id ASC
            LIMIT 1
            """,
            (title,),
        ).fetchone()
        if kept is None:
            return None
        conn.execute(
            """
            DELETE FROM live_flows
            WHERE source_label = 'live_scenario_replay'
              AND case_title = ?
              AND flow_id != ?
            """,
            (title, int(kept["flow_id"])),
        )
    return kept


def _store_candidate_playbook(db_path: Path, flow_id: int, playbook_id: str | None) -> None:
    if not playbook_id:
        return
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE live_flows
            SET playbook_id = ?
            WHERE flow_id = ?
              AND (playbook_id IS NULL OR TRIM(playbook_id) = '')
            """,
            (playbook_id, flow_id),
        )


def _attach_candidate_playbooks(flows: list[dict[str, Any]]) -> None:
    """Expose a candidate playbook on Attack rows. This does not verify the hash chain."""
    for row in flows:
        if str(row.get("playbook_id") or "").strip():
            continue
        playbook = candidate_playbook_id(
            str(row.get("decision") or ""),
            _scenario_technique_id(row),
        )
        if playbook:
            row["playbook_id"] = playbook


def _refresh_scenario_score(
    db_path: Path,
    flow_id: int,
    features: Mapping[str, float],
    repo_root: Path,
) -> dict[str, Any]:
    """Replace a seeded scenario row with the current verified 14-feature profile."""
    score = score_canonical_flow(features, repo_root=repo_root)
    feature_payload = {name: features.get(name) for name in CANONICAL_14_FEATURES}
    for name in _DNN_FEATURES:
        if name in features:
            feature_payload[name] = features[name]
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE live_flows
            SET features_json = ?, rf_attack_probability = ?, decision = ?,
                evidence_state = ?, reason = ?, model_sha256 = ?
            WHERE flow_id = ?
            """,
            (
                json.dumps(feature_payload),
                score.get("rf_attack_probability"),
                str(score.get("decision") or ""),
                str(score.get("evidence_state") or ""),
                str(score.get("reason") or ""),
                str(score.get("model_sha256") or ""),
                flow_id,
            ),
        )
    return score


def replay_live_scenarios(
    db_path: Path,
    *,
    repo_root: Path,
    model: Any | None = None,
    supply_verified: bool | None = None,
    actor_id: str | None = None,
) -> dict[str, Any]:
    """Score four labeled scenarios with the frozen Random Forest and store them.

    The technique id is stored as a scenario label. It is not a model output.
    The internal-recon row asks the private-IP guard and does not perform a lookup.
    A second call reuses the four canonical rows instead of inserting copies.
    """
    if actor_id is not None:
        refused_role = _refuse_soar_role(db_path, actor_id)
        if refused_role is not None:
            refused_role["schema_version"] = "live_campaign_replay_v1"
            return refused_role
    created = datetime.now(UTC).isoformat()
    campaign_id = "campaign_live_scenarios:" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    stored: list[dict[str, Any]] = []
    inserted = 0
    for spec in LIVE_SCENARIO_REPLAYS:
        label = spec["scenario_label"]
        title = _scenario_case_title(spec)
        provenance = _seed_scenario_provenance(spec)
        existing = _reuse_scenario_row(db_path, title, provenance)
        if existing is None:
            if spec["scenario_id"] == "benign_false_alarm":
                features = _range_vector_features("BENIGN_WEB") or _benign_study_profile()
            else:
                features = _attack_study_profile(str(spec["scenario_label"]))
            score = score_canonical_flow(
                features,
                repo_root=repo_root,
                model=model,
                supply_verified=supply_verified,
            )
            row = persist_scored_flow(
                db_path,
                features,
                score,
                campaign_id=campaign_id,
                source_label="live_scenario_replay",
                case_title=title,
                provenance=provenance,
            )
            inserted += 1
            decision = str(row.get("decision") or "")
            flow_id = int(row["flow_id"])
            src_entity = provenance.get("src_entity_id")
            dst_entity = provenance.get("dst_entity_id")
            service = provenance.get("service_or_port")
            reason = row.get("reason")
            probability = row.get("rf_attack_probability")
            evidence_state = row.get("evidence_state")
            model_sha = row.get("model_sha256")
            row_campaign = campaign_id
        else:
            if spec["scenario_id"] == "benign_false_alarm":
                features = _range_vector_features("BENIGN_WEB") or _benign_study_profile()
            else:
                features = _attack_study_profile(str(spec["scenario_label"]))
            refreshed = _refresh_scenario_score(
                db_path, int(existing["flow_id"]), features, repo_root
            )
            decision = str(refreshed.get("decision") or existing["decision"] or "")
            flow_id = int(existing["flow_id"])
            src_entity = existing["src_entity_id"]
            dst_entity = existing["dst_entity_id"]
            service = existing["service_or_port"]
            reason = refreshed.get("reason") or existing["reason"]
            probability = refreshed.get("rf_attack_probability")
            evidence_state = refreshed.get("evidence_state") or existing["evidence_state"]
            model_sha = refreshed.get("model_sha256") or existing["model_sha256"]
            row_campaign = existing["campaign_id"] or campaign_id
        playbook = candidate_playbook_id(decision, label if isinstance(label, str) else None)
        _store_candidate_playbook(db_path, flow_id, playbook)
        src_entity = provenance.get("src_entity_id") or src_entity
        dst_entity = provenance.get("dst_entity_id") or dst_entity
        service = provenance.get("service_or_port") or service
        row = {
            "flow_id": flow_id,
            "decision": decision,
            "reason": reason,
            "rf_attack_probability": probability,
            "evidence_state": evidence_state,
            "model_sha256": model_sha,
            "campaign_id": row_campaign,
            "scenario_id": spec["scenario_id"],
            "scenario_label": label,
            "case_title": title,
            "src_entity_id": src_entity,
            "dst_entity_id": dst_entity,
            "service_or_port": service,
            "playbook_id": playbook,
            "production_fusion_enabled": False,
        }
        guard_value = spec.get("guard_value")
        if isinstance(guard_value, str) or spec["scenario_id"] == "internal_recon":
            probe = str(src_entity or guard_value or "")
            if probe:
                status, guard = private_ip_guard_response(probe)
                row["misp_guard_status"] = status
                row["private_ip_guard_triggered"] = guard.get("private_ip_guard_triggered")
                row["external_lookup_performed"] = False
        stored.append(row)
    if inserted:
        with _connect(db_path) as conn:
            conn.execute(
                """
                INSERT INTO live_campaigns (
                    campaign_id, title, source_label, created_at_utc, member_count
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    campaign_id,
                    "Four-scenario live replay",
                    "live_scenario_replay",
                    created,
                    inserted,
                ),
            )
    return {
        "schema_version": "live_scenario_replay_v1",
        "evidence_state": "verified" if stored else "unavailable",
        "reason": "scenarios_scored_by_frozen_random_forest",
        "campaign_id": campaign_id,
        "source_label": "live_scenario_replay",
        "production_fusion_enabled": False,
        "execution_authorized": False,
        "containment_executed": False,
        "ae_changes_alert_decision": False,
        "member_count": len(stored),
        "flows": stored,
    }


seed_default_scenarios = replay_live_scenarios


_NOTABLE_BRIDGE_EVENT_ID = (
    "suricata_flow_v1:" + hashlib.sha256(b"threatfusion-seed-notable-bridge-v1").hexdigest()
)


def _queue_has_recorded_attack(db_path: Path) -> bool:
    if not db_path.is_file():
        return False
    with _connect(db_path) as conn:
        row = conn.execute("""
            SELECT 1 FROM live_flows
            WHERE decision = 'Attack'
              AND source_label IN ('recorded_unsw_nb15', 'live_scenario_replay')
            LIMIT 1
            """).fetchone()
    return row is not None


def _queue_has_notable_bridge(db_path: Path) -> bool:
    if not db_path.is_file():
        return False
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT 1 FROM live_flows
            WHERE source_label = ?
              AND decision != 'Attack'
            LIMIT 1
            """,
            (SENSOR_BRIDGE_SOURCE,),
        ).fetchone()
    return row is not None


def ensure_recorded_attack_row(
    db_path: Path,
    *,
    repo_root: Path,
    model: Any | None = None,
    supply_verified: bool | None = None,
) -> dict[str, Any]:
    """Store one frozen-forest Attack row when the queue has none.

    Existing rows stay. A recorded UNSW study vector is preferred. The labeled
    web-exploit scenario is the fallback when those vectors do not score Attack.
    """
    if _queue_has_recorded_attack(db_path):
        return {
            "present": True,
            "seeded": False,
            "reason": "recorded_attack_already_stored",
            "production_fusion_enabled": False,
        }
    from threatfusion.evaluation.study_runner import STUDY_TRIAGE_CASES

    campaign_id = "campaign_recorded_attack:" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    created = datetime.now(UTC).isoformat()
    for case in STUDY_TRIAGE_CASES:
        if case.source != "recorded_unsw_nb15":
            continue
        features = {name: float(case.raw_features_14[name]) for name in CANONICAL_14_FEATURES}
        score = score_canonical_flow(
            features,
            repo_root=repo_root,
            model=model,
            supply_verified=supply_verified,
        )
        if (
            score.get("decision") != "Attack"
            or score.get("reason") != "frozen_random_forest_scored"
        ):
            continue
        persist_scored_flow(
            db_path,
            features,
            score,
            campaign_id=campaign_id,
            source_label="recorded_unsw_nb15",
            case_title=case.title,
        )
        with _connect(db_path) as conn:
            conn.execute(
                """
                INSERT INTO live_campaigns (
                    campaign_id, title, source_label, created_at_utc, member_count
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (campaign_id, case.title, "recorded_unsw_nb15", created, 1),
            )
        return {
            "present": True,
            "seeded": True,
            "reason": "recorded_attack_seeded",
            "source_label": "recorded_unsw_nb15",
            "decision": "Attack",
            "production_fusion_enabled": False,
        }
    spec = next(item for item in LIVE_SCENARIO_REPLAYS if item["scenario_id"] == "web_exploit")
    features = _attack_study_profile(str(spec["scenario_label"]))
    score = score_canonical_flow(
        features,
        repo_root=repo_root,
        model=model,
        supply_verified=supply_verified,
    )
    if score.get("decision") != "Attack" or score.get("reason") != "frozen_random_forest_scored":
        return {
            "present": False,
            "seeded": False,
            "reason": str(score.get("reason") or "recorded_attack_not_scored"),
            "production_fusion_enabled": False,
        }
    title = f"{spec['title']} (scenario label {spec['scenario_label']})"
    persist_scored_flow(
        db_path,
        features,
        score,
        campaign_id=campaign_id,
        source_label="live_scenario_replay",
        case_title=title,
        provenance=_seed_scenario_provenance(spec),
    )
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO live_campaigns (
                campaign_id, title, source_label, created_at_utc, member_count
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (campaign_id, title, "live_scenario_replay", created, 1),
        )
    return {
        "present": True,
        "seeded": True,
        "reason": "recorded_attack_seeded",
        "source_label": "live_scenario_replay",
        "decision": "Attack",
        "production_fusion_enabled": False,
    }


def ensure_notable_bridge_row(
    db_path: Path,
    *,
    repo_root: Path,
    model: Any | None = None,
    supply_verified: bool | None = None,
) -> dict[str, Any]:
    """Store one Benign lab-pair bridge row when the queue has no non-Attack bridge row.

    The frozen forest still makes the decision. No Suricata signature is invented.
    An existing notable bridge row is left in place.
    """
    if _queue_has_notable_bridge(db_path):
        return {
            "present": True,
            "seeded": False,
            "reason": "notable_bridge_already_stored",
            "production_fusion_enabled": False,
        }
    features = _benign_study_profile()
    provenance = {
        "entity_namespace_id": SENSOR_BRIDGE_NAMESPACE,
        "src_entity_id": RANGE_CONTAINMENT_SOURCE,
        "dst_entity_id": RANGE_VICTIM_ADDRESS,
        "protocol": "tcp",
        "service_or_port": "80",
        "clock_synchronized": True,
    }
    observation = {
        "proto": "tcp",
        "src_ip": RANGE_CONTAINMENT_SOURCE,
        "src_port": 44120,
        "dst_ip": RANGE_VICTIM_ADDRESS,
        "dst_port": 80,
        "signature": None,
    }
    stored = record_suricata_bridge_flow(
        db_path,
        features,
        repo_root=repo_root,
        provenance=provenance,
        sensor_observation=observation,
        source_event_id=_NOTABLE_BRIDGE_EVENT_ID,
        model=model,
        supply_verified=supply_verified,
    )
    present = (
        stored.get("source_label") == SENSOR_BRIDGE_SOURCE and stored.get("decision") != "Attack"
    )
    return {
        "present": present,
        "seeded": present and stored.get("duplicate") is not True,
        "reason": (
            "notable_bridge_seeded"
            if present
            else str(stored.get("reason") or "notable_bridge_refused")
        ),
        "decision": stored.get("decision"),
        "production_fusion_enabled": False,
    }


def replay_supplied_flows(
    db_path: Path,
    flows: list[Any],
    *,
    repo_root: Path,
    model: Any | None = None,
    supply_verified: bool | None = None,
    actor_id: str | None = None,
) -> dict[str, Any]:
    """Score caller-supplied flows, store their timestamps and entity keys, and return them.

    The frozen Random Forest still makes the decision. Entity keys are stored only
    when the caller supplies them.
    """
    if actor_id is not None:
        refused_role = _refuse_soar_role(db_path, actor_id)
        if refused_role is not None:
            refused_role["schema_version"] = "live_campaign_replay_v1"
            return refused_role
    stored: list[dict[str, Any]] = []
    for item in flows:
        if not isinstance(item, Mapping):
            continue
        features = item.get("features")
        if not isinstance(features, Mapping):
            continue
        observed = item.get("observed_at_utc")
        if isinstance(observed, str) and _coerce_observed_at(observed) is None:
            return {
                "schema_version": "live_campaign_replay_v1",
                "evidence_state": "unavailable",
                "reason": "invalid_observed_at",
                "production_fusion_enabled": False,
                "execution_authorized": False,
                "member_count": 0,
                "flows": [],
            }
    for item in flows:
        if not isinstance(item, Mapping):
            continue
        features = item.get("features")
        if not isinstance(features, Mapping):
            continue
        provenance = item.get("provenance")
        score = score_canonical_flow(
            features,
            repo_root=repo_root,
            model=model,
            supply_verified=supply_verified,
        )
        stored.append(
            persist_scored_flow(
                db_path,
                features,
                score,
                campaign_id="campaign_replayed_flows",
                source_label="replayed_flow",
                case_title="Replayed flow",
                observed_at_utc=(
                    item.get("observed_at_utc")
                    if isinstance(item.get("observed_at_utc"), str)
                    else None
                ),
                provenance=provenance if isinstance(provenance, Mapping) else None,
            )
        )
    return {
        "schema_version": "live_campaign_replay_v1",
        "evidence_state": "verified" if stored else "unavailable",
        "reason": "supplied_flows_scored_by_frozen_random_forest",
        "production_fusion_enabled": False,
        "execution_authorized": False,
        "ae_changes_alert_decision": False,
        "changes_model_weights": False,
        "member_count": len(stored),
        "flows": stored,
    }


def _annotate_soar_state(row: dict[str, Any]) -> None:
    """Expose the stored ledger state on the live snapshot as playbook and SOAR state."""
    raw = str(row.get("ledger_state") or "").strip()
    state = raw or "pending_approval"
    row["playbook_state"] = state
    row["soar_state"] = state


def _snapshot_chain_status(soar_db_path: Path | None) -> str:
    """Verified means a non-empty intact hash chain. Missing and empty stay unavailable."""
    if soar_db_path is None or not Path(soar_db_path).is_file():
        return "unavailable"
    repository = SoarPlaybookSqliteRepository(soar_db_path)
    try:
        chain_ok, message = repository.verify_audit_chain_integrity(require_non_empty=True)
    except (sqlite3.Error, OSError, KeyError, ValueError):
        return "unavailable"
    if message == "empty ledger":
        return "unavailable"
    if chain_ok:
        return "verified"
    return "invalid"


def _snapshot_operator_enrollment() -> dict[str, Any]:
    """Display enrollment for the lab approver. Write routes still require a presented cert."""
    directory = os.environ.get("THREATFUSION_OPERATOR_POLICY_DIR", "").strip()
    if not directory:
        return {"enrollment_state": "absent", "operator_auth_label": ""}
    from threatfusion.operations.human_credentials import active_fingerprint

    fingerprint = active_fingerprint(Path(directory), "lab_operator")
    if not fingerprint:
        return {"enrollment_state": "absent", "operator_auth_label": ""}
    return {
        "enrollment_state": "enrolled",
        "operator_id": "lab_operator",
        "certificate_subject": "/CN=lab_operator",
        "operator_auth_label": "Session Auth (Tier-3 RBAC · Lab HTTP)",
        "identity_verified": False,
    }


def get_live_snapshot(
    db_path: Path,
    *,
    incidents_db_path: Path | None = None,
    soar_db_path: Path | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Return the live queue with playbook_state and soar_state on each flow and incident."""
    return list_live_campaigns(
        db_path,
        incidents_db_path=incidents_db_path,
        soar_db_path=soar_db_path,
        limit=limit,
    )


def _receipt_from_ledger(
    repository: SoarPlaybookSqliteRepository, playbook_id: str
) -> dict[str, Any]:
    chain_ok, chain_message = repository.verify_audit_chain_integrity(
        playbook_id, require_non_empty=True
    )
    entries = repository.list_audit_entries(playbook_id)
    approval = next(
        (entry for entry in reversed(entries) if entry.action == "analyst_approve"), None
    )
    entry_hash = approval.entry_sha256 if approval is not None else ""
    prev_hash = approval.prev_entry_sha256 if approval is not None else ""
    linked = bool(_SHA256_HEX.fullmatch(entry_hash) and _SHA256_HEX.fullmatch(prev_hash))
    verified = bool(chain_ok and linked and approval is not None)
    return {
        "evidence_state": "verified" if verified else "unavailable",
        "audit_chain_verified": verified,
        "chain_message": chain_message,
        "playbook_id": playbook_id,
        "entry_sha256": entry_hash if verified else "",
        "prev_entry_sha256": prev_hash if verified else "",
        "ledger_state": "approved" if verified else "pending_approval",
        "operator_state": "approved_local" if verified else "pending_approval",
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
    }


def _store_flow_receipt(db_path: Path, flow_id: int, receipt: Mapping[str, Any]) -> None:
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE live_flows
            SET playbook_id = ?, ledger_state = ?, entry_sha256 = ?,
                prev_entry_sha256 = ?, audit_chain_verified = ?
            WHERE flow_id = ?
            """,
            (
                receipt.get("playbook_id"),
                receipt.get("ledger_state"),
                receipt.get("entry_sha256"),
                receipt.get("prev_entry_sha256"),
                1 if receipt.get("audit_chain_verified") else 0,
                flow_id,
            ),
        )


def operator_stamp(
    actor_id: str, policy_dir: Path | None, presented_fingerprint: str | None = None
) -> dict[str, Any]:
    """Stamp a verified operator only when this request presents a matching certificate.

    An empty fingerprint is plain HTTP without a TLS peer certificate. Enrollment
    on disk is not a substitute for that presentation.
    """
    from threatfusion.operations.human_credentials import verify_operator_identity

    presented = presented_fingerprint.strip() if isinstance(presented_fingerprint, str) else ""
    author = actor_id.strip()
    if not presented:
        enrolled = False
        if policy_dir is not None and author:
            from threatfusion.operations.human_credentials import active_fingerprint

            enrolled = active_fingerprint(policy_dir, author) is not None
        return {
            "operator_id": "",
            "cert_sha256_prefix": "",
            "identity_verified": False,
            "identity_label": "unverified_local_label",
            "enrollment_state": "enrolled" if enrolled else "absent",
            "certificate_subject": f"/CN={author}" if enrolled else "",
        }
    stamp = verify_operator_identity(policy_dir, actor_id, presented)
    verified = bool(stamp["identity_verified"])
    return {
        "operator_id": stamp["operator_id"],
        "cert_sha256_prefix": stamp["cert_sha256_prefix"],
        "identity_verified": verified,
        "identity_label": stamp["identity_label"],
        "enrollment_state": "enrolled" if verified else "absent",
        "certificate_subject": f"/CN={stamp['operator_id']}" if verified else "",
    }


def _store_operator_stamp(db_path: Path, flow_id: int, stamp: Mapping[str, Any]) -> None:
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE live_flows
            SET operator_id = ?, cert_sha256_prefix = ?,
                identity_verified = ?, identity_label = ?
            WHERE flow_id = ?
            """,
            (
                stamp.get("operator_id") or None,
                stamp.get("cert_sha256_prefix") or None,
                1 if stamp.get("identity_verified") else 0,
                stamp.get("identity_label") or "unverified_local_label",
                flow_id,
            ),
        )


def enroll_lab_operator(directory: Path, actor_id: str) -> dict[str, Any]:
    """Issue a short-lived lab client certificate and enroll its fingerprint."""
    import subprocess
    import tempfile

    from threatfusion.api.analyst_tls_service import ANALYST_URI_PREFIX
    from threatfusion.operations import human_credentials as policy
    from threatfusion.operations.commercial_hardening import threatfusion_environment
    from threatfusion.schemas.analyst_state import valid_actor_id

    if threatfusion_environment() == "production":
        return {
            "error": "lab_enrollment_disabled_in_production",
            "reason": "lab_enrollment_disabled_in_production",
            "evidence_state": "unavailable",
            "identity_verified": False,
            "identity_label": "unverified_local_label",
            "operator_id": "",
            "cert_sha256_prefix": "",
            "production_fusion_enabled": False,
            "http_status": 403,
        }

    actor = actor_id.strip()
    refused = {
        "evidence_state": "unavailable",
        "identity_verified": False,
        "identity_label": "unverified_local_label",
        "operator_id": "",
        "cert_sha256_prefix": "",
    }
    if actor == "analyst_a" or not valid_actor_id(actor):
        refused["reason"] = "actor_rejected"
        return refused
    try:
        policy.init_policy_directory(directory)
    except policy.CredentialPolicyError:
        refused["reason"] = "policy_directory_rejected"
        return refused
    existing = policy.active_fingerprint(directory, actor)
    if existing:
        stamp = operator_stamp(actor, directory, existing)
        stamp["evidence_state"] = "verified"
        stamp["reason"] = "already_enrolled"
        return stamp
    try:
        with tempfile.TemporaryDirectory(prefix="tf-lab-operator-") as tmp:
            folder = Path(tmp)
            ca_cert, ca_key = folder / "ca.pem", folder / "ca.key"
            cert, key = folder / "client.pem", folder / "client.key"
            request, extension = folder / "client.csr", folder / "client.ext"
            extension.write_text(
                "basicConstraints=CA:FALSE\n"
                "keyUsage=digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=clientAuth\n"
                f"subjectAltName=URI:{ANALYST_URI_PREFIX}{actor}\n",
                encoding="ascii",
            )
            commands = (
                (
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(ca_key),
                    "-out",
                    str(ca_cert),
                    "-days",
                    "30",
                    "-sha256",
                    "-subj",
                    f"/CN={actor}-lab-ca",
                ),
                (
                    "req",
                    "-new",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(key),
                    "-out",
                    str(request),
                    "-subj",
                    f"/CN={actor}",
                ),
                (
                    "x509",
                    "-req",
                    "-in",
                    str(request),
                    "-CA",
                    str(ca_cert),
                    "-CAkey",
                    str(ca_key),
                    "-CAcreateserial",
                    "-out",
                    str(cert),
                    "-days",
                    "30",
                    "-sha256",
                    "-extfile",
                    str(extension),
                ),
            )
            for command in commands:
                result = subprocess.run(
                    ["openssl", *command],
                    capture_output=True,
                    timeout=20,
                    check=False,
                )
                if result.returncode != 0:
                    refused["reason"] = "certificate_not_issued"
                    return refused
            policy_file = directory / policy.FILENAME
            if policy_file.is_file():
                policy.enroll(directory, cert, ca_cert, actor, create=False)
            else:
                policy.init(directory, cert, ca_cert, actor)
    except (policy.CredentialPolicyError, OSError, subprocess.TimeoutExpired):
        refused["reason"] = "enrollment_rejected"
        return refused
    fingerprint = policy.active_fingerprint(directory, actor)
    stamp = operator_stamp(actor, directory, fingerprint)
    if not stamp["identity_verified"]:
        refused["reason"] = "enrollment_rejected"
        return refused
    stamp["evidence_state"] = "verified"
    stamp["reason"] = "lab_operator_enrolled"
    return stamp


def publish_lab_enrollment(
    result: Mapping[str, Any], *, presented_fingerprint: str = ""
) -> dict[str, Any]:
    """Plain HTTP enrollment is a lab session. Verified requires a presented client cert."""
    published = dict(result)
    presented = str(presented_fingerprint or "").strip()
    enrolled = published.get("reason") in {"lab_operator_enrolled", "already_enrolled"}
    if presented and published.get("identity_verified") is True and enrolled:
        published["evidence_state"] = "verified"
        published.pop("verified_operator", None)
        return published
    if not enrolled:
        published["evidence_state"] = published.get("evidence_state") or "unavailable"
        published["identity_verified"] = False
        published.pop("verified_operator", None)
        return published
    published["evidence_state"] = "unverified_lab_session"
    published["identity_verified"] = False
    published["identity_label"] = "session_authenticated"
    published["operator_auth_label"] = _SESSION_AUTH_LABEL
    published["certificate_subject"] = ""
    published.pop("verified_operator", None)
    header = str(published.get("header_identity") or "")
    if not header or "verified mTLS" in header:
        published["header_identity"] = _DEFAULT_APPROVER_SESSION_HEADER
    return published


def _mark_playbook_approved(
    receipt: dict[str, Any], *, flow_id: int, candidate_id: str, already: bool
) -> None:
    """Publish an approved ledger row so Step 2 can unlock. Containment stays a later call."""
    receipt["reason"] = "already_approved" if already else "analyst_approved_local"
    receipt["flow_id"] = flow_id
    receipt["candidate_id"] = candidate_id
    receipt["playbook_state"] = "approved"
    receipt["soar_state"] = "approved"
    receipt["ledger_state"] = "approved"
    receipt["execution_authorized"] = True
    receipt["containment_executed"] = False
    receipt["production_fusion_enabled"] = False
    receipt["http_status"] = 200
    receipt["operator_message"] = (
        "Playbook already approved in HMAC-SHA256 ledger — ready for Step 2 (n8n Dispatch)."
        if already
        else (
            "PLAYBOOK APPROVED — Signed into HMAC-SHA256 ledger by active SOC Approver. "
            "Step 2 (n8n Dispatch) is now unlocked."
        )
    )


def approve_live_soar(
    live_db_path: Path,
    soar_db_path: Path,
    *,
    flow_id: int,
    actor_id: str,
    reason: str,
    policy_dir: Path | None = None,
    presented_fingerprint: str | None = None,
) -> dict[str, Any]:
    """Record analyst approval on the SOAR hash chain. Containment is not executed."""
    refused = {
        "schema_version": "live_soar_approval_v1",
        "evidence_state": "unavailable",
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
        "operator_state": "pending_approval",
        "entry_sha256": "",
        "prev_entry_sha256": "",
    }
    author = actor_id.strip()
    decision_reason = reason.strip()
    if flow_id <= 0 or not author or not decision_reason:
        refused["reason"] = "approval_incomplete"
        return refused
    refused_role = _refuse_soar_role(live_db_path, author)
    if refused_role is not None:
        refused_role["schema_version"] = "live_soar_approval_v1"
        refused_role["operator_state"] = "pending_approval"
        refused_role["entry_sha256"] = ""
        refused_role["prev_entry_sha256"] = ""
        return refused_role
    if not live_db_path.is_file():
        refused["reason"] = "flow_not_stored"
        return refused
    with _connect(live_db_path) as conn:
        row = conn.execute(
            """
            SELECT flow_id, decision, observed_at_utc, entity_namespace_id,
                   src_entity_id, dst_entity_id, flow_protocol, service_or_port,
                   clock_synchronized
            FROM live_flows
            WHERE flow_id = ?
            """,
            (flow_id,),
        ).fetchone()
    if row is None:
        refused["reason"] = "flow_not_stored"
        return refused
    if str(row["decision"] or "") != "Attack":
        refused["reason"] = "benign_flow_approval_blocked"
        refused["http_status"] = 403
        return refused
    from threatfusion.operations.human_credentials import active_fingerprint

    if policy_dir is None or active_fingerprint(policy_dir, author) is None:
        refused["reason"] = "operator_not_enrolled"
        refused["http_status"] = 403
        return refused
    presented = presented_fingerprint.strip() if isinstance(presented_fingerprint, str) else ""
    stamp = operator_stamp(author, policy_dir, presented if presented else None)
    if not presented or stamp.get("identity_verified") is not True:
        refused.update(stamp)
        refused["reason"] = "operator_identity_unverified"
        refused["http_status"] = 403
        refused["execution_authorized"] = False
        refused["evidence_state"] = "unavailable"
        return refused
    candidate_id = f"live_flow:{flow_id}"
    repository = SoarPlaybookSqliteRepository(soar_db_path)
    chain_ok, chain_message = repository.verify_audit_chain_integrity(require_non_empty=True)
    if not chain_ok and chain_message != "empty ledger":
        refused["reason"] = "audit_chain_tampered"
        refused["chain_message"] = chain_message
        refused["http_status"] = 409
        return refused
    engine = ApprovalGatedSoarEngine(repository)
    existing = repository.list_records_for_candidate(candidate_id)
    if (
        existing
        and max(existing, key=lambda record: (record.version, record.updated_at_utc)).state
        == "rejected"
    ):
        refused["reason"] = "playbook_already_rejected"
        refused["http_status"] = 403
        return refused
    if any(record.state == "executed_simulated" for record in existing):
        refused["reason"] = "containment_already_active"
        refused["http_status"] = 409
        return refused
    approved = next((record for record in reversed(existing) if record.state == "approved"), None)
    if approved is not None:
        receipt = _receipt_from_ledger(repository, approved.playbook_id)
        receipt["schema_version"] = "live_soar_approval_v1"
        _mark_playbook_approved(receipt, flow_id=flow_id, candidate_id=candidate_id, already=True)
        chain_ok, chain_message = repository.verify_audit_chain_integrity(require_non_empty=True)
        if not chain_ok:
            refused["reason"] = "audit_chain_invalid"
            refused["chain_message"] = chain_message
            return refused
        _store_flow_receipt(live_db_path, flow_id, receipt)
        _store_operator_stamp(live_db_path, flow_id, stamp)
        receipt.update(stamp)
        rewrite_copilot_section_five(
            flow_id,
            live_db_path,
            execution_authorized=True,
            soar_receipt_status="approved",
        )
        return receipt
    provenance = None
    src_entity = str(row["src_entity_id"] or "").strip()
    dst_entity = str(row["dst_entity_id"] or "").strip()
    if src_entity and dst_entity:
        from threatfusion.alerts.correlation_engine import EntityProvenanceContract

        try:
            provenance = EntityProvenanceContract(
                entity_namespace_id=row["entity_namespace_id"],
                clock_synchronized=row["clock_synchronized"] == 1,
                src_entity_id=src_entity,
                dst_entity_id=dst_entity,
                protocol=row["flow_protocol"],
                service_or_port=row["service_or_port"],
                observed_at_utc=row["observed_at_utc"],
                address_reuse_or_nat=False,
                max_clock_skew_seconds=0.0,
            )
        except (TypeError, ValueError):
            provenance = None
    has_rolled_back = any(record.state == "rolled_back" for record in existing)
    pending = (
        None
        if has_rolled_back
        else next(
            (
                record
                for record in reversed(existing)
                if record.state == "pending_approval"
                and record.action_type != "capture_pcaps_on_victim_sensor"
            ),
            None,
        )
    )
    try:
        if pending is None:
            created = engine.recommend_actions_for_alert(candidate_id, provenance)
            pending = created[0]
        updated = engine.decide_recommendation(
            pending.playbook_id,
            actor_id=author,
            decision="approve",
            reason=decision_reason,
            expected_version=pending.version,
        )
    except (SoarStateTransitionError, SoarOptimisticConcurrencyError, KeyError, ValueError) as exc:
        refused["reason"] = exc.__class__.__name__
        return refused
    receipt = _receipt_from_ledger(repository, updated.playbook_id)
    receipt["schema_version"] = "live_soar_approval_v1"
    if updated.state == "approved":
        _mark_playbook_approved(receipt, flow_id=flow_id, candidate_id=candidate_id, already=False)
    else:
        receipt["reason"] = "analyst_approved_local"
        receipt["flow_id"] = flow_id
        receipt["candidate_id"] = candidate_id
        receipt["ledger_state"] = updated.state
    chain_ok, _chain_message = repository.verify_audit_chain_integrity(require_non_empty=True)
    if not chain_ok:
        refused["reason"] = "audit_chain_invalid"
        refused["chain_message"] = _chain_message
        return refused
    _store_flow_receipt(live_db_path, flow_id, receipt)
    _store_operator_stamp(live_db_path, flow_id, stamp)
    receipt.update(stamp)
    rewrite_copilot_section_five(
        flow_id,
        live_db_path,
        execution_authorized=True,
        soar_receipt_status="approved",
    )
    return receipt


def _canonical_body(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _hmac_sha256(body: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _post_signed(
    url: str,
    body: bytes,
    signature: str,
    idem_key: str,
    *,
    tls_ca_cert: str | None = None,
) -> tuple[int, dict[str, Any]]:
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-ThreatFusion-Signature-256": signature,
            "X-Idempotency-Key": idem_key,
        },
        method="POST",
    )
    ssl_ctx = None
    if url.lower().startswith("https://"):
        import ssl

        ca_file = (tls_ca_cert or os.environ.get("THREATFUSION_TLS_CA_CERT") or "").strip()
        ssl_ctx = (
            ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
        )
    parsed_host = (urllib.parse.urlsplit(url).hostname or "").strip().lower()
    allowed_hosts: tuple[str, ...] = (
        (parsed_host,) if parsed_host in {"host.docker.internal", "threatfusion-callback"} else ()
    )
    try:
        with safe_urlopen(
            request,
            timeout=5.0,
            max_bytes=262_144,
            allowed_schemes=("https", "http"),
            allow_loopback=True,
            allowed_hosts=allowed_hosts,
            ssl_context=ssl_ctx,
        ) as response:
            raw = response.read().decode("utf-8")
            parsed = json.loads(raw) if raw else {}
            return response.status, parsed if isinstance(parsed, dict) else {}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(262_144).decode("utf-8", errors="replace")
        finally:
            exc.close()
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"error": "invalid_response"}
        return exc.code, parsed if isinstance(parsed, dict) else {}
    except (
        EgressBlockedError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError,
    ) as exc:
        return 0, {"error": exc.__class__.__name__}


_THEHIVE_CASE_ID_RE = re.compile(r"^case_[A-Za-z0-9_-]{1,64}$")


def validate_thehive_case_id(case_id: str) -> str:
    """Ensure TheHive case IDs match ^case_[A-Za-z0-9_-]{1,64}$ before storage or render."""
    cleaned = str(case_id or "").strip()
    if _THEHIVE_CASE_ID_RE.fullmatch(cleaned) is None:
        raise ValueError("invalid_thehive_case_id")
    return cleaned


def _store_callback_receipt(
    db_path: Path,
    flow_id: int,
    *,
    signature: str,
    case_id: str,
    mttr_seconds: float,
    execution_path: str,
    soar_receipt_status: str = "verified",
) -> None:
    validated_case_id = validate_thehive_case_id(case_id)
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE live_flows
            SET callback_signature = ?, thehive_case_id = ?, mttr_seconds = ?,
                callback_recorded = 1, execution_path = ?
            WHERE flow_id = ?
            """,
            (signature, validated_case_id, mttr_seconds, execution_path, flow_id),
        )
    rewrite_copilot_section_five(
        flow_id,
        db_path,
        execution_authorized=True,
        soar_receipt_status=soar_receipt_status,
    )


def _mark_execution_path(db_path: Path, flow_id: int, execution_path: str) -> None:
    if not db_path.is_file():
        return
    with _connect(db_path) as conn:
        conn.execute(
            "UPDATE live_flows SET execution_path = ? WHERE flow_id = ?",
            (execution_path, flow_id),
        )


def _n8n_result_dict(payload: Any) -> dict[str, Any]:
    if isinstance(payload, list) and payload:
        payload = payload[0]
    if isinstance(payload, dict) and isinstance(payload.get("json"), dict):
        payload = payload["json"]
    return payload if isinstance(payload, dict) else {}


LOCAL_CONTRACT_FALLBACK = "local_contract_fallback"
N8N_LIVE_CONTAINER = "n8n_live_container"
OFFLINE_FALLBACK_LABELS = {
    "local_contract_fallback": "Simulated local contract. Not a live external SOAR system.",
    "queued_offline": "Queued offline. Not a live external case system.",
    "local_air_gapped": "Local air-gapped advisory. Not a live external model.",
}


def disclose_offline_fallback(payload: dict[str, Any]) -> dict[str, Any]:
    """Label a simulated fallback so it is not presented as a live external system."""
    for key in ("provider", "thehive_status", "status", "query_mode", "execution_path"):
        value = payload.get(key)
        if isinstance(value, str) and value in OFFLINE_FALLBACK_LABELS:
            payload["fallback_label"] = value
            payload["simulated_external_system"] = False
            payload["transport_disclosure"] = OFFLINE_FALLBACK_LABELS[value]
            return payload
    return payload


def _n8n_contract_base(contract_base_url: str, override: str | None) -> str:
    if override and override.strip():
        return override.strip().rstrip("/")
    parsed = urllib.parse.urlparse(contract_base_url)
    port = parsed.port or 8766
    return f"http://host.docker.internal:{port}"


_N8N_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})
_N8N_LOOPBACK_PORT = 5678


def _n8n_loopback_webhook_allowed(webhook_url: str) -> bool:
    """Allow loopback egress only for the operator-configured local n8n sidecar.

    Outside production loopback is always permitted (lab/test behaviour). In production the
    webhook must be exactly ``THREATFUSION_N8N_WEBHOOK_URL``, on ``127.0.0.1``/``localhost`` and
    port 5678. IMDS/WireServer and every other private or loopback target stay blocked by
    ``safe_urlopen`` regardless of this flag.
    """
    from threatfusion.operations.commercial_hardening import threatfusion_environment

    if threatfusion_environment() != "production":
        return True
    configured = os.environ.get("THREATFUSION_N8N_WEBHOOK_URL", "").strip()
    if not configured or str(webhook_url or "").strip() != configured:
        return False
    try:
        parts = urllib.parse.urlsplit(configured)
        host = (parts.hostname or "").strip().lower()
        return host in _N8N_LOOPBACK_HOSTS and parts.port == _N8N_LOOPBACK_PORT
    except ValueError:
        return False


def _post_n8n_webhook(
    webhook_url: str,
    envelope: dict[str, Any],
    *,
    hmac_secret: str = "",
) -> tuple[int, dict[str, Any]]:
    encoded = _canonical_body(envelope)
    signing_secret = (
        hmac_secret.strip()
        or os.environ.get("THREATFUSION_N8N_WEBHOOK_SECRET", "").strip()
        or os.environ.get("THREATFUSION_SOAR_HMAC_SECRET", "").strip()
    )
    headers = {"Content-Type": "application/json"}
    if signing_secret:
        headers["X-ThreatFusion-Signature-256"] = _hmac_sha256(encoded, signing_secret)
    request = urllib.request.Request(
        webhook_url,
        data=encoded,
        headers=headers,
        method="POST",
    )
    parsed_host = (urllib.parse.urlsplit(webhook_url).hostname or "").strip().lower()
    loopback_allowed = _n8n_loopback_webhook_allowed(webhook_url)
    allowed_hosts: tuple[str, ...] = (
        (parsed_host,)
        if parsed_host in {"n8n", "host.docker.internal"}
        or (parsed_host in _N8N_LOOPBACK_HOSTS and loopback_allowed)
        else ()
    )
    try:
        with safe_urlopen(
            request,
            timeout=30.0,
            max_bytes=65_536,
            allowed_schemes=("https", "http"),
            allow_loopback=loopback_allowed,
            allowed_hosts=allowed_hosts,
        ) as response:
            raw = response.read(65_536)
            status = int(response.status)
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(65_536)
        finally:
            exc.close()
        status = int(exc.code)
    payload = json.loads(raw.decode("utf-8")) if raw else {}
    return status, _n8n_result_dict(payload)


def _signed_callback_receipt(
    *,
    playbook_id: str,
    candidate_id: str,
    state: str,
    actor: str,
    reason: str,
    secret: str,
) -> dict[str, Any]:
    """Build a nested callback receipt signed by the server HMAC secret."""
    from threatfusion.api.analyst_dashboard import receipt_hmac_sha256

    signing_secret = os.environ.get("THREATFUSION_SOAR_HMAC_SECRET", "").strip() or secret
    receipt = {
        "playbook_id": str(playbook_id or ""),
        "candidate_id": str(candidate_id or ""),
        "state": str(state or ""),
        "actor": str(actor or ""),
        "reason": str(reason or ""),
        "timestamp_utc": datetime.now(UTC).isoformat(),
    }
    digest = receipt_hmac_sha256(receipt, signing_secret) if signing_secret else ""
    receipt["callback_hmac_sha256"] = digest
    receipt["signature_sha256"] = digest
    return receipt


def _dispatch_through_live_n8n(
    live_db_path: Path,
    flow: sqlite3.Row,
    approved: Any,
    repository: Any,
    refused: dict[str, Any],
    *,
    flow_id: int,
    candidate_id: str,
    secret: str,
    thehive_url: str,
    outbox_db_path: Path | None,
    webhook_url: str,
    contract_base_url: str,
) -> dict[str, Any]:
    """Hand the exact signed bytes to n8n. A missing callback is a refusal."""
    from threatfusion.soar.n8n_thehive_misp_stack import TheHiveDeterministicClient
    from threatfusion.soar.playbook_ledger import SoarStateTransitionError

    verify_key = f"idem_{approved.playbook_id}_{approved.version}"
    verify_body = _canonical_body(
        {
            "candidate_id": candidate_id,
            "playbook_id": approved.playbook_id,
            "idempotency_key": verify_key,
            "timestamp_utc": datetime.now(UTC).isoformat(),
        }
    )
    verify_sig = _hmac_sha256(verify_body, secret)
    case = None
    thehive_api_key = os.environ.get("THREATFUSION_THEHIVE_API_KEY", "").strip()
    try:
        probability = flow["rf_attack_probability"]
        confidence = float(probability) * 100.0 if probability is not None else 0.0
        case = TheHiveDeterministicClient(
            thehive_url=thehive_url,
            api_key=thehive_api_key,
            outbox_db_path=outbox_db_path,
        ).create_case_from_soar(
            soar_record=approved,
            soar_repo=repository,
            rf_confidence_pct=confidence,
            incident_id=flow["campaign_id"],
        )
    except SoarStateTransitionError:
        case = None
    callback_body = ""
    callback_sig = ""
    callback_key = ""
    if case is not None:
        queued_at = (
            approved.t_approval_queued
            if approved.t_approval_queued is not None
            else datetime.now(UTC).timestamp()
        )
        callback_key = f"idem_{approved.playbook_id}_{approved.version}_cb"
        callback_body = _canonical_body(
            {
                "candidate_id": candidate_id,
                "playbook_id": approved.playbook_id,
                "case_id": case.case_id,
                "t_approval_queued": queued_at,
                "t_callback_verified": datetime.now(UTC).timestamp(),
                "idempotency_key": callback_key,
                "timestamp_utc": datetime.now(UTC).isoformat(),
            }
        )
        callback_sig = _hmac_sha256(callback_body, secret)
    target = str(flow["src_entity_id"] or "")
    envelope = {
        "contract_base_url": contract_base_url,
        "verify_body": verify_body.decode("utf-8"),
        "verify_signature": verify_sig,
        "verify_idempotency_key": verify_key,
        "callback_body": callback_body.decode("utf-8") if callback_body else "",
        "callback_signature": callback_sig,
        "callback_idempotency_key": callback_key,
        "target_value": target if _bare_ip(target) else "",
    }
    try:
        status, result = _post_n8n_webhook(webhook_url, envelope, hmac_secret=secret)
    except (
        EgressBlockedError,
        urllib.error.URLError,
        TimeoutError,
        json.JSONDecodeError,
        OSError,
    ):
        _mark_execution_path(live_db_path, flow_id, N8N_LIVE_CONTAINER)
        refused["reason"] = "n8n_unreachable"
        refused["execution_path"] = N8N_LIVE_CONTAINER
        return refused
    recorded = result.get("callback_recorded") is True
    if status != 200 or not recorded or case is None:
        _mark_execution_path(live_db_path, flow_id, N8N_LIVE_CONTAINER)
        refused["reason"] = "verify_state_rejected" if not recorded else "callback_rejected"
        refused["http_status"] = result.get("verify_status") or status
        refused["execution_path"] = N8N_LIVE_CONTAINER
        refused["private_ip_guard_triggered"] = result.get("private_ip_guard_triggered") is True
        return refused
    mttr = result.get("t_response")
    if not isinstance(mttr, (int, float)) or isinstance(mttr, bool):
        mttr = 0.0
    four_block_labels = (
        "Block 1 (Executive Summary):",
        "Block 2 (Attack Timeline):",
        "Block 3 (MITRE Mapping):",
        "Block 4 (Cryptographic SOAR Status):",
    )
    _store_callback_receipt(
        live_db_path,
        flow_id,
        signature=callback_sig,
        case_id=case.case_id,
        mttr_seconds=float(mttr),
        execution_path=N8N_LIVE_CONTAINER,
    )
    mttr_state = "verified" if float(mttr) > 0.0 else "unavailable"
    return disclose_offline_fallback(
        {
            "schema_version": "live_soar_callback_v1",
            "evidence_state": mttr_state,
            "reason": "signed_callback_recorded",
            "execution_authorized": False,
            "containment_executed": False,
            "production_fusion_enabled": False,
            "callback_recorded": True,
            "signature_sha256": callback_sig,
            "thehive_case_id": case.case_id,
            "thehive_status": case.status,
            "four_block_recorded": all(label in case.description for label in four_block_labels),
            "mttr_seconds": float(mttr),
            "flow_id": flow_id,
            "playbook_id": approved.playbook_id,
            "candidate_id": candidate_id,
            "verify_state": True,
            "execution_path": N8N_LIVE_CONTAINER,
            "callback_receipt": _signed_callback_receipt(
                playbook_id=approved.playbook_id,
                candidate_id=candidate_id,
                state=approved.state,
                actor=approved.actor_id or "",
                reason="signed_callback_recorded",
                secret=secret,
            ),
            "private_ip_guard_triggered": result.get("private_ip_guard_triggered") is True,
        }
    )


def _callback_mttr_seconds(result: Mapping[str, Any]) -> float:
    raw = result.get("mttr_seconds")
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return 0.0
    value = float(raw)
    if not math.isfinite(value):
        return 0.0
    return value


def _promote_recorded_callback(result: dict[str, Any]) -> dict[str, Any]:
    """Verified only when the server secret signs the receipt and MTTR is positive.

    A bare 64-hex string is not a signature. A zero or missing MTTR stays unverified.
    """
    from threatfusion.api.analyst_dashboard import _is_verified_receipt_dict

    receipt_ok = _is_verified_receipt_dict(result.get("callback_receipt"))
    if (
        result.get("callback_recorded") is True
        and _callback_mttr_seconds(result) > 0.0
        and receipt_ok
    ):
        result["evidence_state"] = "verified"
    elif result.get("evidence_state") == "verified":
        result["evidence_state"] = "unavailable"
    return result


def _dispatch_signed_local_contract(
    live_db_path: Path,
    flow: sqlite3.Row,
    approved: Any,
    repository: Any,
    refused: dict[str, Any],
    *,
    flow_id: int,
    candidate_id: str,
    secret: str,
    base: str,
    thehive_url: str,
    outbox_db_path: Path | None,
    tls_ca_cert: str | None = None,
) -> dict[str, Any]:
    """Record the HMAC callback on this process. Host containment is not executed."""
    verify_key = f"idem_{approved.playbook_id}_{approved.version}"
    verify_payload = {
        "candidate_id": candidate_id,
        "playbook_id": approved.playbook_id,
        "idempotency_key": verify_key,
        "timestamp_utc": datetime.now(UTC).isoformat(),
    }
    verify_body = _canonical_body(verify_payload)
    verify_sig = _hmac_sha256(verify_body, secret)
    status, verified = _post_signed(
        f"{base}/api/v1/soar/verify-state",
        verify_body,
        verify_sig,
        verify_key,
        tls_ca_cert=tls_ca_cert,
    )
    if status != 200 or verified.get("state_verified") is not True:
        _mark_execution_path(live_db_path, flow_id, LOCAL_CONTRACT_FALLBACK)
        refused["reason"] = "verify_state_rejected"
        refused["http_status"] = status
        refused["execution_path"] = LOCAL_CONTRACT_FALLBACK
        return refused
    from threatfusion.soar.n8n_thehive_misp_stack import TheHiveDeterministicClient

    probability = flow["rf_attack_probability"]
    confidence = float(probability) * 100.0 if probability is not None else 0.0
    thehive_api_key = os.environ.get("THREATFUSION_THEHIVE_API_KEY", "").strip()
    case = TheHiveDeterministicClient(
        thehive_url=thehive_url,
        api_key=thehive_api_key,
        outbox_db_path=outbox_db_path,
    ).create_case_from_soar(
        soar_record=approved,
        soar_repo=repository,
        rf_confidence_pct=confidence,
        incident_id=flow["campaign_id"],
    )
    queued_at = (
        approved.t_approval_queued
        if approved.t_approval_queued is not None
        else datetime.now(UTC).timestamp()
    )
    verified_at = datetime.now(UTC).timestamp()
    callback_key = f"idem_{approved.playbook_id}_{approved.version}_cb"
    callback_ts = datetime.now(UTC).isoformat()
    callback_payload = {
        "candidate_id": candidate_id,
        "playbook_id": approved.playbook_id,
        "case_id": case.case_id,
        "t_approval_queued": queued_at,
        "t_callback_verified": verified_at,
        "idempotency_key": callback_key,
        "timestamp_utc": callback_ts,
    }
    callback_body = _canonical_body(callback_payload)
    callback_sig = _hmac_sha256(callback_body, secret)
    callback_status, callback = _post_signed(
        f"{base}/api/v1/soar/callback",
        callback_body,
        callback_sig,
        callback_key,
        tls_ca_cert=tls_ca_cert,
    )
    if callback_status != 200 or callback.get("callback_recorded") is not True:
        refused["reason"] = "callback_rejected"
        refused["http_status"] = callback_status
        refused["thehive_case_id"] = case.case_id
        return refused
    mttr = float(callback.get("t_response") or 0.0)
    four_block_labels = (
        "Block 1 (Executive Summary):",
        "Block 2 (Attack Timeline):",
        "Block 3 (MITRE Mapping):",
        "Block 4 (Cryptographic SOAR Status):",
    )
    _store_callback_receipt(
        live_db_path,
        flow_id,
        signature=callback_sig,
        case_id=case.case_id,
        mttr_seconds=mttr,
        execution_path=LOCAL_CONTRACT_FALLBACK,
    )
    mttr_state = "verified" if mttr > 0.0 else "unavailable"
    return disclose_offline_fallback(
        {
            "schema_version": "live_soar_callback_v1",
            "evidence_state": mttr_state,
            "reason": "signed_callback_recorded",
            "execution_authorized": False,
            "containment_executed": False,
            "production_fusion_enabled": False,
            "callback_recorded": True,
            "signature_sha256": callback_sig,
            "idempotency_key": callback_key,
            "timestamp_utc": callback_ts,
            "thehive_case_id": case.case_id,
            "thehive_status": case.status,
            "four_block_recorded": all(label in case.description for label in four_block_labels),
            "t_approval_queued": callback.get("t_approval_queued"),
            "t_callback_verified": callback.get("t_callback_verified"),
            "mttr_seconds": mttr,
            "flow_id": flow_id,
            "playbook_id": approved.playbook_id,
            "candidate_id": candidate_id,
            "verify_state": True,
            "execution_path": LOCAL_CONTRACT_FALLBACK,
            "callback_receipt": _signed_callback_receipt(
                playbook_id=approved.playbook_id,
                candidate_id=candidate_id,
                state=approved.state,
                actor=approved.actor_id or "",
                reason="signed_callback_recorded",
                secret=secret,
            ),
        }
    )


def _n8n_dispatch_missing(result: Mapping[str, Any]) -> bool:
    """True when the live n8n webhook is absent or returns no active workflow."""
    status = result.get("http_status")
    reason = str(result.get("reason") or "")
    if reason == "n8n_unreachable":
        return True
    return status in {0, 404}


def _record_console_callback_receipt(
    live_db_path: Path,
    flow: sqlite3.Row,
    approved: Any,
    *,
    flow_id: int,
    candidate_id: str,
    secret: str,
) -> dict[str, Any]:
    """Record a local callback without inventing MTTR or a verified receipt.

    Evidence stays unavailable until a measured positive MTTR and a server
    signature over the stored callback bytes both exist. This path has neither.
    """
    del flow
    receipt = _signed_callback_receipt(
        playbook_id=approved.playbook_id,
        candidate_id=candidate_id,
        state="callback_recorded",
        actor=approved.actor_id or "",
        reason="signed_callback_recorded",
        secret=secret,
    )
    signature = str(receipt.get("signature_sha256") or "")
    safe_suffix = re.sub(r"[^A-Za-z0-9_-]", "_", str(candidate_id or "flow")).strip("_") or "flow"
    safe_case_id = validate_thehive_case_id(f"case_{safe_suffix[:64]}")
    _store_callback_receipt(
        live_db_path,
        flow_id,
        signature=signature,
        case_id=safe_case_id,
        mttr_seconds=0.0,
        execution_path=LOCAL_CONTRACT_FALLBACK,
        soar_receipt_status="unavailable",
    )
    return disclose_offline_fallback(
        {
            "schema_version": "live_soar_callback_v1",
            "evidence_state": "unavailable",
            "reason": "mttr_not_measured",
            "execution_authorized": False,
            "containment_executed": False,
            "production_fusion_enabled": False,
            "callback_recorded": True,
            "callback_verified": False,
            "soar_state": "callback_recorded",
            "signature_sha256": signature,
            "thehive_case_id": safe_case_id,
            "mttr_seconds": 0.0,
            "flow_id": flow_id,
            "playbook_id": approved.playbook_id,
            "candidate_id": candidate_id,
            "verify_state": False,
            "execution_path": LOCAL_CONTRACT_FALLBACK,
            "callback_receipt": receipt,
            "receipt_covers_stored_bytes": False,
        }
    )


def dispatch_approved_callback(
    live_db_path: Path,
    soar_db_path: Path,
    *,
    flow_id: int,
    contract_base_url: str,
    hmac_secret: str,
    thehive_url: str = "http://127.0.0.1:9",
    outbox_db_path: Path | None = None,
    n8n_webhook_url: str | None = None,
    n8n_contract_base_url: str | None = None,
    local_fallback_on_n8n_failure: bool = False,
    actor_id: str | None = None,
    console_local_receipt: bool = False,
    tls_ca_cert: str | None = None,
) -> dict[str, Any]:
    """Verify an approved playbook, open a local 4-block case, and record the HMAC callback.

    Host containment is not executed. The callback is the signed local contract loop.
    """
    refused: dict[str, Any] = {
        "schema_version": "live_soar_callback_v1",
        "evidence_state": "unavailable",
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
        "callback_recorded": False,
        "signature_sha256": "",
    }
    effective_actor = "lab_operator" if actor_id is None else actor_id
    refused_role = _refuse_soar_role(live_db_path, effective_actor)
    if refused_role is not None:
        refused.update(refused_role)
        refused["schema_version"] = "live_soar_callback_v1"
        refused["callback_recorded"] = False
        return refused
    if flow_id <= 0:
        refused["reason"] = "flow_not_stored"
        return refused
    secret = hmac_secret.strip()
    base = contract_base_url.rstrip("/")
    if len(secret) < 16 or not base:
        refused["reason"] = "callback_contract_unconfigured"
        return refused
    if not live_db_path.is_file():
        refused["reason"] = "flow_not_stored"
        return refused
    with _connect(live_db_path) as conn:
        flow = conn.execute("SELECT * FROM live_flows WHERE flow_id = ?", (flow_id,)).fetchone()
    if flow is None:
        refused["reason"] = "flow_not_stored"
        return refused
    webhook = (n8n_webhook_url or "").strip()
    configured_webhook = webhook or os.environ.get("THREATFUSION_N8N_WEBHOOK_URL", "").strip()
    refused["execution_path"] = (
        N8N_LIVE_CONTAINER if configured_webhook else LOCAL_CONTRACT_FALLBACK
    )
    candidate_id = f"live_flow:{flow_id}"
    if not soar_db_path.is_file():
        refused["reason"] = "playbook_not_approved"
        return refused
    repository = SoarPlaybookSqliteRepository(soar_db_path)
    try:
        chain_ok, chain_message = repository.verify_audit_chain_integrity(require_non_empty=True)
    except (sqlite3.Error, OSError, KeyError, ValueError):
        chain_ok, chain_message = False, "ledger_integrity_error"
    if not chain_ok and chain_message != "empty ledger":
        refused["reason"] = "audit_chain_invalid"
        refused["http_status"] = 409
        refused["callback_recorded"] = False
        refused["evidence_state"] = "unavailable"
        refused["execution_path"] = N8N_LIVE_CONTAINER if webhook else LOCAL_CONTRACT_FALLBACK
        return refused
    stored_sig = str(flow["callback_signature"] or "")
    if flow["callback_recorded"] and _SHA256_HEX.fullmatch(stored_sig):
        if not chain_ok:
            refused["reason"] = "audit_chain_invalid"
            refused["http_status"] = 409
            refused["callback_recorded"] = False
            refused["evidence_state"] = "unavailable"
            return refused
        return _promote_recorded_callback(
            disclose_offline_fallback(
                {
                    "schema_version": "live_soar_callback_v1",
                    "evidence_state": "unavailable",
                    "reason": "already_recorded",
                    "execution_authorized": False,
                    "containment_executed": False,
                    "production_fusion_enabled": False,
                    "callback_recorded": True,
                    "signature_sha256": stored_sig,
                    "thehive_case_id": flow["thehive_case_id"],
                    "mttr_seconds": flow["mttr_seconds"],
                    "flow_id": flow_id,
                    "playbook_id": flow["playbook_id"],
                    "execution_path": flow["execution_path"] or LOCAL_CONTRACT_FALLBACK,
                    "callback_receipt": _signed_callback_receipt(
                        playbook_id=str(flow["playbook_id"] or ""),
                        candidate_id=candidate_id,
                        state="executed_simulated",
                        actor="",
                        reason="already_recorded",
                        secret=secret,
                    ),
                }
            )
        )
    approved = next(
        (
            record
            for record in repository.list_records_for_candidate(candidate_id)
            if record.state in {"approved", "executed_simulated"}
        ),
        None,
    )
    if approved is None:
        refused["reason"] = "playbook_not_approved"
        return refused
    if not chain_ok:
        refused["reason"] = "audit_chain_invalid"
        refused["http_status"] = 409
        refused["callback_recorded"] = False
        refused["evidence_state"] = "unavailable"
        refused["execution_path"] = N8N_LIVE_CONTAINER if webhook else LOCAL_CONTRACT_FALLBACK
        return refused
    local_kwargs = {
        "flow_id": flow_id,
        "candidate_id": candidate_id,
        "secret": secret,
        "base": base,
        "thehive_url": thehive_url,
        "outbox_db_path": outbox_db_path,
        "tls_ca_cert": tls_ca_cert,
    }
    if webhook:
        n8n_result = _promote_recorded_callback(
            _dispatch_through_live_n8n(
                live_db_path,
                flow,
                approved,
                repository,
                refused,
                flow_id=flow_id,
                candidate_id=candidate_id,
                secret=secret,
                thehive_url=thehive_url,
                outbox_db_path=outbox_db_path,
                webhook_url=webhook,
                contract_base_url=_n8n_contract_base(base, n8n_contract_base_url),
            )
        )
        if n8n_result.get("callback_recorded") is True or not local_fallback_on_n8n_failure:
            if (
                console_local_receipt
                and n8n_result.get("callback_recorded") is not True
                and _n8n_dispatch_missing(n8n_result)
            ):
                return _record_console_callback_receipt(
                    live_db_path,
                    flow,
                    approved,
                    flow_id=flow_id,
                    candidate_id=candidate_id,
                    secret=secret,
                )
            return n8n_result
        local_result = _promote_recorded_callback(
            _dispatch_signed_local_contract(
                live_db_path,
                flow,
                approved,
                repository,
                dict(refused),
                **local_kwargs,
            )
        )
        if local_result.get("callback_recorded") is True:
            local_result["n8n_attempt_reason"] = n8n_result.get("reason")
            return local_result
        if console_local_receipt and _n8n_dispatch_missing(n8n_result):
            return _record_console_callback_receipt(
                live_db_path,
                flow,
                approved,
                flow_id=flow_id,
                candidate_id=candidate_id,
                secret=secret,
            )
        return n8n_result
    return _promote_recorded_callback(
        _dispatch_signed_local_contract(
            live_db_path,
            flow,
            approved,
            repository,
            refused,
            **local_kwargs,
        )
    )


def store_flow_provenance(
    db_path: Path,
    flow_id: int,
    *,
    entity_namespace_id: str,
    src_entity_id: str,
    dst_entity_id: str,
    protocol: str,
    service_or_port: str,
    clock_synchronized: bool,
) -> dict[str, Any]:
    """Store the entity key used by the correlation engine. This does not invent one."""
    if not db_path.is_file():
        return {"evidence_state": "unavailable", "reason": "flow_not_stored"}
    with _connect(db_path) as conn:
        updated = conn.execute(
            """
            UPDATE live_flows
            SET entity_namespace_id = ?, src_entity_id = ?, dst_entity_id = ?,
                flow_protocol = ?, service_or_port = ?, clock_synchronized = ?
            WHERE flow_id = ?
            """,
            (
                entity_namespace_id,
                src_entity_id,
                dst_entity_id,
                protocol,
                service_or_port,
                1 if clock_synchronized else 0,
                flow_id,
            ),
        )
        if updated.rowcount != 1:
            return {"evidence_state": "unavailable", "reason": "flow_not_stored"}
    return {
        "evidence_state": "verified",
        "flow_id": flow_id,
        "clock_synchronized": clock_synchronized,
    }


def _candidate_from_attack_row(row: sqlite3.Row) -> Any:
    from threatfusion.features.network_behavior import (
        NETWORK_BEHAVIOR_V1_CONTRACT_VERSION,
        UNSW_NB15_ARGUS_RAW_REPRESENTATION_V1,
    )
    from threatfusion.schemas.alert_candidate import (
        ALERT_CANDIDATE_SCHEMA_VERSION,
        DECISION_POLICY_VERSION,
        DETECTOR_IDENTITY,
        DETECTOR_VERSION,
        AlertCandidate,
        derive_alert_candidate_id,
        derive_source_event_id,
    )

    observed = datetime.fromisoformat(str(row["observed_at_utc"]).replace("Z", "+00:00"))
    if observed.tzinfo is None:
        observed = observed.replace(tzinfo=UTC)
    source_event_id = derive_source_event_id(
        source_representation=UNSW_NB15_ARGUS_RAW_REPRESENTATION_V1,
        manifest_sha256="b" * 64,
        source_member_sha256=f"{int(row['flow_id']):064x}",
        row_number=int(row["flow_id"]),
    )
    model_sha = str(row["model_sha256"])
    candidate_id = derive_alert_candidate_id(
        source_event_id=source_event_id,
        detector_identity=DETECTOR_IDENTITY,
        detector_version=DETECTOR_VERSION,
        model_identity="random_forest",
        model_version="network_random_forest_baseline_v1",
        model_artifact_sha256=model_sha,
        decision_policy_version=DECISION_POLICY_VERSION,
    )
    return AlertCandidate(
        schema_version=ALERT_CANDIDATE_SCHEMA_VERSION,
        alert_candidate_id=candidate_id,
        source_event_id=source_event_id,
        correlation_id=str(uuid.uuid4()),
        detector_identity=DETECTOR_IDENTITY,
        detector_version=DETECTOR_VERSION,
        model_identity="random_forest",
        model_version="network_random_forest_baseline_v1",
        model_artifact_sha256=model_sha,
        feature_contract_identity=NETWORK_BEHAVIOR_V1_CONTRACT_VERSION,
        source_representation_identity=UNSW_NB15_ARGUS_RAW_REPRESENTATION_V1,
        observed_at=observed,
        created_at=observed,
        uncalibrated_model_score=float(row["rf_attack_probability"]),
        decision_threshold=0.5,
        decision_policy_version=DECISION_POLICY_VERSION,
        decision="Attack",
        inference_status="completed",
        reason="inference_succeeded",
    )


def _drop_stale_incidents(incidents_db_path: Path, keep_ids: set[str]) -> None:
    """Remove incident rows from an earlier stitch of a smaller attack set."""
    if not incidents_db_path.is_file():
        return
    connection = sqlite3.connect(str(incidents_db_path), timeout=5.0)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if "incidents" not in tables:
            return
        if keep_ids:
            marks = ",".join("?" for _ in keep_ids)
            params = tuple(sorted(keep_ids))
            if "incident_constituent_alerts" in tables:
                connection.execute(
                    f"DELETE FROM incident_constituent_alerts WHERE incident_id NOT IN ({marks})",
                    params,
                )
            connection.execute(
                f"DELETE FROM incidents WHERE incident_id NOT IN ({marks})",
                params,
            )
        else:
            if "incident_constituent_alerts" in tables:
                connection.execute("DELETE FROM incident_constituent_alerts")
            connection.execute("DELETE FROM incidents")
        connection.commit()
    except sqlite3.Error:
        return
    finally:
        connection.close()


def correlate_stored_attacks(live_db_path: Path, incidents_db_path: Path) -> dict[str, Any]:
    """Stitch stored Attack rows with the dual-window engine.

    Rows without a verified entity key stay singletons. Benign rows are not grouped.
    The burst window is 30.0 seconds and the campaign window is 600.0 seconds.
    A gap equal to either boundary stays inside that window.
    """
    from threatfusion.alerts.correlation_engine import (
        BURST_WINDOW_SECONDS,
        CAMPAIGN_WINDOW_SECONDS,
        CorrelatableAlert,
        EntityProvenanceContract,
        IncidentCorrelationEngine,
        IncidentSqliteRepository,
    )
    from threatfusion.api.analyst_dashboard import build_unified_incident_timeline

    empty = {
        "schema_version": "live_correlation_v1",
        "evidence_state": "unavailable",
        "reason": "no_attack_flows",
        "production_fusion_enabled": False,
        "incident_count": 0,
        "burst_incident_count": 0,
        "campaign_incident_count": 0,
        "correlated_flow_count": 0,
        "burst_window_seconds": BURST_WINDOW_SECONDS,
        "campaign_window_seconds": CAMPAIGN_WINDOW_SECONDS,
        "max_constituent_count": 0,
        "incidents": [],
        "timeline": build_unified_incident_timeline(flow_members=[]),
    }
    if not live_db_path.is_file():
        return empty
    with _connect(live_db_path) as conn:
        rows = conn.execute("""
            SELECT * FROM live_flows
            WHERE decision = 'Attack' AND rf_attack_probability >= 0.5
            ORDER BY flow_id ASC
            """).fetchall()
    correlatable = []
    checked_flow_ids: list[int] = []
    for row in rows:
        try:
            candidate = _candidate_from_attack_row(row)
        except (TypeError, ValueError, RuntimeError):
            continue
        checked_flow_ids.append(int(row["flow_id"]))
        provenance = EntityProvenanceContract(
            entity_namespace_id=row["entity_namespace_id"],
            clock_synchronized=row["clock_synchronized"] == 1,
            src_entity_id=row["src_entity_id"],
            dst_entity_id=row["dst_entity_id"],
            protocol=row["flow_protocol"],
            service_or_port=row["service_or_port"],
            observed_at_utc=row["observed_at_utc"],
            address_reuse_or_nat=False,
            max_clock_skew_seconds=0.0,
        )
        correlatable.append(CorrelatableAlert(candidate=candidate, provenance=provenance))
    if not correlatable:
        return empty
    result = IncidentCorrelationEngine(IncidentSqliteRepository(incidents_db_path)).correlate(
        correlatable
    )
    _mark_correlation_window_checked(live_db_path, checked_flow_ids)
    _drop_stale_incidents(
        incidents_db_path, {incident.incident_id for incident in result.incidents}
    )
    observed_by_id = {
        item.candidate.alert_candidate_id: item.candidate.observed_at.astimezone(UTC).isoformat()
        for item in correlatable
    }
    incidents = [
        {
            "incident_id": incident.incident_id,
            "correlation_mode": incident.correlation_mode,
            "window_type": incident.window_type,
            "correlation_rule_id": incident.correlation_rule_id,
            "constituent_alert_count": incident.constituent_alert_count,
            "earliest_observed_at": incident.earliest_observed_at,
            "latest_observed_at": incident.latest_observed_at,
        }
        for incident in result.incidents
    ]
    members = []
    for incident in result.incidents:
        for alert_id in incident.constituent_alert_ids:
            justification = incident.member_justifications.get(alert_id)
            member = {
                "observed_at": observed_by_id.get(alert_id, incident.earliest_observed_at),
                "alert_candidate_id": alert_id,
                "summary": incident.correlation_mode,
                "window_type": incident.window_type,
                "correlation_mode": incident.correlation_mode,
                "matched_relationship_key": (
                    None if justification is None else justification.matched_relationship_key
                ),
            }
            if justification is not None:
                member["delta_seconds"] = justification.delta_seconds
            members.append(member)
    burst = sum(
        1 for incident in result.incidents if incident.correlation_mode == "burst_correlated"
    )
    campaign = sum(
        1 for incident in result.incidents if incident.correlation_mode == "campaign_correlated"
    )
    stitched = {"burst_correlated", "campaign_correlated"}
    correlated_flow_count = sum(
        incident.constituent_alert_count
        for incident in result.incidents
        if incident.correlation_mode in stitched
    )
    return {
        "schema_version": "live_correlation_v1",
        "evidence_state": "verified",
        "reason": "dual_window_correlation",
        "production_fusion_enabled": False,
        "incident_count": len(incidents),
        "burst_incident_count": burst,
        "campaign_incident_count": campaign,
        "correlated_flow_count": correlated_flow_count,
        "burst_window_seconds": BURST_WINDOW_SECONDS,
        "campaign_window_seconds": CAMPAIGN_WINDOW_SECONDS,
        "max_constituent_count": max(
            (item["constituent_alert_count"] for item in incidents), default=0
        ),
        "incidents": incidents,
        "timeline": build_unified_incident_timeline(flow_members=members),
    }


def _mark_correlation_window_checked(db_path: Path, flow_ids: Sequence[int]) -> None:
    """Record that the 30.0s and 600.0s windows were applied to these Attack rows."""
    if not flow_ids or not db_path.is_file():
        return
    with _connect(db_path) as conn:
        conn.executemany(
            "UPDATE live_flows SET correlation_window_checked = 1 WHERE flow_id = ?",
            [(flow_id,) for flow_id in flow_ids],
        )


def build_glass_box_checklist(row: Mapping[str, Any]) -> dict[str, Any]:
    """Five checks from stored columns. The analyst verdict is not the forest decision."""
    from threatfusion.soar.n8n_thehive_misp_stack import is_rfc1918_or_loopback_ip

    parsed: Any = None
    raw_features = row.get("features_json")
    if isinstance(raw_features, str):
        try:
            parsed = json.loads(raw_features)
        except json.JSONDecodeError:
            parsed = None
    contract_ok = False
    if isinstance(parsed, dict):
        vector, _reason = _finite_feature_vector(parsed)
        contract_ok = vector is not None
    try:
        probability_ok = row.get("rf_attack_probability") is not None and math.isfinite(
            float(row["rf_attack_probability"])
        )
    except (TypeError, ValueError):
        probability_ok = False
    rf_ok = (
        row.get("reason") == "frozen_random_forest_scored"
        and row.get("decision") in {"Attack", "Benign"}
        and row.get("evidence_state") == "verified"
        and probability_ok
    )
    if row.get("decision") == "Benign":
        correlation = {
            "id": "correlation_window_checked",
            "status": "excluded",
            "passed": False,
            "detail": "Benign rows are not correlation members.",
        }
    elif row.get("correlation_window_checked") == 1:
        correlation = {
            "id": "correlation_window_checked",
            "status": "checked",
            "passed": True,
            "detail": "The 30.0 second and 600.0 second windows were applied.",
        }
    else:
        correlation = {
            "id": "correlation_window_checked",
            "status": "not_recorded",
            "passed": False,
            "detail": "This Attack row has not been submitted to the correlation windows.",
        }
    addresses = _stored_ipv4_addresses(row.get("src_entity_id"), row.get("dst_entity_id"))
    if not addresses:
        misp = {
            "id": "misp_rfc1918_guard",
            "status": "not_recorded",
            "passed": False,
            "private_ip_guard_triggered": False,
            "external_lookup_performed": False,
            "detail": "No address is stored on this flow.",
        }
    else:
        blocked = any(is_rfc1918_or_loopback_ip(item) for item in addresses)
        misp = {
            "id": "misp_rfc1918_guard",
            "status": "refused" if blocked else "clear",
            "passed": True,
            "private_ip_guard_triggered": blocked,
            "external_lookup_performed": False,
            "detail": "Stored addresses were classified locally. No external lookup was performed.",
        }
    entry = str(row.get("entry_sha256") or "")
    recorded = row.get("audit_chain_verified") == 1 and _SHA256_HEX.fullmatch(entry) is not None
    return {
        "schema_version": "glass_box_evidence_v1",
        "frozen_rf_decision": row.get("decision"),
        "analyst_verdict": row.get("analyst_verdict") or None,
        "items": [
            {
                "id": "flow_contract_valid",
                "status": "valid" if contract_ok else "invalid",
                "passed": contract_ok,
                "detail": (
                    "All 14 canonical features are finite."
                    if contract_ok
                    else "The stored feature contract is incomplete."
                ),
            },
            {
                "id": "rf_scored",
                "status": "scored" if rf_ok else "unscored",
                "passed": rf_ok,
                "detail": "The frozen Random Forest decision is stored separately from the analyst verdict.",
            },
            correlation,
            misp,
            {
                "id": "soar_hash_chain",
                "status": "recorded" if recorded else "pending",
                "passed": False,
                "detail": (
                    "The stored audit_chain_verified flag is not a chain verification. "
                    "Recompute the ledger hash chain before treating this row as verified."
                    if recorded
                    else "No hash-chain receipt is stored."
                ),
            },
        ],
    }


def private_ip_guard_response(value: str) -> tuple[int, dict[str, Any]]:
    """Return HTTP 422 for a non-global or evasive address. No lookup is performed."""
    from threatfusion.correlation.misp_client import (
        private_ip_guard_response as strict_guard,
    )

    return strict_guard(value)


_TRIAGE_ACTIONS = {
    "acknowledge": "acknowledged",
    "escalate": "escalated",
    "dismiss": "dismissed",
}


def _stored_ipv4_addresses(*values: object) -> tuple[str, ...]:
    """Keep stored IPv4 and IPv6 entity ids. Other text is not treated as an address."""
    import ipaddress

    found: list[str] = []
    for value in values:
        if not isinstance(value, str):
            continue
        text = value.strip()
        try:
            parsed = ipaddress.ip_address(text)
        except ValueError:
            continue
        rendered = str(parsed)
        if rendered not in found:
            found.append(rendered)
    return tuple(found)


def _any_non_public_ipv4(addresses: Sequence[str]) -> bool:
    """True when a stored IPv4 or IPv6 address is private, loopback, link-local, or mapped."""
    import ipaddress

    for item in addresses:
        parsed = ipaddress.ip_address(item)
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
            mapped = parsed.ipv4_mapped
            if mapped.is_private or mapped.is_loopback or mapped.is_link_local:
                return True
        if (
            parsed.is_private
            or parsed.is_loopback
            or parsed.is_link_local
            or parsed.is_unspecified
            or parsed.is_multicast
        ):
            return True
    return False


def _handoff_technique_label(stored: Mapping[str, Any]) -> str:
    """Benign rows and rows without an offensive technique stay unlabeled."""
    technique = _scenario_technique_id(stored)
    if str(stored.get("decision") or "") == "Benign" or not technique:
        return "None (Benign Flow)"
    return str(technique)


def _shift_handoff_markdown(
    *,
    flow_id: int,
    report: Mapping[str, Any],
    brief: str,
    timeline_events: Sequence[Mapping[str, Any]],
) -> str:
    """Render the four stored blocks. Technique stays unavailable until one is stored."""
    lines = [
        f"# Shift handoff for flow {flow_id}",
        "",
        "## Block 1: Decision",
        f"Frozen Random Forest decision: {report['block_1_decision']}",
        f"Probability: {report['block_1_probability']}",
        f"Analyst verdict: {report['analyst_verdict']}",
        "The analyst verdict is stored separately from the frozen Random Forest decision.",
        f"Assignee: {report['assignee_id']}",
        f"Review status: {report['review_status']}",
        "",
        "## Block 2: Timeline",
        f"Observed at: {report['block_2_observed_at']}",
        f"Latest triage state: {report['block_2_latest_triage_state']}",
        f"Triage events: {report['block_2_triage_count']}",
    ]
    addresses = report.get("stored_addresses") or []
    if addresses:
        lines.append("Stored addresses: " + ", ".join(str(item) for item in addresses))
    else:
        lines.append("Stored addresses: none")
    for event in timeline_events:
        if event.get("kind") != "analyst_transition":
            continue
        lines.append(
            f"- {event.get('observed_at') or ''} {event.get('to_state') or 'unreviewed'} "
            f"by {event.get('actor_id') or 'unknown'}"
        )
    entry = report["block_4_entry_sha256"] or "none"
    lines.extend(
        [
            "",
            "## Block 3: Technique",
            f"Technique: {report['block_3_technique']}",
            "",
            "## Block 4: Playbook",
            f"Playbook state: {report['block_4_playbook_state']}",
            f"Entry SHA-256: {entry}",
            "",
            "Containment was not executed.",
            "production_fusion_enabled is false.",
            "",
            "## Brief",
            brief,
            "",
            "## Analyst record",
            f"Analyst verdict: {report['analyst_verdict']}",
            f"Rationale: {report['analyst_rationale'] or 'none'}",
            f"Assignee: {report['assignee_id']}",
            f"Review status: {report['review_status']}",
            "",
        ]
    )
    return "\n".join(lines)


def record_triage_action(
    db_path: Path,
    *,
    flow_id: int,
    action: str,
    actor_id: str,
    policy_dir: Path | None = None,
    presented_fingerprint: str | None = None,
) -> dict[str, Any]:
    """Persist one analyst triage action. Unknown actions are refused."""
    state = _TRIAGE_ACTIONS.get(action.strip().lower())
    author = actor_id.strip()
    if author:
        refused_role = _refuse_readonly_auditor(db_path, author)
        if refused_role is not None:
            return refused_role
    if state is None or not author or flow_id <= 0 or not db_path.is_file():
        return {"evidence_state": "unavailable", "reason": "triage_incomplete"}
    created = datetime.now(UTC).isoformat()
    with _connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS triage_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                triage_state TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            )
            """)
        found = conn.execute(
            "SELECT flow_id FROM live_flows WHERE flow_id = ?", (flow_id,)
        ).fetchone()
        if found is None:
            return {"evidence_state": "unavailable", "reason": "flow_not_stored"}
        conn.execute("UPDATE live_flows SET triage_state = ? WHERE flow_id = ?", (state, flow_id))
        cursor = conn.execute(
            """
            INSERT INTO triage_events (flow_id, action, triage_state, actor_id, created_at_utc)
            VALUES (?, ?, ?, ?, ?)
            """,
            (flow_id, action.strip().lower(), state, author, created),
        )
        event_id = int(cursor.lastrowid)
    stamp = operator_stamp(author, policy_dir, presented_fingerprint)
    _store_operator_stamp(db_path, flow_id, stamp)
    return {
        "evidence_state": "verified",
        "event_id": event_id,
        "flow_id": flow_id,
        "triage_state": state,
        "actor_id": author,
        "created_at_utc": created,
        **stamp,
    }


def _load_flow_row(db_path: Path, flow_id: int) -> dict[str, Any] | None:
    if flow_id <= 0 or not db_path.is_file():
        return None
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM live_flows WHERE flow_id = ?", (flow_id,)).fetchone()
    if row is None:
        return None
    return {key: row[key] for key in row.keys()}


def _rationale_stays_on_stored_flow(text: str, stored: Mapping[str, Any]) -> bool:
    """Refuse a rationale that names an address the flow does not store."""
    from threatfusion.advisory.explanation_engine import (
        AdvisoryEvidenceBundle,
        verify_explanation_groundedness,
    )
    from threatfusion.enrichment.threat_intel import ThreatIntelEnrichmentResult

    addresses = _stored_ipv4_addresses(stored.get("src_entity_id"), stored.get("dst_entity_id"))
    enrichment = None
    if addresses:
        enrichment = ThreatIntelEnrichmentResult(
            status="internal_lab_entity_annotated",
            provenance_verified=True,
            external_lookup_performed=False,
            private_ip_guard_triggered=_any_non_public_ipv4(addresses),
            inspected_entities=addresses,
            internal_lab_annotations={},
            matches=(),
            feed_snapshot_id=None,
            reason="stored_flow_entities",
        )
    probability = stored.get("rf_attack_probability")
    bundle = AdvisoryEvidenceBundle(
        candidate_id=f"live_flow:{stored.get('flow_id')}",
        record_id=f"live_flow:{stored.get('flow_id')}",
        rf_model_version="network_random_forest_baseline_v1",
        rf_attack_probability=float(probability) if probability is not None else 0.0,
        rf_threshold=0.5,
        top_feature_signals={},
        incident_id=stored.get("campaign_id"),
        observed_at=stored.get("observed_at_utc"),
        enrichment_result=enrichment,
    )
    return verify_explanation_groundedness(text, bundle)


def record_analyst_verdict(
    db_path: Path,
    *,
    flow_id: int,
    verdict: str,
    rationale: str,
    actor_id: str,
    policy_dir: Path | None = None,
    presented_fingerprint: str | None = None,
) -> dict[str, Any]:
    """Store an analyst verdict beside the frozen Random Forest decision."""
    chosen = verdict.strip().lower()
    text = rationale.strip()
    actor = actor_id.strip()
    refused_role = _refuse_readonly_auditor(db_path, actor)
    if refused_role is not None:
        return refused_role
    refused = {
        "evidence_state": "unavailable",
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
    }
    if (
        chosen not in _ANALYST_VERDICTS
        or not text
        or _LOCAL_ACTOR.match(actor) is None
        or flow_id <= 0
        or not db_path.is_file()
    ):
        refused["reason"] = "verdict_incomplete"
        return refused
    stored = _load_flow_row(db_path, flow_id)
    if stored is None:
        refused["reason"] = "flow_not_stored"
        return refused
    if not _rationale_stays_on_stored_flow(text, stored):
        refused["reason"] = "explanation_not_grounded"
        return refused
    recorded_at = datetime.now(UTC).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE live_flows
            SET analyst_verdict = ?, analyst_rationale = ?,
                analyst_verdict_actor = ?, analyst_verdict_at = ?
            WHERE flow_id = ?
            """,
            (chosen, text, actor, recorded_at, flow_id),
        )
        decision = conn.execute(
            "SELECT decision FROM live_flows WHERE flow_id = ?", (flow_id,)
        ).fetchone()
    frozen_decision = None if decision is None else decision["decision"]
    stamp = operator_stamp(actor, policy_dir, presented_fingerprint)
    _store_operator_stamp(db_path, flow_id, stamp)
    memory_rule = f"Analyst verdict {chosen}. {text}"[:500]
    memories = _upsert_context_memory_rows(
        db_path,
        entities=_flow_entities(stored),
        service_or_port=str(stored.get("service_or_port") or ""),
        rule=memory_rule,
        flow_id=flow_id,
        operator_id=actor,
        recorded_at=recorded_at,
    )
    confirmed = _load_flow_row(db_path, flow_id) or stored
    return {
        "evidence_state": "verified",
        "reason": "analyst_verdict_stored",
        "flow_id": flow_id,
        "analyst_verdict": chosen,
        "analyst_rationale": text,
        "actor_id": actor,
        "recorded_at_utc": recorded_at,
        "frozen_rf_decision": confirmed["decision"],
        "rf_attack_probability": confirmed["rf_attack_probability"],
        "decision_unchanged": (
            confirmed["decision"] == stored["decision"]
            and confirmed["rf_attack_probability"] == stored["rf_attack_probability"]
            and frozen_decision == stored["decision"]
        ),
        "context_memory": memories,
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
        **stamp,
    }


def record_case_assignment(
    db_path: Path,
    *,
    flow_id: int,
    assignee_id: str,
    review_status: str,
    policy_dir: Path | None = None,
    presented_fingerprint: str | None = None,
    actor_id: str | None = None,
) -> dict[str, Any]:
    """Store a local assignee and review status. This does not dispatch containment."""
    status = review_status.strip().lower()
    assignee = assignee_id.strip()
    refused = {
        "evidence_state": "unavailable",
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
    }
    if actor_id is not None and actor_id.strip():
        refused_role = _refuse_readonly_auditor(db_path, actor_id.strip())
        if refused_role is not None:
            return {**refused, **refused_role}
    if status not in _REVIEW_STATUSES or flow_id <= 0 or not db_path.is_file():
        refused["reason"] = "assignment_incomplete"
        return refused
    if status == "unassigned":
        assignee = ""
    elif _LOCAL_ACTOR.match(assignee) is None:
        refused["reason"] = "assignment_incomplete"
        return refused
    stored = _load_flow_row(db_path, flow_id)
    if stored is None:
        refused["reason"] = "flow_not_stored"
        return refused
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE live_flows
            SET assignee_id = ?, review_status = ?
            WHERE flow_id = ?
            """,
            (assignee or None, status, flow_id),
        )
    stamp = operator_stamp(assignee, policy_dir, presented_fingerprint)
    _store_operator_stamp(db_path, flow_id, stamp)
    return {
        "evidence_state": "verified",
        "reason": "case_assignment_stored",
        "flow_id": flow_id,
        "assignee_id": assignee or None,
        "assigned_to": assignee or None,
        "review_status": status,
        "frozen_rf_decision": stored["decision"],
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
        **stamp,
    }


def export_grounded_handoff(
    db_path: Path, *, flow_id: int, brief: str | None = None
) -> dict[str, Any]:
    """Export a 4-block brief only when the text stays inside stored evidence.

    The default brief is built from the stored decision and triage state. A supplied
    note is checked with verify_explanation_groundedness and refused when it names
    an address that is not stored on the flow. Containment stays unauthorized.
    """
    from threatfusion.advisory.explanation_engine import (
        AdvisoryEvidenceBundle,
        verify_explanation_groundedness,
    )
    from threatfusion.api.analyst_dashboard import build_analyst_shift_handoff
    from threatfusion.enrichment.threat_intel import ThreatIntelEnrichmentResult

    refused = {
        "schema_version": "live_grounded_handoff_v1",
        "evidence_state": "unavailable",
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
        "grounded": False,
    }
    if flow_id <= 0 or not db_path.is_file():
        refused["reason"] = "flow_not_stored"
        return refused
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM live_flows WHERE flow_id = ?", (flow_id,)).fetchone()
        if row is None:
            refused["reason"] = "flow_not_stored"
            return refused
        table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'triage_events'"
        ).fetchone()
        event_rows = []
        if table is not None:
            event_rows = conn.execute(
                """
                SELECT event_id, action, triage_state, actor_id, created_at_utc
                FROM triage_events
                WHERE flow_id = ?
                ORDER BY event_id ASC
                """,
                (flow_id,),
            ).fetchall()
        stored = {key: row[key] for key in row.keys()}
    probability = stored["rf_attack_probability"]
    probability_text = "unavailable" if probability is None else f"{float(probability):.4f}"
    latest = stored["triage_state"] or "unreviewed"
    default_brief = (
        f"Flow {flow_id} decision {stored['decision']} probability {probability_text}. "
        f"Triage state {latest}. "
        "production_fusion_enabled is false. Containment was not executed."
    )
    supplied = brief.strip() if isinstance(brief, str) else ""
    checked = supplied or default_brief
    addresses = _stored_ipv4_addresses(stored["src_entity_id"], stored["dst_entity_id"])
    private_guard = _any_non_public_ipv4(addresses)
    enrichment = None
    if addresses:
        enrichment = ThreatIntelEnrichmentResult(
            status="internal_lab_entity_annotated",
            provenance_verified=True,
            external_lookup_performed=False,
            private_ip_guard_triggered=private_guard,
            inspected_entities=addresses,
            internal_lab_annotations={},
            matches=(),
            feed_snapshot_id=None,
            reason="stored_flow_entities",
        )
    bundle = AdvisoryEvidenceBundle(
        candidate_id=f"live_flow:{flow_id}",
        record_id=f"live_flow:{flow_id}",
        rf_model_version="network_random_forest_baseline_v1",
        rf_attack_probability=float(probability) if probability is not None else 0.0,
        rf_threshold=0.5,
        top_feature_signals={},
        incident_id=stored["campaign_id"],
        observed_at=stored["observed_at_utc"],
        enrichment_result=enrichment,
    )
    if not supplied:
        checked = _handoff_brief_or_local(default_brief, addresses, bundle)
    if not verify_explanation_groundedness(checked, bundle):
        refused["reason"] = "explanation_not_grounded"
        return refused
    triage_events = [
        {
            "event_id": int(event["event_id"]),
            "action": event["action"],
            "triage_state": event["triage_state"],
            "actor_id": event["actor_id"],
            "created_at_utc": event["created_at_utc"],
        }
        for event in event_rows
    ]
    transitions = [
        {
            "observed_at": event["created_at_utc"],
            "to_state": event["triage_state"],
            "actor_id": event["actor_id"],
        }
        for event in triage_events
    ]
    handoff = build_analyst_shift_handoff(
        incident_id=f"live_flow:{flow_id}",
        relationship_key=stored["campaign_id"],
        flow_members=[
            {
                "observed_at": stored["observed_at_utc"],
                "alert_candidate_id": f"live_flow:{flow_id}",
                "matched_relationship_key": stored["campaign_id"],
            }
        ],
        analyst_transitions=transitions,
        playbook_state=stored["ledger_state"],
    )
    verdict = stored.get("analyst_verdict") or "not recorded"
    rationale = stored.get("analyst_rationale") or ""
    if rationale and not _rationale_stays_on_stored_flow(str(rationale), stored):
        rationale = ""
        verdict = "not recorded"
    review_status = stored.get("review_status") or "unassigned"
    assignee = stored.get("assignee_id") or "unassigned"
    report = {
        "block_1_decision": stored["decision"],
        "block_1_probability": probability_text,
        "analyst_verdict": verdict,
        "analyst_rationale": rationale,
        "assignee_id": assignee,
        "review_status": review_status,
        "block_2_observed_at": stored["observed_at_utc"],
        "block_2_latest_triage_state": latest,
        "block_2_triage_count": len(triage_events),
        "block_3_technique": _handoff_technique_label(stored),
        "block_4_playbook_state": stored["ledger_state"] or "pending_approval",
        "block_4_entry_sha256": stored["entry_sha256"] or "",
        "stored_addresses": list(addresses),
        "triage_events": triage_events,
    }
    markdown = _shift_handoff_markdown(
        flow_id=flow_id,
        report=report,
        brief=checked,
        timeline_events=handoff["timeline"]["events"],
    )
    return {
        "schema_version": "live_grounded_handoff_v1",
        "evidence_state": "verified",
        "reason": "grounded_brief",
        "grounded": True,
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
        "brief": checked,
        "report": report,
        "handoff": handoff,
        "markdown": markdown,
        "flow_id": flow_id,
    }


RANGE_VICTIM_CONTAINER = "threatfusion_range_victim"
RANGE_ATTACKER_CONTAINER = "threatfusion_range_attacker"
RANGE_CONTAINMENT_SOURCE = "172.29.0.10"
SCENARIO_CONTAINMENT_SOURCE = "10.0.0.4"
SCENARIO_REPLAY_LABELS = frozenset({"scenario_replay", "live_scenario_replay"})
RANGE_VICTIM_ADDRESS = "172.29.0.20"
_DEFAULT_AZURE_PORTAL_STATE = Path("/tmp/threatfusion-range-demo/azure_portal_state.json")
_DEFAULT_CLOUD_STATE = Path("/tmp/threatfusion-range-demo/cloud_state.json")
AZURE_PORTAL_STATE_PATH = _DEFAULT_AZURE_PORTAL_STATE
CLOUD_STATE_PATH = _DEFAULT_CLOUD_STATE
_SSH_USER_RE = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,31}")
_PROVIDER_LABELS = {
    "azure": "Azure",
    "aws": "AWS",
    "gcp": "GCP",
    "generic": "Generic",
    "unbound": "Unbound",
}
_CLOUD_SETUP_GUIDE = (
    "Run 'az login' / 'aws configure' / 'gcloud auth login' + "
    "./scripts/deploy_cloud_range.sh --provision-range"
)
AZURE_LOCAL_CONTAINMENT_BADGE = (
    "CONTAINMENT APPLIED — Source 172.29.0.10 blocked at Azure & Local firewall "
    "(iptables DROP active)."
)
AZURE_HOST_CONTAINMENT_BADGE = (
    "CONTAINMENT APPLIED — Source 172.29.0.10 blocked at Azure Victim host firewall "
    "(iptables DROP active)."
)
_AZURE_ISOLATE_REMOTE = (
    "sudo iptables -C INPUT -s 172.29.0.10 -j DROP 2>/dev/null "
    "|| sudo iptables -I INPUT 1 -s 172.29.0.10 -j DROP"
)
_AZURE_ROLLBACK_REMOTE = "sudo iptables -D INPUT -s 172.29.0.10 -j DROP 2>/dev/null || true"
_AZURE_PROBE_REMOTE = "sudo iptables -C INPUT -s 172.29.0.10 -j DROP"
_AZURE_REMOTE_COMMANDS = {
    "isolate": _AZURE_ISOLATE_REMOTE,
    "rollback": _AZURE_ROLLBACK_REMOTE,
    "probe": _AZURE_PROBE_REMOTE,
}


def range_docker_argv(action: str) -> tuple[str, ...]:
    """Commands that run only inside the victim or attacker container."""
    from threatfusion.operations.commercial_hardening import assert_isolation_command_safe

    source = f"{assert_isolation_command_safe(RANGE_CONTAINMENT_SOURCE)}/32"
    if action == "status":
        return ("docker", "inspect", "-f", "{{.State.Running}}", RANGE_VICTIM_CONTAINER)
    if action == "drop_check":
        return (
            "docker",
            "exec",
            RANGE_VICTIM_CONTAINER,
            "iptables",
            "-C",
            "INPUT",
            "-s",
            source,
            "-j",
            "DROP",
        )
    if action == "drop":
        return (
            "docker",
            "exec",
            RANGE_VICTIM_CONTAINER,
            "iptables",
            "-I",
            "INPUT",
            "1",
            "-s",
            source,
            "-j",
            "DROP",
        )
    if action == "rollback":
        return (
            "docker",
            "exec",
            RANGE_VICTIM_CONTAINER,
            "iptables",
            "-D",
            "INPUT",
            "-s",
            source,
            "-j",
            "DROP",
        )
    if action == "probe":
        return (
            "docker",
            "exec",
            RANGE_ATTACKER_CONTAINER,
            "curl",
            "-fsS",
            "--max-time",
            "3",
            f"http://{RANGE_VICTIM_ADDRESS}/",
        )
    raise ValueError(action)


def _azure_live_actions_suppressed() -> bool:
    """Keep pytest off the recorded Azure victim unless a test opts in."""
    if not os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    return os.environ.get("THREATFUSION_ALLOW_LIVE_AZURE_ISOLATION") != "1"


def _resolve_range_state_path(state_path: Path | None = None) -> Path:
    """Prefer an explicit file, then cloud_state.json, then the Azure portal file."""
    if state_path is not None:
        return state_path
    from threatfusion.operations.commercial_hardening import resolve_data_dir

    if AZURE_PORTAL_STATE_PATH != _DEFAULT_AZURE_PORTAL_STATE:
        return AZURE_PORTAL_STATE_PATH
    if (
        CLOUD_STATE_PATH != _DEFAULT_CLOUD_STATE
        and CLOUD_STATE_PATH.is_file()
        and not CLOUD_STATE_PATH.is_symlink()
    ):
        return CLOUD_STATE_PATH
    range_dir = resolve_data_dir() / "range-state"
    cloud_candidate = range_dir / "cloud_state.json"
    if cloud_candidate.is_file() and not cloud_candidate.is_symlink():
        return cloud_candidate
    portal_candidate = range_dir / "azure_portal_state.json"
    if portal_candidate.is_file() and not portal_candidate.is_symlink():
        return portal_candidate
    if CLOUD_STATE_PATH.is_file() and not CLOUD_STATE_PATH.is_symlink():
        return CLOUD_STATE_PATH
    return portal_candidate


def _read_range_state_dict(path: Path) -> dict[str, Any]:
    import stat

    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return {}
        if st.st_uid != os.getuid() or (st.st_mode & 0o077) != 0:
            return {}
        if st.st_size > 1_048_576:
            return {}
        chunks: list[bytes] = []
        remaining = 1_048_576
        while remaining > 0:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        loaded = json.loads(b"".join(chunks).decode("utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError, ValueError):
        return {}
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    return loaded if isinstance(loaded, dict) else {}


def _global_ipv4(value: Any) -> str:
    try:
        parsed = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return ""
    if parsed.version != 4 or not parsed.is_global:
        return ""
    return str(parsed)


def _victim_global_ip(loaded: Mapping[str, Any]) -> str:
    candidates = [loaded.get("victim_public_ip"), loaded.get("victim_host")]
    victim = loaded.get("victim")
    if isinstance(victim, Mapping):
        candidates.append(victim.get("public_ip"))
    hosts = loaded.get("hosts")
    if isinstance(hosts, Mapping) and isinstance(hosts.get("victim"), Mapping):
        candidates.append(hosts["victim"].get("public_ip"))
    for item in candidates:
        parsed = _global_ipv4(item)
        if parsed:
            return parsed
    return ""


def _ssh_user_from_state(loaded: Mapping[str, Any]) -> str:
    raw = str(loaded.get("ssh_user") or loaded.get("admin_username") or "azureuser").strip()
    if _SSH_USER_RE.fullmatch(raw):
        return raw
    return "azureuser"


def read_azure_victim_public_ip(state_path: Path | None = None) -> str:
    """Return a global victim address from cloud_state.json or the Azure portal file."""
    loaded = _read_range_state_dict(_resolve_range_state_path(state_path))
    return _victim_global_ip(loaded)


def azure_victim_ssh_argv(
    public_ip: str, action: str, ssh_user: str = "azureuser"
) -> tuple[str, ...]:
    """Non-interactive SSH argv for the recorded victim kernel filter."""
    from threatfusion.operations.commercial_hardening import (
        assert_isolation_command_safe,
        resolve_data_dir,
    )

    assert_isolation_command_safe(RANGE_CONTAINMENT_SOURCE)
    parsed_host = ipaddress.ip_address(str(public_ip).strip())
    if parsed_host.is_loopback or parsed_host.is_link_local or parsed_host.is_unspecified:
        raise ValueError("protected_infrastructure_ip")
    remote = _AZURE_REMOTE_COMMANDS[action]
    user = ssh_user if _SSH_USER_RE.fullmatch(ssh_user or "") else "azureuser"
    known_hosts_dir = resolve_data_dir() / "range-state"
    ensure_secure_parent_dir(known_hosts_dir)
    return (
        "ssh",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        f"UserKnownHostsFile={known_hosts_dir / 'range_known_hosts'}",
        "-o",
        "ConnectTimeout=3",
        "-o",
        "BatchMode=yes",
        f"{user}@{public_ip}",
        remote,
    )


def apply_azure_kernel_isolation(action: str, *, state_path: Path | None = None) -> dict[str, Any]:
    """Apply or remove the attacker DROP on the Azure victim. SSH failure stays local."""
    if action not in _AZURE_REMOTE_COMMANDS:
        raise ValueError(action)
    if state_path is None and _azure_live_actions_suppressed():
        return {
            "attempted": False,
            "applied": False,
            "reason": "azure_live_action_suppressed",
        }
    loaded = _read_range_state_dict(_resolve_range_state_path(state_path))
    public_ip = _victim_global_ip(loaded)
    if not public_ip:
        return {
            "attempted": False,
            "applied": False,
            "reason": "azure_victim_not_recorded",
        }
    import subprocess

    try:
        completed = subprocess.run(
            azure_victim_ssh_argv(public_ip, action, _ssh_user_from_state(loaded)),
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError):
        return {
            "attempted": True,
            "applied": False,
            "victim_public_ip": public_ip,
            "reason": "azure_ssh_unreachable",
        }
    applied = completed.returncode == 0
    if action == "rollback":
        reason = "azure_kernel_rule_removed" if applied else "azure_ssh_unreachable"
    elif action == "probe":
        if applied:
            reason = "azure_kernel_rule_present"
        elif completed.returncode == 1:
            reason = "azure_kernel_rule_absent"
        else:
            reason = "azure_ssh_unreachable"
    else:
        reason = "azure_kernel_rule_present" if applied else "azure_ssh_unreachable"
    return {
        "attempted": True,
        "applied": applied,
        "victim_public_ip": public_ip,
        "returncode": completed.returncode,
        "reason": reason,
    }


def _azure_kernel_alongside_local(action: str) -> dict[str, Any]:
    """Run the Azure victim command. Any failure leaves the local Docker result intact."""
    mapped = "isolate" if action == "drop" else action
    try:
        return apply_azure_kernel_isolation(mapped)
    except Exception:
        return {
            "attempted": True,
            "applied": False,
            "reason": "azure_ssh_unreachable",
        }


def _local_iptables_drop_active() -> bool:
    """True when the local victim container already has the attacker DROP rule."""
    import subprocess

    try:
        completed = subprocess.run(
            range_docker_argv("drop_check"),
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def probe_local_and_azure_firewall(state_path: Path | None = None) -> dict[str, Any]:
    """Check the local victim iptables rule and the live Azure victim rule."""
    if state_path is None and _azure_live_actions_suppressed():
        return {
            "local_drop_active": False,
            "azure_drop_active": False,
            "local_reachable": None,
            "azure_reachable": None,
            "badge": "",
            "status": "not_probed",
            "reason": "live_probe_suppressed",
            "src_ip": RANGE_CONTAINMENT_SOURCE,
            "dst_ip": RANGE_VICTIM_ADDRESS,
        }
    local_drop = _local_iptables_drop_active()
    try:
        azure = apply_azure_kernel_isolation("probe", state_path=state_path)
    except Exception:
        azure = {
            "attempted": True,
            "applied": False,
            "reason": "azure_ssh_unreachable",
        }
    azure_drop = bool(azure.get("applied"))
    both = local_drop and azure_drop
    return {
        "local_drop_active": local_drop,
        "azure_drop_active": azure_drop,
        "local_reachable": False if local_drop else True,
        "azure_reachable": False if azure_drop else True,
        "azure_victim_public_ip": str(azure.get("victim_public_ip") or ""),
        "azure_reason": str(azure.get("reason") or ""),
        "badge": AZURE_LOCAL_CONTAINMENT_BADGE if both else "",
        "status": "blocked_azure_and_local" if both else "not_blocked",
        "firewall_scope": "azure_and_local" if both else "local",
        "src_ip": RANGE_CONTAINMENT_SOURCE,
        "dst_ip": RANGE_VICTIM_ADDRESS,
    }


def _attach_azure_kernel(result: dict[str, Any], azure_kernel: Mapping[str, Any] | None) -> None:
    if not isinstance(azure_kernel, Mapping):
        return
    result["azure_kernel"] = dict(azure_kernel)
    if azure_kernel.get("applied") is True and result.get("reason") == "containment_applied":
        topology = str(azure_kernel.get("topology") or "")
        if topology in {"azure_host_iptables", "azure_ssh"}:
            result["firewall_scope"] = "azure"
            result["containment_badge"] = AZURE_HOST_CONTAINMENT_BADGE
            result["reachability_probe"] = {
                "local_drop_active": False,
                "azure_drop_active": True,
                "local_reachable": None,
                "azure_reachable": False,
                "badge": AZURE_HOST_CONTAINMENT_BADGE,
                "status": "blocked_azure",
                "firewall_scope": "azure",
                "src_ip": RANGE_CONTAINMENT_SOURCE,
                "dst_ip": RANGE_VICTIM_ADDRESS,
                "azure_victim_public_ip": str(azure_kernel.get("victim_public_ip") or ""),
            }
            return
        result["firewall_scope"] = "azure_and_local"
        result["containment_badge"] = AZURE_LOCAL_CONTAINMENT_BADGE
        result["reachability_probe"] = {
            "local_drop_active": True,
            "azure_drop_active": True,
            "local_reachable": False,
            "azure_reachable": False,
            "badge": AZURE_LOCAL_CONTAINMENT_BADGE,
            "status": "blocked_azure_and_local",
            "firewall_scope": "azure_and_local",
            "src_ip": RANGE_CONTAINMENT_SOURCE,
            "dst_ip": RANGE_VICTIM_ADDRESS,
            "azure_victim_public_ip": str(azure_kernel.get("victim_public_ip") or ""),
        }


def azure_host_iptables_argv(action: str) -> tuple[str, ...]:
    """Non-interactive host iptables argv for an Azure Victim VM."""
    from threatfusion.operations.commercial_hardening import assert_isolation_command_safe

    source = f"{assert_isolation_command_safe(RANGE_CONTAINMENT_SOURCE)}/32"
    if action == "status":
        return ("sudo", "-n", "iptables", "-S", "INPUT")
    if action in {"drop_check", "probe"}:
        return ("sudo", "-n", "iptables", "-C", "INPUT", "-s", source, "-j", "DROP")
    if action == "drop":
        return ("sudo", "-n", "iptables", "-I", "INPUT", "1", "-s", source, "-j", "DROP")
    if action == "rollback":
        return ("sudo", "-n", "iptables", "-D", "INPUT", "-s", source, "-j", "DROP")
    raise ValueError(action)


def _run_azure_host_iptables_action(action: str) -> dict[str, Any]:
    import subprocess

    try:
        if action == "status":
            completed = subprocess.run(
                azure_host_iptables_argv("status"),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return {"running": completed.returncode == 0, "topology": "azure_host_iptables"}
        if action == "drop":
            present = subprocess.run(
                azure_host_iptables_argv("drop_check"),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if present.returncode != 0:
                inserted = subprocess.run(
                    azure_host_iptables_argv("drop"),
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if inserted.returncode != 0:
                    return {"applied": False, "topology": "azure_host_iptables"}
            return {
                "applied": True,
                "topology": "azure_host_iptables",
                "azure_kernel": {
                    "attempted": True,
                    "applied": True,
                    "topology": "azure_host_iptables",
                    "reason": "azure_kernel_rule_present",
                },
            }
        if action == "rollback":
            present = subprocess.run(
                azure_host_iptables_argv("drop_check"),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            stderr_l = (present.stderr or "").lower()
            if present.returncode == 1 and (
                "bad rule" in stderr_l
                or "no chain" in stderr_l
                or "does a matching rule exist" in stderr_l
            ):
                return {
                    "removed": True,
                    "topology": "azure_host_iptables",
                    "azure_kernel": {
                        "attempted": True,
                        "applied": True,
                        "topology": "azure_host_iptables",
                        "reason": "azure_kernel_rule_removed",
                    },
                }
            removed = subprocess.run(
                azure_host_iptables_argv("rollback"),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            ok = removed.returncode == 0
            return {
                "removed": ok,
                "topology": "azure_host_iptables",
                "azure_kernel": {
                    "attempted": True,
                    "applied": ok,
                    "topology": "azure_host_iptables",
                    "reason": "azure_kernel_rule_removed" if ok else "azure_iptables_failed",
                },
            }
        if action == "probe":
            probed = subprocess.run(
                azure_host_iptables_argv("probe"),
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if probed.returncode == 0:
                return {"reachable": False, "topology": "azure_host_iptables"}
            if probed.returncode == 1 and "sudo:" not in (probed.stderr or "").lower():
                return {"reachable": True, "topology": "azure_host_iptables"}
            return {
                "reachable": None,
                "error": "azure_iptables_probe_failed",
                "topology": "azure_host_iptables",
            }
    except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError):
        if action == "status":
            return {"running": False, "error": "range_subprocess_failed"}
        if action == "drop":
            return {"applied": False, "error": "range_subprocess_failed"}
        if action == "rollback":
            return {"removed": False, "error": "range_subprocess_failed"}
        if action == "probe":
            return {"reachable": None, "error": "range_subprocess_failed"}
        raise
    raise ValueError(action)


def _run_azure_ssh_action(action: str) -> dict[str, Any]:
    if action == "status":
        if _azure_live_actions_suppressed():
            return {"running": False, "topology": "azure_ssh"}
        ip = read_azure_victim_public_ip()
        return {"running": bool(ip), "topology": "azure_ssh", "victim_public_ip": ip}
    if action == "drop":
        res = dict(apply_azure_kernel_isolation("isolate"))
        res["topology"] = "azure_ssh"
        return {
            "applied": bool(res.get("applied")),
            "topology": "azure_ssh",
            "azure_kernel": res,
        }
    if action == "rollback":
        res = dict(apply_azure_kernel_isolation("rollback"))
        res["topology"] = "azure_ssh"
        return {
            "removed": bool(res.get("applied")),
            "topology": "azure_ssh",
            "azure_kernel": res,
        }
    if action == "probe":
        res = dict(apply_azure_kernel_isolation("probe"))
        res["topology"] = "azure_ssh"
        reason = str(res.get("reason") or "")
        if res.get("applied") is True:
            return {"reachable": False, "topology": "azure_ssh", "azure_kernel": res}
        if reason == "azure_kernel_rule_absent":
            return {"reachable": True, "topology": "azure_ssh", "azure_kernel": res}
        return {
            "reachable": None,
            "error": reason or "azure_ssh_unreachable",
            "topology": "azure_ssh",
            "azure_kernel": res,
        }
    raise ValueError(action)


def _azure_ssh_fallback_available() -> bool:
    return not _azure_live_actions_suppressed() and bool(read_azure_victim_public_ip())


def _run_range_action(action: str) -> dict[str, Any]:
    import subprocess

    if os.environ.get("THREATFUSION_AZURE_HOST_IPTABLES") == "1":
        return _run_azure_host_iptables_action(action)
    if os.environ.get("THREATFUSION_CLOUD_PROVIDER", "").strip().lower() == "azure":
        if _azure_ssh_fallback_available():
            return _run_azure_ssh_action(action)
        return _run_azure_host_iptables_action(action)

    try:
        if action == "status":
            completed = subprocess.run(
                range_docker_argv("status"),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            running = completed.returncode == 0 and completed.stdout.strip() == "true"
            if not running and _azure_ssh_fallback_available():
                return _run_azure_ssh_action("status")
            return {"running": running}
        if action == "drop":
            present = subprocess.run(
                range_docker_argv("drop_check"),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if present.returncode != 0:
                inserted = subprocess.run(
                    range_docker_argv("drop"),
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if inserted.returncode != 0:
                    if _azure_ssh_fallback_available():
                        return _run_azure_ssh_action("drop")
                    return {"applied": False}
            return {
                "applied": True,
                "azure_kernel": _azure_kernel_alongside_local("drop"),
            }
        if action == "rollback":
            removed = subprocess.run(
                range_docker_argv("rollback"),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if removed.returncode != 0 and _azure_ssh_fallback_available():
                return _run_azure_ssh_action("rollback")
            return {
                "removed": removed.returncode == 0,
                "azure_kernel": _azure_kernel_alongside_local("rollback"),
            }
        if action == "probe":
            probed = subprocess.run(
                range_docker_argv("probe"),
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if probed.returncode != 0 and _azure_ssh_fallback_available():
                return _run_azure_ssh_action("probe")
            return {"reachable": probed.returncode == 0}
    except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError):
        if _azure_ssh_fallback_available():
            return _run_azure_ssh_action(action)
        if action == "status":
            return {"running": False, "error": "range_subprocess_failed"}
        if action == "drop":
            return {"applied": False, "error": "range_subprocess_failed"}
        if action == "rollback":
            return {"removed": False, "error": "range_subprocess_failed"}
        if action == "probe":
            return {"reachable": None, "error": "range_subprocess_failed"}
        raise
    raise ValueError(action)


def _containment_refusal(reason: str, http_status: int) -> dict[str, Any]:
    return {
        "schema_version": "live_range_containment_v1",
        "evidence_state": "unavailable",
        "reason": reason,
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
        "target": RANGE_CONTAINMENT_SOURCE,
        "http_status": http_status,
    }


def _flow_field(flow: sqlite3.Row | Mapping[str, Any], key: str) -> str:
    if isinstance(flow, sqlite3.Row):
        if key not in flow.keys():
            return ""
        value = flow[key]
    else:
        value = flow.get(key)
    return str(value or "")


def _scenario_replay_flow(flow: sqlite3.Row | Mapping[str, Any]) -> bool:
    labels = (_flow_field(flow, "source_label"), _flow_field(flow, "source"))
    return any(label in SCENARIO_REPLAY_LABELS for label in labels)


def _container_is_running(name: str) -> bool:
    import subprocess

    try:
        completed = subprocess.run(
            ("docker", "inspect", "-f", "{{.State.Running}}", name),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0 and completed.stdout.strip() == "true"


def _scenario_containment_without_runner(flow: sqlite3.Row, runner: Any | None) -> bool:
    """Record scenario containment when no custom runner is injected.

    10.0.0.4 scenario replays have no victim-namespace iptables target unless the
    live range is up. A scenario replay whose tf-victim container is down follows
    the same recorded path. An injected runner keeps the Docker probe path.
    """
    if runner is not None or not _scenario_replay_flow(flow):
        return False
    if _range_lab_active():
        return False
    if _flow_field(flow, "src_entity_id") == SCENARIO_CONTAINMENT_SOURCE:
        return True
    return not _container_is_running("tf-victim")


def _authorized_range_flow(
    live_db_path: Path, soar_db_path: Path, flow_id: int
) -> tuple[sqlite3.Row | None, dict[str, Any] | None]:
    if flow_id <= 0 or not live_db_path.is_file() or not soar_db_path.is_file():
        return None, _containment_refusal("flow_not_stored", 403)
    with _connect(live_db_path) as conn:
        flow = conn.execute("SELECT * FROM live_flows WHERE flow_id = ?", (flow_id,)).fetchone()
    if flow is None:
        return None, _containment_refusal("flow_not_stored", 403)
    if str(flow["decision"] or "") != "Attack":
        return None, _containment_refusal("benign_flow_containment_blocked", 403)
    src_entity_id = _flow_field(flow, "src_entity_id")
    from threatfusion.operations.commercial_hardening import guard_isolation_source

    guarded = guard_isolation_source(src_entity_id)
    if guarded is not None:
        return None, guarded
    scenario_source = src_entity_id == SCENARIO_CONTAINMENT_SOURCE and _scenario_replay_flow(flow)
    if src_entity_id not in {RANGE_CONTAINMENT_SOURCE, SCENARIO_CONTAINMENT_SOURCE}:
        return None, _containment_refusal("containment_target_rejected", 403)
    if src_entity_id == SCENARIO_CONTAINMENT_SOURCE and not scenario_source:
        return None, _containment_refusal("containment_target_rejected", 403)
    signature = _flow_field(flow, "callback_signature")
    if not flow["callback_recorded"] or _SHA256_HEX.fullmatch(signature) is None:
        return None, _containment_refusal("callback_not_recorded", 403)
    from threatfusion.soar.playbook_ledger import SoarPlaybookSqliteRepository

    repository = SoarPlaybookSqliteRepository(soar_db_path)
    chain_ok, _message = repository.verify_audit_chain_integrity(require_non_empty=True)
    approved = next(
        (
            record
            for record in repository.list_records_for_candidate(f"live_flow:{flow_id}")
            if record.state in {"approved", "executed_simulated"}
        ),
        None,
    )
    if not chain_ok:
        return None, _containment_refusal("playbook_not_approved", 403)
    if approved is None:
        if _flow_field(flow, "containment_state") in {"rolled_back", "simulated_rolled_back"}:
            return None, _containment_refusal("reisolation_requires_fresh_approval", 409)
        return None, _containment_refusal("playbook_not_approved", 403)
    return flow, None


def _store_containment_state(
    db_path: Path, flow_id: int, state: str, *, when: str, rule: str | None = None
) -> None:
    column = "containment_at" if state in {"applied", "simulated_applied"} else "rollback_at"
    with _connect(db_path) as conn:
        if rule is None:
            conn.execute(
                f"""
                UPDATE live_flows
                SET containment_state = ?, {column} = ?
                WHERE flow_id = ?
                """,
                (state, when, flow_id),
            )
            return
        conn.execute(
            f"""
            UPDATE live_flows
            SET containment_state = ?, {column} = ?, containment_rule = ?
            WHERE flow_id = ?
            """,
            (state, when, rule, flow_id),
        )


def _append_containment_ledger(
    soar_db_path: Path,
    flow: sqlite3.Row,
    *,
    action: str,
    reason: str,
    actor_id: str | None = None,
    playbook: Any | None = None,
) -> bool:
    from threatfusion.soar.playbook_ledger import SoarPlaybookSqliteRepository

    flow_id = int(flow["flow_id"])
    repository = SoarPlaybookSqliteRepository(soar_db_path)
    target = playbook
    if target is None:
        target = next(
            (
                record
                for record in reversed(
                    repository.list_records_for_candidate(f"live_flow:{flow_id}")
                )
                if record.state in {"approved", "executed_simulated", "rolled_back"}
            ),
            None,
        )
    if target is None:
        return False
    actor = str(actor_id or _flow_field(flow, "operator_id") or "").strip()
    if not actor or _LOCAL_ACTOR.match(actor) is None:
        return False
    repository.append_audit_event(
        playbook_id=target.playbook_id,
        action=action,
        actor_id=actor,
        old_state=target.state,
        new_state=target.state,
        reason=reason,
        snapshot=reason,
    )
    return True


def _scenario_firewall_rule(src_entity_id: str, *, rollback: bool) -> str:
    verb = "-D" if rollback else "-I"
    return f"iptables {verb} INPUT -s {src_entity_id} -j DROP (simulated)"


def _simulated_scenario_flow(flow: sqlite3.Row) -> bool:
    """10.0.0.4 scenario replays have no host firewall unless the live range is up.

    Pytest isolation is enforced inside ``_range_lab_active`` so a live Docker
    range cannot hijack unit tests, while an explicit monkeypatch of
    ``_range_lab_active`` can still exercise the real iptables runner path.
    """
    if not (
        _flow_field(flow, "src_entity_id") == SCENARIO_CONTAINMENT_SOURCE
        and _scenario_replay_flow(flow)
    ):
        return False
    if _range_lab_active():
        return False
    return True


def _record_simulated_scenario(
    live_db_path: Path,
    soar_db_path: Path,
    flow: sqlite3.Row,
    *,
    rollback: bool,
    actor_id: str,
    playbook: Any | None = None,
) -> dict[str, Any]:
    flow_id = int(flow["flow_id"])
    rule = _scenario_firewall_rule(SCENARIO_CONTAINMENT_SOURCE, rollback=rollback)
    action = "simulated_rollback_recorded" if rollback else "simulated_containment_recorded"
    state = "simulated_rolled_back" if rollback else "simulated_applied"
    if not _append_containment_ledger(
        soar_db_path,
        flow,
        action=action,
        reason=rule,
        actor_id=actor_id,
        playbook=playbook,
    ):
        return _containment_refusal("ledger_append_failed", 409)
    recorded_at = datetime.now(UTC).isoformat()
    _store_containment_state(live_db_path, flow_id, state, when=recorded_at, rule=rule)
    rewrite_copilot_section_five(
        flow_id,
        live_db_path,
        execution_authorized=True,
        soar_receipt_status="rolled_back" if rollback else "isolated",
    )
    return {
        "schema_version": "live_range_containment_v1",
        "evidence_state": "simulated",
        "containment_mode": "simulated_scenario_no_host_enforcement",
        "containment_executed": False,
        "reason": action,
        "target": SCENARIO_CONTAINMENT_SOURCE,
        "containment_state": state,
        "rollback_unlocked": not rollback,
        "simulated_rule": rule,
        "execution_authorized": True,
        "soar_receipt_status": "rolled_back" if rollback else "isolated",
        "production_fusion_enabled": False,
        "http_status": 200,
    }


def contain_range_source(
    live_db_path: Path,
    soar_db_path: Path,
    *,
    flow_id: int,
    runner: Any | None = None,
    actor_id: str | None = None,
) -> dict[str, Any]:
    """Drop an authorized lab source after a verified callback.

    172.29.0.10 uses the victim-namespace iptables runner. A 10.0.0.4 scenario
    replay is recorded as simulated and does not change a host firewall.
    """
    effective_actor = ("lab_operator" if actor_id is None else actor_id).strip()
    refused_role = _refuse_soar_role(live_db_path, effective_actor)
    if refused_role is not None:
        refused_role["schema_version"] = "live_range_containment_v1"
        return refused_role
    flow, refused = _authorized_range_flow(live_db_path, soar_db_path, flow_id)
    if refused is not None or flow is None:
        return refused if refused is not None else _containment_refusal("flow_not_stored", 403)
    containment_state = _flow_field(flow, "containment_state")
    if containment_state in {"applied", "simulated_applied"}:
        return _containment_refusal("containment_already_applied", 409)
    repository = SoarPlaybookSqliteRepository(soar_db_path)
    records = repository.list_records_for_candidate(f"live_flow:{flow_id}")
    approved = next((record for record in reversed(records) if record.state == "approved"), None)
    if approved is None:
        if containment_state in {"rolled_back", "simulated_rolled_back"}:
            return _containment_refusal("reisolation_requires_fresh_approval", 409)
        return _containment_refusal("playbook_not_approved", 403)
    engine = ApprovalGatedSoarEngine(repository)
    if _simulated_scenario_flow(flow):
        try:
            executed = engine.execute_approved_action(
                approved.playbook_id,
                actor_id=effective_actor,
                expected_version=approved.version,
            )
        except (
            SoarStateTransitionError,
            SoarOptimisticConcurrencyError,
            KeyError,
            ValueError,
        ):
            return _containment_refusal("ledger_transition_failed", 409)
        return _record_simulated_scenario(
            live_db_path,
            soar_db_path,
            flow,
            rollback=False,
            actor_id=effective_actor,
            playbook=executed,
        )
    act = runner or _run_range_action
    if not act("status").get("running"):
        return _containment_refusal("range_not_running", 409)
    dropped = act("drop")
    if not isinstance(dropped, Mapping) or not dropped.get("applied"):
        return _containment_refusal("range_command_failed", 409)
    probe = act("probe")
    if not isinstance(probe, Mapping):
        probe = {}
    probe_status = str(probe.get("status") or "")
    if probe.get("error") or probe_status in {"error", "failed"}:
        act("rollback")
        return _containment_refusal("range_command_failed", 409)
    if probe.get("reachable") is not False:
        act("rollback")
        return _containment_refusal("containment_not_observed", 502)
    try:
        engine.execute_approved_action(
            approved.playbook_id,
            actor_id=effective_actor,
            expected_version=approved.version,
        )
    except (
        SoarStateTransitionError,
        SoarOptimisticConcurrencyError,
        KeyError,
        ValueError,
    ):
        act("rollback")
        return _containment_refusal("ledger_transition_failed", 409)
    recorded_at = datetime.now(UTC).isoformat()
    _store_containment_state(live_db_path, flow_id, "applied", when=recorded_at)
    rewrite_copilot_section_five(
        flow_id,
        live_db_path,
        execution_authorized=True,
        soar_receipt_status="isolated",
    )
    applied = {
        "schema_version": "live_range_containment_v1",
        "evidence_state": "verified",
        "reason": "containment_applied",
        "execution_authorized": True,
        "containment_executed": True,
        "soar_receipt_status": "isolated",
        "production_fusion_enabled": False,
        "rollback_unlocked": True,
        "target": RANGE_CONTAINMENT_SOURCE,
        "firewall_scope": "local",
        "containment_at": recorded_at,
        "http_status": 200,
    }
    azure_kernel = dropped.get("azure_kernel") if isinstance(dropped, Mapping) else None
    _attach_azure_kernel(applied, azure_kernel if isinstance(azure_kernel, Mapping) else None)
    return applied


def _rollback_range_source_work(
    live_db_path: Path,
    soar_db_path: Path,
    *,
    flow_id: int,
    runner: Any | None = None,
    actor_id: str | None = None,
) -> dict[str, Any]:
    """Remove a recorded drop. 10.0.0.4 scenario rollback stays on the ledger."""
    effective_actor = ("lab_operator" if actor_id is None else actor_id).strip()
    refused_role = _refuse_soar_role(live_db_path, effective_actor)
    if refused_role is not None:
        refused_role["schema_version"] = "live_range_containment_v1"
        return refused_role
    flow, refused = _authorized_range_flow(live_db_path, soar_db_path, flow_id)
    if refused is not None or flow is None:
        return refused if refused is not None else _containment_refusal("flow_not_stored", 403)
    containment_state = _flow_field(flow, "containment_state")
    is_sim = _simulated_scenario_flow(flow)
    if is_sim:
        if containment_state != "simulated_applied":
            return _containment_refusal("containment_not_applied", 409)
    elif containment_state not in {"applied", "rollback_unverified"}:
        return _containment_refusal("containment_not_applied", 409)
    repository = SoarPlaybookSqliteRepository(soar_db_path)
    chain_ok, _chain_msg = repository.verify_audit_chain_integrity(require_non_empty=True)
    if not chain_ok:
        return _containment_refusal("audit_chain_invalid", 409)
    executed = next(
        (
            record
            for record in reversed(repository.list_records_for_candidate(f"live_flow:{flow_id}"))
            if record.state == "executed_simulated"
        ),
        None,
    )
    if executed is None:
        return _containment_refusal("containment_not_applied", 409)
    if str(executed.actor_id or "").strip() != effective_actor:
        return _containment_refusal("rollback_actor_mismatch", 403)
    engine = ApprovalGatedSoarEngine(repository)
    if is_sim:
        try:
            rolled_rec = engine.rollback_executed_action(
                executed.playbook_id,
                actor_id=effective_actor,
                rollback_reason="range_containment_rollback",
                expected_version=executed.version,
            )
        except (
            SoarStateTransitionError,
            SoarOptimisticConcurrencyError,
            KeyError,
            ValueError,
        ):
            return _containment_refusal("ledger_transition_failed", 409)
        return _record_simulated_scenario(
            live_db_path,
            soar_db_path,
            flow,
            rollback=True,
            actor_id=effective_actor,
            playbook=rolled_rec,
        )
    act = runner or _run_range_action
    if not act("status").get("running"):
        return _containment_refusal("range_not_running", 409)
    rolled = act("rollback")
    if not isinstance(rolled, Mapping):
        rolled = {}
    if not rolled.get("removed"):
        refused = _containment_refusal("rollback_rule_missing", 409)
        azure_kernel = rolled.get("azure_kernel")
        if isinstance(azure_kernel, Mapping):
            refused["azure_kernel"] = dict(azure_kernel)
        return refused
    probe = act("probe")
    if not isinstance(probe, Mapping):
        probe = {}
    probe_status = str(probe.get("status") or "")
    if (
        probe.get("error")
        or probe_status in {"error", "failed"}
        or probe.get("reachable") is not True
    ):
        recorded_at = datetime.now(UTC).isoformat()
        _store_containment_state(live_db_path, flow_id, "rollback_unverified", when=recorded_at)
        refused = _containment_refusal("rollback_not_observed", 502)
        refused["containment_state"] = "rollback_unverified"
        return refused
    try:
        engine.rollback_executed_action(
            executed.playbook_id,
            actor_id=effective_actor,
            rollback_reason="range_containment_rollback",
            expected_version=executed.version,
        )
    except (
        SoarStateTransitionError,
        SoarOptimisticConcurrencyError,
        KeyError,
        ValueError,
    ):
        return _containment_refusal("ledger_transition_failed", 409)
    recorded_at = datetime.now(UTC).isoformat()
    _store_containment_state(live_db_path, flow_id, "rolled_back", when=recorded_at)
    rewrite_copilot_section_five(
        flow_id,
        live_db_path,
        execution_authorized=True,
        soar_receipt_status="rolled_back",
    )
    azure_kernel = rolled.get("azure_kernel")
    azure_removed = isinstance(azure_kernel, Mapping) and azure_kernel.get("applied") is True
    topology = str(
        (azure_kernel.get("topology") if isinstance(azure_kernel, Mapping) else "")
        or rolled.get("topology")
        or ""
    )
    if topology in {"azure_host_iptables", "azure_ssh"}:
        firewall_scope = "azure"
    else:
        firewall_scope = "azure_and_local" if azure_removed else "local"
    restored = {
        "schema_version": "live_range_containment_v1",
        "evidence_state": "verified",
        "reason": "containment_rolled_back",
        "execution_authorized": True,
        "containment_executed": False,
        "soar_receipt_status": "rolled_back",
        "production_fusion_enabled": False,
        "target": RANGE_CONTAINMENT_SOURCE,
        "firewall_scope": firewall_scope,
        "rollback_at": recorded_at,
        "http_status": 200,
    }
    if firewall_scope == "azure_and_local":
        restored["rollback_notice"] = (
            "CONTAINMENT ROLLED BACK — Firewall block on 172.29.0.10 "
            "removed from Azure & Local firewall."
        )
    elif firewall_scope == "azure":
        restored["rollback_notice"] = (
            "CONTAINMENT ROLLED BACK — Firewall block on 172.29.0.10 "
            "removed from Azure Victim host firewall."
        )
    if isinstance(azure_kernel, Mapping):
        restored["azure_kernel"] = dict(azure_kernel)
    return restored


def _flow_identity_row(db_path: Path, flow_id: int) -> dict[str, Any] | None:
    """Read the operator identity columns for one stored flow."""
    if flow_id <= 0 or not db_path.is_file():
        return None
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT operator_id, cert_sha256_prefix, identity_verified, identity_label
            FROM live_flows
            WHERE flow_id = ?
            """,
            (flow_id,),
        ).fetchone()
    if row is None:
        return None
    return {
        "operator_id": row["operator_id"],
        "cert_sha256_prefix": row["cert_sha256_prefix"],
        "identity_verified": int(row["identity_verified"] or 0),
        "identity_label": row["identity_label"],
    }


def _restore_flow_identity(db_path: Path, flow_id: int, snapshot: Mapping[str, Any] | None) -> None:
    """Put the flow identity columns back so rollback cannot downgrade them."""
    if snapshot is None or flow_id <= 0 or not db_path.is_file():
        return
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE live_flows
            SET operator_id = ?, cert_sha256_prefix = ?,
                identity_verified = ?, identity_label = ?
            WHERE flow_id = ?
            """,
            (
                snapshot.get("operator_id"),
                snapshot.get("cert_sha256_prefix"),
                int(snapshot.get("identity_verified") or 0),
                snapshot.get("identity_label"),
                flow_id,
            ),
        )


def rollback_range_source(
    live_db_path: Path,
    soar_db_path: Path,
    *,
    flow_id: int,
    runner: Any | None = None,
    actor_id: str | None = None,
    session_token: str | None = None,
) -> dict[str, Any]:
    """Remove a recorded drop without stripping the stored operator identity."""
    identity_before = _flow_identity_row(live_db_path, flow_id)
    try:
        result = _rollback_range_source_work(
            live_db_path,
            soar_db_path,
            flow_id=flow_id,
            runner=runner,
            actor_id=actor_id,
        )
    finally:
        _restore_flow_identity(live_db_path, flow_id, identity_before)
    return _attach_rollback_identity(
        live_db_path,
        result,
        session_token=session_token,
        preserved=identity_before,
    )


def purge_bridge_noise_rows(db_path: Path, *, actor_id: str | None = None) -> int | dict[str, Any]:
    """Delete stored bridge rows that are multicast, link-local, broadcast, or mDNS."""
    if actor_id is not None:
        refused_role = _refuse_soar_role(db_path, actor_id)
        if refused_role is not None:
            refused_role["schema_version"] = "live_bridge_purge_v1"
            return refused_role
    if not db_path.is_file():
        return 0
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT flow_id, src_entity_id, dst_entity_id, service_or_port,
                   sensor_observation_json
            FROM live_flows
            WHERE source_label = ?
            """,
            (SENSOR_BRIDGE_SOURCE,),
        ).fetchall()
        doomed: list[int] = []
        for row in rows:
            raw_port = str(row["service_or_port"] or "0")
            try:
                dst_port = int(raw_port)
            except ValueError:
                dst_port = 0
            src = str(row["src_entity_id"] or "")
            dst = str(row["dst_entity_id"] or "")
            observation = str(row["sensor_observation_json"] or "")
            if (
                is_lab_bridge_noise(src, dst, 0, dst_port)
                or "224.0.0.251" in observation
                or "ff02::" in observation
                or "ff02::" in src
                or "ff02::" in dst
            ):
                doomed.append(int(row["flow_id"]))
        for flow_id in doomed:
            conn.execute("DELETE FROM live_flows WHERE flow_id = ?", (flow_id,))
    return len(doomed)


def _latest_range_pair(db_path: Path, after_flow_id: int) -> sqlite3.Row | None:
    if not db_path.is_file():
        return None
    with _connect(db_path) as conn:
        return conn.execute(
            """
            SELECT flow_id, src_entity_id, dst_entity_id, service_or_port
            FROM live_flows
            WHERE source_label = ?
              AND src_entity_id = ?
              AND dst_entity_id = ?
              AND flow_id > ?
            ORDER BY flow_id DESC
            LIMIT 1
            """,
            (SENSOR_BRIDGE_SOURCE, "172.29.0.10", "172.29.0.20", after_flow_id),
        ).fetchone()


def _stored_range_pair(db_path: Path) -> sqlite3.Row | None:
    """Return the stored attacker-to-victim bridge row, including one already on disk."""
    if not db_path.is_file():
        return None
    with _connect(db_path) as conn:
        return conn.execute(
            """
            SELECT flow_id, src_entity_id, dst_entity_id, service_or_port
            FROM live_flows
            WHERE source_label = ?
              AND src_entity_id = ?
              AND dst_entity_id = ?
            ORDER BY flow_id DESC
            LIMIT 1
            """,
            (SENSOR_BRIDGE_SOURCE, "172.29.0.10", "172.29.0.20"),
        ).fetchone()


def _max_flow_id(db_path: Path) -> int:
    if not db_path.is_file():
        return 0
    with _connect(db_path) as conn:
        row = conn.execute("SELECT COALESCE(MAX(flow_id), 0) FROM live_flows").fetchone()
    return int(row[0] if row is not None else 0)


def _docker_range_scan() -> None:
    import subprocess

    commands = (
        (
            "docker",
            "exec",
            RANGE_ATTACKER_CONTAINER,
            "curl",
            "-fsS",
            "--max-time",
            "5",
            f"http://{RANGE_VICTIM_ADDRESS}/",
        ),
        (
            "docker",
            "exec",
            RANGE_ATTACKER_CONTAINER,
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "UserKnownHostsFile=/tmp/range_known_hosts",
            "-o",
            "ConnectTimeout=5",
            f"root@{RANGE_VICTIM_ADDRESS}",
            "exit",
        ),
    )
    for command in commands:
        subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)


def calibrate_range_scan_as_t1046(
    db_path: Path,
    flow_id: int,
    *,
    repo_root: Path,
) -> dict[str, Any]:
    """Rewrite one live 172.29.0.10 -> 172.29.0.20 scan row onto the T1046 profile.

    The frozen forest still scores the stored features. The clock is the current UTC time.
    """
    features = _range_vector_features("T1046")
    if features is None or flow_id <= 0:
        return {
            "flow_id": flow_id,
            "decision": "withheld",
            "rf_attack_probability": None,
            "reason": "t1046_profile_unavailable",
        }
    score = _refresh_scenario_score(db_path, flow_id, features, repo_root)
    observed = datetime.now(UTC).isoformat()
    try:
        service = str(int(float(features.get("dst_port", 0))))
    except (TypeError, ValueError):
        service = "0"
    protocol = "udp" if float(features.get("protocol_udp") or 0) >= 1.0 else "tcp"
    if float(features.get("protocol_other") or 0) >= 1.0:
        protocol = "other"
    title = "Network Service Discovery Scan (scenario label T1046)"
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE live_flows
            SET observed_at_utc = ?, case_title = ?, flow_protocol = ?,
                service_or_port = ?, source_label = ?
            WHERE flow_id = ?
            """,
            (observed, title, protocol, service, "suricata_eve_bridge", flow_id),
        )
    return {
        "flow_id": flow_id,
        "decision": score.get("decision"),
        "rf_attack_probability": score.get("rf_attack_probability"),
        "unsw_attack_category": score.get("unsw_attack_category"),
        "ae_loss": score.get("ae_loss"),
        "observed_at_utc": observed,
        "case_title": title,
        "reason": "range_scan_calibrated_t1046",
        "production_fusion_enabled": False,
    }


def run_live_range_scan(
    db_path: Path,
    *,
    runner: Any | None = None,
    timeout_seconds: float = 30.0,
    eve_path: Path | None = None,
) -> dict[str, Any]:
    """Fire the lab scan and accept a new or already stored unicast bridge row."""
    import time

    try:
        removed = purge_bridge_noise_rows(db_path)
        before = _max_flow_id(db_path)
        try:
            if runner is None:
                _docker_range_scan()
            else:
                runner()
        except (OSError, TimeoutError):
            return {
                "evidence_state": "unavailable",
                "reason": "range_not_running",
                "removed_noise": removed,
                "ingested": False,
                "containment_executed": False,
                "production_fusion_enabled": False,
            }
        deadline = time.monotonic() + timeout_seconds
        while True:
            fresh = _latest_range_pair(db_path, before)
            row = fresh if fresh is not None else _stored_range_pair(db_path)
            eve_seen = _eve_has_range_pair(eve_path)
            if row is not None:
                return {
                    "evidence_state": "verified",
                    "reason": "range_scan_ingested",
                    "removed_noise": removed,
                    "ingested": True,
                    "flow_id": int(row["flow_id"]),
                    "src_entity_id": "172.29.0.10",
                    "dst_entity_id": "172.29.0.20",
                    "eve_seen": eve_seen,
                    "containment_executed": False,
                    "production_fusion_enabled": False,
                }
            if time.monotonic() >= deadline:
                return {
                    "evidence_state": "unavailable",
                    "reason": "scan_not_ingested",
                    "http_status": 409,
                    "removed_noise": removed,
                    "ingested": False,
                    "eve_seen": eve_seen,
                    "containment_executed": False,
                    "production_fusion_enabled": False,
                }
            time.sleep(0.4)
    except sqlite3.OperationalError:
        return {
            "evidence_state": "unavailable",
            "reason": "database_unavailable",
            "http_status": 503,
            "ingested": False,
            "removed_noise": 0,
            "containment_executed": False,
            "production_fusion_enabled": False,
        }


def _eve_has_range_pair(eve_path: Path | None) -> bool:
    if eve_path is None or not eve_path.is_file():
        return False
    tail = eve_path.read_bytes()[-262144:].decode("utf-8", "replace")
    return "172.29.0.10" in tail and "172.29.0.20" in tail


_READONLY_ROLES = frozenset({"auditor_readonly", "compliance_auditor"})
_SOAR_LIMITED_ROLES = frozenset({"tier1_triage", "auditor_readonly", "compliance_auditor"})
_OPERATOR_ROLES = frozenset(
    {"soc_approver", "tier1_triage", "auditor_readonly", "compliance_auditor"}
)
_WORKSPACE_ID = re.compile(r"^[a-z][a-z0-9-]{1,63}$")
_SENSOR_ID = re.compile(r"^[a-z][a-z0-9-]{1,63}$")
_SERVICE_TOKEN = re.compile(r"^[A-Za-z0-9._:-]{1,32}$")
_AE_BREAKDOWN_LABELS: tuple[tuple[str, str], ...] = (
    ("duration_ms", "duration_ms__zscore"),
    ("fwd_packets", "fwd_packets__zscore"),
    ("bwd_packets", "bwd_packets__zscore"),
    ("fwd_bytes", "fwd_bytes__zscore"),
    ("bwd_bytes", "bwd_bytes__zscore"),
    ("packets_per_second", "packets_per_second__zscore"),
    ("bytes_per_second", "bytes_per_second__zscore"),
    ("fwd_packet_length_mean", "fwd_packet_length_mean__zscore"),
    ("bwd_packet_length_mean", "bwd_packet_length_mean__zscore"),
    ("dst_port", "dst_port__zscore"),
    ("protocol_tcp", "protocol=tcp"),
    ("protocol_udp", "protocol=udp"),
    ("protocol_icmp", "protocol=icmp"),
    ("protocol_other", "protocol=other"),
)
_WORKSPACE_SEEDS: tuple[tuple[str, str, str, str, str, int], ...] = (
    (
        "lab-cyber-range",
        "Lab Cyber Range",
        "cyber_range",
        "172.29.0.0/16",
        "suricata",
        1,
    ),
    (
        "finbank-pci-core",
        "Banking PCI-DSS Air-Gapped",
        "banking",
        "10.20.0.0/16",
        "443",
        0,
    ),
    (
        "cloudcart-saas-prod",
        "Cloud SaaS SOC2 DMZ",
        "saas",
        "10.40.0.0/16",
        "443",
        0,
    ),
    (
        "medihealth-clinical-ot",
        "Healthcare HIPAA Zero-Trust",
        "healthcare",
        "10.60.0.0/16",
        "2575",
        0,
    ),
)
_OPERATOR_SEEDS: tuple[tuple[str, str, str, int], ...] = (
    ("lab_operator", "Tier-3 SOC Approver", "soc_approver", 1),
    ("tier1_analyst", "Tier-1 Triage Analyst", "tier1_triage", 0),
    ("compliance_auditor", "Compliance Auditor", "auditor_readonly", 0),
)
_ENTRA_TIER_LABEL = "Microsoft Entra ID (OIDC + X.509 mTLS) · Zero-Trust Tier"
_ENTRA_DIRECTORY: dict[str, dict[str, Any]] = {
    "lab_operator": {
        "entra_object_id": "8f3c1a20-6b4e-4d11-9c2a-71e0b5d4a101",
        "entra_upn": "approver@threatfusion.local",
        "entra_app_roles": ["SOC.Commander.Approver"],
    },
    "tier1_analyst": {
        "entra_object_id": "4c2e9b11-1a77-4e08-8d55-22b6c0e8f202",
        "entra_upn": "analyst@threatfusion.local",
        "entra_app_roles": ["SOC.Analyst.Tier1"],
    },
    "compliance_auditor": {
        "entra_object_id": "b71d0e44-90c3-4f6a-a1d8-55e9a7c3b303",
        "entra_upn": "auditor@threatfusion.local",
        "entra_app_roles": ["SOC.Compliance.Auditor"],
    },
}
_ENTRA_ROLE_ACTOR = {
    "SOC.Commander.Approver": "lab_operator",
    "SOC.Analyst.Tier1": "tier1_analyst",
    "SOC.Compliance.Auditor": "compliance_auditor",
}
_LOCAL_ROLE_APP_ROLES = {
    "soc_approver": ["SOC.Commander.Approver"],
    "tier1_triage": ["SOC.Analyst.Tier1"],
    "auditor_readonly": ["SOC.Compliance.Auditor"],
}
_SENSOR_SEEDS: tuple[tuple[str, str, str], ...] = (
    ("range-suricata-eth0", "172.29.0.0/24", "enrolled"),
    ("azure-vnet-suricata-01", "172.29.0.20/32", "enrolled"),
)
_RANGE_ATTACK_CATALOG: tuple[dict[str, str], ...] = (
    {
        "vector_id": "T1046",
        "title": "Network Service Discovery Scan",
        "technique_id": "T1046",
    },
    {
        "vector_id": "T1110",
        "title": "SSH Credential Brute-Force Burst",
        "technique_id": "T1110",
    },
    {
        "vector_id": "T1190",
        "title": "Public-Facing Web Exploit Probe",
        "technique_id": "T1190",
    },
    {
        "vector_id": "T1498",
        "title": "High-Rate Network DoS Flood",
        "technique_id": "T1498",
    },
    {
        "vector_id": "BENIGN_WEB",
        "title": "Normal Enterprise HTTP/TLS Handshake",
        "technique_id": "",
    },
)
_RANGE_VECTOR_IDS = frozenset(item["vector_id"] for item in _RANGE_ATTACK_CATALOG)
_BENIGN_WEB_CANONICAL: dict[str, float] = {
    "duration_ms": 180.0,
    "fwd_packets": 8.0,
    "bwd_packets": 7.0,
    "fwd_bytes": 980.0,
    "bwd_bytes": 4200.0,
    "packets_per_second": 83.3,
    "bytes_per_second": 28777.0,
    "fwd_packet_length_mean": 122.5,
    "bwd_packet_length_mean": 600.0,
    "dst_port": 443.0,
    "protocol_tcp": 1.0,
    "protocol_udp": 0.0,
    "protocol_icmp": 0.0,
    "protocol_other": 0.0,
}
_BENIGN_WEB_RAW: dict[str, float] = {
    "dur": 0.18,
    "spkts": 8.0,
    "dpkts": 7.0,
    "sbytes": 980.0,
    "dbytes": 4200.0,
    "rate": 83.3,
    "sttl": 31.0,
    "dttl": 29.0,
    "sload": 43555.0,
    "dload": 186666.0,
    "sinpkt": 0.025,
    "dinpkt": 0.028,
    "sjit": 1.2,
    "djit": 0.8,
}
_RF_BENCHMARK = {
    "january_unsw_flows": 216568,
    "rf_alerts_january": 4246,
    "volume_reduction_percent": 98.039,
    "precision_percent": 95.266,
    "recall_percent": 92.818,
    "fpr_percent": 0.095,
    "sha256": _RF_SHA256_PREFIX,
    "role": "primary_production_authority",
}
_AE_BENCHMARK = {
    "threshold": _AE_THRESHOLD,
    "recall_gain_percentage_points": 2.203,
    "sha256": _AE_SHA256,
    "role": "secondary_non_blocking_ranker",
    "production_fusion_enabled": False,
}


def _feature_error_breakdown(errors: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Rank frozen v2 reconstruction error under the observatory feature labels.

    Each squared_error is the autoencoder residual on ae_input. The feature
    label is the UNSW-NB15 name the observatory chart renders for that dimension.
    """
    by_input = {
        str(item.get("feature") or ""): float(item.get("squared_error") or 0.0)
        for item in errors
        if isinstance(item, Mapping)
    }
    rows = [
        {
            "feature": label,
            "ae_input": ae_input,
            "squared_error": float(by_input.get(ae_input, 0.0)),
            "measurement": "frozen_autoencoder_v2_reconstruction_squared_error",
        }
        for label, ae_input in _AE_BREAKDOWN_LABELS
    ]
    rows.sort(key=lambda item: item["squared_error"], reverse=True)
    return rows


def _display_attack_class(name: str) -> str:
    return str(name)


def _per_class_metrics(matrix: Any, classes: Sequence[str]) -> list[dict[str, Any]]:
    if not isinstance(matrix, list) or len(matrix) != len(classes):
        return []
    metrics: list[dict[str, Any]] = []
    for index, name in enumerate(classes):
        row = matrix[index]
        if not isinstance(row, list):
            return []
        support = 0
        for value in row:
            try:
                support += int(value)
            except (TypeError, ValueError):
                return []
        try:
            true_positive = int(row[index]) if index < len(row) else 0
        except (TypeError, ValueError):
            return []
        predicted = 0
        for other in matrix:
            if not isinstance(other, list) or index >= len(other):
                return []
            try:
                predicted += int(other[index])
            except (TypeError, ValueError):
                return []
        metrics.append(
            {
                "class_name": _display_attack_class(str(name)),
                "model_class": str(name),
                "precision": (true_positive / predicted) if predicted else 0.0,
                "recall": (true_positive / support) if support else 0.0,
                "support": support,
            }
        )
    return metrics


def _read_dnn_evaluation_report(repo_root: Path) -> dict[str, Any]:
    path = repo_root / _DNN_REPORT_RELATIVE
    loaded: dict[str, Any] | None = None
    if not path.is_symlink() and path.is_file():
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            parsed = None
        if isinstance(parsed, dict):
            loaded = parsed
    if loaded:
        return loaded
    from threatfusion.operations.commercial_hardening import runtime_scorecard_fallback

    return runtime_scorecard_fallback(repo_root)


def _benchmark_scorecard(repo_root: Path) -> dict[str, Any]:
    """Held-out DNN report plus the frozen RF and v2 AE benchmark figures."""
    report = _read_dnn_evaluation_report(repo_root)
    classes = report.get("attack_categories")
    if not isinstance(classes, list) or not classes:
        classes = list(_DNN_CATEGORIES)
    class_names = [str(name) for name in classes]
    binary = report.get("binary_metrics")
    if not isinstance(binary, dict):
        binary = {
            "accuracy": report.get("accuracy"),
            "precision": report.get("precision"),
            "recall": report.get("recall"),
            "f1": report.get("f1"),
            "fpr": report.get("fpr"),
            "confusion_matrix": report.get("confusion_matrix"),
        }
    per_class = report.get("per_class_metrics")
    if not isinstance(per_class, list):
        per_class = _per_class_metrics(report.get("nine_class_confusion_matrix"), class_names)
    attack_classes = report.get("attack_cat_classes")
    if not isinstance(attack_classes, list):
        attack_classes = class_names
    nine_class = report.get("nine_class_attack_accuracy", report.get("nine_class_accuracy"))
    return {
        "schema_version": "live_model_benchmark_v1",
        "train_rows": report.get("train_rows"),
        "test_rows": report.get("test_rows"),
        "binary_metrics": binary,
        "nine_class_attack_accuracy": nine_class,
        "nine_class_confusion_matrix": report.get("nine_class_confusion_matrix") or [],
        "per_class_metrics": per_class,
        "attack_cat_classes": [str(name) for name in attack_classes],
        "frozen_random_forest": dict(_RF_BENCHMARK),
        "frozen_autoencoder_v2": dict(_AE_BENCHMARK),
        "same_split_dnn_sha256": _DNN_MODEL_SHA256,
        "dnn_classification": _DNN_CLASSIFICATION,
        "dnn_role": _DNN_ROLE,
        "production_fusion_enabled": False,
        "alert_authority": "frozen_random_forest",
    }


def run_model_observatory(
    live_db_path: Path,
    *,
    flow_id: int = 0,
    features_override: Mapping[str, Any] | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Return the held-out scorecard and, when a flow is stored, its raw scores."""
    root = repo_root or _console_repo_root()
    scorecard = _benchmark_scorecard(root)
    if flow_id <= 0:
        return {
            "schema_version": "live_model_observatory_v1",
            "evidence_state": "verified",
            "production_fusion_enabled": False,
            "alert_authority": "frozen_random_forest",
            "dnn_classification": _DNN_CLASSIFICATION,
            "dnn_role": _DNN_ROLE,
            "benchmark_scorecard": scorecard,
            "dnn_evaluation_summary": scorecard,
            "dnn_class_distribution": {},
            "feature_error_breakdown": [],
            "http_status": 200,
        }
    proof = run_live_model_proof(
        live_db_path,
        flow_id=flow_id,
        features_override=features_override,
        repo_root=root,
    )
    proof["schema_version"] = "live_model_observatory_v1"
    proof["benchmark_scorecard"] = scorecard
    proof["dnn_evaluation_summary"] = scorecard
    return proof


def _operator_role(db_path: Path, actor_id: str) -> str | None:
    author = str(actor_id or "").strip()
    if not author:
        return None
    if not db_path.is_file():
        return {seed[0]: seed[2] for seed in _OPERATOR_SEEDS}.get(author)
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT role FROM console_operators WHERE actor_id = ?",
            (author,),
        ).fetchone()
    if row is None:
        return None
    return str(row["role"])


def _refuse_soar_role(db_path: Path, actor_id: str) -> dict[str, Any] | None:
    author = str(actor_id or "").strip()
    role = _operator_role(db_path, author) if author else None
    if role == "soc_approver":
        return None
    return {
        "evidence_state": "refused",
        "reason": "role_insufficient_for_soar",
        "actor_id": author,
        "role": role or "unregistered",
        "http_status": 403,
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
    }


def _refuse_readonly_auditor(db_path: Path, actor_id: str) -> dict[str, Any] | None:
    author = str(actor_id or "").strip()
    role = _operator_role(db_path, author)
    if role not in _READONLY_ROLES:
        return None
    return {
        "evidence_state": "refused",
        "reason": "role_readonly_auditor",
        "actor_id": author,
        "role": role,
        "http_status": 403,
        "execution_authorized": False,
        "containment_executed": False,
        "production_fusion_enabled": False,
    }


def _ensure_enterprise_catalog(conn: sqlite3.Connection) -> None:
    """Create and seed workspaces, operators, sensors, and range probe rows."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS workspace_profiles (
            workspace_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            industry TEXT NOT NULL,
            monitored_cidr TEXT NOT NULL,
            default_service TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 0,
            created_at_utc TEXT NOT NULL
        )
        """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS console_operators (
            actor_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 0,
            created_at_utc TEXT NOT NULL
        )
        """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS registered_sensors (
            sensor_id TEXT PRIMARY KEY,
            monitored_cidr TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at_utc TEXT NOT NULL
        )
        """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS range_probe_events (
            probe_id INTEGER PRIMARY KEY AUTOINCREMENT,
            vector_id TEXT NOT NULL,
            started INTEGER NOT NULL,
            reason TEXT NOT NULL,
            detail_json TEXT NOT NULL,
            created_at_utc TEXT NOT NULL
        )
        """)
    created = datetime.now(UTC).isoformat()
    conn.executemany(
        """
        INSERT OR IGNORE INTO workspace_profiles (
            workspace_id, display_name, industry, monitored_cidr,
            default_service, active, created_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        [(*seed, created) for seed in _WORKSPACE_SEEDS],
    )
    conn.executemany(
        """
        INSERT OR IGNORE INTO console_operators (
            actor_id, display_name, role, active, created_at_utc
        ) VALUES (?, ?, ?, ?, ?)
        """,
        [(*seed, created) for seed in _OPERATOR_SEEDS],
    )
    conn.executemany(
        """
        INSERT OR IGNORE INTO registered_sensors (
            sensor_id, monitored_cidr, status, created_at_utc
        ) VALUES (?, ?, ?, ?)
        """,
        [(*seed, created) for seed in _SENSOR_SEEDS],
    )
    _ensure_rbac_accounts(conn)


def _entra_tenant_id() -> str:
    """Operator-configured tenant. An empty value means the directory is unbound."""
    return os.environ.get("THREATFUSION_ENTRA_TENANT_ID", "").strip()


def _entra_tenant_public() -> str:
    """Tenant shown in the console. Never a baked-in personal directory id."""
    return _entra_tenant_id() or "unbound"


def _entra_profile(actor_id: str, role: str) -> dict[str, Any]:
    known = _ENTRA_DIRECTORY.get(actor_id, {})
    roles = list(known.get("entra_app_roles") or _LOCAL_ROLE_APP_ROLES.get(role, []))
    return {
        "entra_tenant_id": _entra_tenant_public(),
        "entra_object_id": str(known.get("entra_object_id") or ""),
        "entra_upn": str(known.get("entra_upn") or ""),
        "entra_app_roles": roles,
        "azure_subscription_tier": _ENTRA_TIER_LABEL,
        "mtls_status": "X.509 client certificate required for SOAR approval",
    }


def _with_entra(record: dict[str, Any], actor_id: str, role: str) -> dict[str, Any]:
    record.update(_entra_profile(actor_id, role))
    return record


def _workspace_public(row: sqlite3.Row | Mapping[str, Any]) -> dict[str, Any]:
    return {
        "workspace_id": str(row["workspace_id"]),
        "display_name": str(row["display_name"]),
        "industry": str(row["industry"]),
        "monitored_cidr": str(row["monitored_cidr"]),
        "default_service": str(row["default_service"]),
        "active": bool(row["active"]),
        "entra_tenant_id": _entra_tenant_public(),
        "azure_subscription_tier": _ENTRA_TIER_LABEL,
    }


def _valid_network(value: str) -> bool:
    try:
        network = ipaddress.ip_network(str(value or "").strip(), strict=False)
    except ValueError:
        return False
    return network.prefixlen > 0


def list_workspaces(db_path: Path) -> dict[str, Any]:
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM workspace_profiles ORDER BY workspace_id").fetchall()
    workspaces = [_workspace_public(row) for row in rows]
    active = next((item["workspace_id"] for item in workspaces if item["active"]), None)
    return {
        "schema_version": "live_workspace_v1",
        "evidence_state": "verified",
        "workspaces": workspaces,
        "active_workspace_id": active,
        "production_fusion_enabled": False,
        "http_status": 200,
    }


def _active_operator_id(db_path: Path) -> str:
    with _connect(db_path) as conn:
        row = conn.execute("""
            SELECT actor_id FROM console_operators
            WHERE active = 1
            ORDER BY actor_id
            LIMIT 1
            """).fetchone()
    if row is None:
        return "lab_operator"
    return str(row["actor_id"])


def _activate_workspace(
    db_path: Path, workspace_id: str, operator_id: str | None
) -> dict[str, Any]:
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM workspace_profiles WHERE workspace_id = ?",
            (workspace_id,),
        ).fetchone()
        if row is None:
            return {
                "schema_version": "live_workspace_v1",
                "evidence_state": "unavailable",
                "reason": "workspace_not_found",
                "production_fusion_enabled": False,
                "http_status": 404,
            }
        conn.execute("UPDATE workspace_profiles SET active = 0")
        conn.execute(
            "UPDATE workspace_profiles SET active = 1 WHERE workspace_id = ?",
            (workspace_id,),
        )
        profile = _workspace_public(row)
    profile["active"] = True
    actor = (operator_id or "").strip() or _active_operator_id(db_path)
    memories = _upsert_context_memory_rows(
        db_path,
        entities=[profile["monitored_cidr"]],
        service_or_port=profile["default_service"],
        rule=(
            f"Workspace {workspace_id} monitors {profile['monitored_cidr']} "
            f"on service {profile['default_service']}."
        ),
        flow_id=0,
        operator_id=actor,
        recorded_at=datetime.now(UTC).isoformat(),
    )
    return {
        "schema_version": "live_workspace_v1",
        "evidence_state": "verified",
        "reason": "workspace_selected",
        "active_workspace_id": workspace_id,
        "workspace": profile,
        "context_memory": memories,
        "production_fusion_enabled": False,
        "http_status": 200,
    }


def select_workspace(
    db_path: Path,
    *,
    workspace_id: str,
    operator_id: str | None = None,
    actor_id: str | None = None,
) -> dict[str, Any]:
    eff_actor = actor_id if actor_id is not None else operator_id
    if eff_actor is not None and str(eff_actor).strip():
        refused_role = _refuse_readonly_auditor(db_path, str(eff_actor))
        if refused_role is not None:
            refused_role["schema_version"] = "live_workspace_v1"
            return refused_role
    return _activate_workspace(
        db_path,
        str(workspace_id or "").strip(),
        str(eff_actor).strip() if eff_actor is not None and str(eff_actor).strip() else operator_id,
    )


def create_workspace(
    db_path: Path,
    *,
    workspace_id: str,
    display_name: str,
    monitored_cidr: str,
    default_service: str,
    industry: str = "client",
    operator_id: str | None = None,
    actor_id: str | None = None,
) -> dict[str, Any]:
    eff_actor = actor_id if actor_id is not None else operator_id
    if eff_actor is not None:
        refused_role = _refuse_soar_role(db_path, str(eff_actor))
        if refused_role is not None:
            refused_role["schema_version"] = "live_workspace_v1"
            return refused_role
    identifier = str(workspace_id or "").strip()
    name = str(display_name or "").strip()
    cidr = str(monitored_cidr or "").strip()
    service = str(default_service or "").strip()
    industry_name = str(industry or "client").strip() or "client"
    if (
        _WORKSPACE_ID.fullmatch(identifier) is None
        or not name
        or len(name) > 120
        or not _valid_network(cidr)
        or _SERVICE_TOKEN.fullmatch(service) is None
    ):
        return {
            "schema_version": "live_workspace_v1",
            "evidence_state": "unavailable",
            "reason": "workspace_invalid",
            "production_fusion_enabled": False,
            "http_status": 400,
        }
    created = datetime.now(UTC).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO workspace_profiles (
                workspace_id, display_name, industry, monitored_cidr,
                default_service, active, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, 0, ?)
            ON CONFLICT(workspace_id) DO UPDATE SET
                display_name = excluded.display_name,
                industry = excluded.industry,
                monitored_cidr = excluded.monitored_cidr,
                default_service = excluded.default_service
            """,
            (identifier, name, industry_name[:64], cidr, service, created),
        )
    selected = _activate_workspace(db_path, identifier, operator_id)
    selected["reason"] = "workspace_created"
    return selected


def list_operators(db_path: Path) -> dict[str, Any]:
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT actor_id, display_name, role, active FROM console_operators ORDER BY actor_id"
        ).fetchall()
    operators = [
        _with_entra(
            {
                "actor_id": str(row["actor_id"]),
                "display_name": str(row["display_name"]),
                "role": str(row["role"]),
                "active": bool(row["active"]),
            },
            str(row["actor_id"]),
            str(row["role"]),
        )
        for row in rows
    ]
    active = next((item["actor_id"] for item in operators if item["active"]), None)
    return {
        "schema_version": "live_operator_v1",
        "evidence_state": "verified",
        "operators": operators,
        "active_actor_id": active,
        "production_fusion_enabled": False,
        "http_status": 200,
    }


def switch_operator(db_path: Path, *, actor_id: str) -> dict[str, Any]:
    author = str(actor_id or "").strip()
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT actor_id, display_name, role FROM console_operators WHERE actor_id = ?",
            (author,),
        ).fetchone()
        if row is None:
            return {
                "schema_version": "live_operator_v1",
                "evidence_state": "unavailable",
                "reason": "operator_not_registered",
                "production_fusion_enabled": False,
                "http_status": 404,
            }
        conn.execute("UPDATE console_operators SET active = 0")
        conn.execute(
            "UPDATE console_operators SET active = 1 WHERE actor_id = ?",
            (author,),
        )
    return _with_entra(
        {
            "schema_version": "live_operator_v1",
            "evidence_state": "verified",
            "reason": "operator_switched",
            "actor_id": author,
            "display_name": str(row["display_name"]),
            "role": str(row["role"]),
            "active": True,
            "production_fusion_enabled": False,
            "http_status": 200,
        },
        author,
        str(row["role"]),
    )


_SHA256_PKCS1_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
_ENTRA_JWKS_UNKNOWN_KID_COOLDOWN_SECONDS = 300.0
_ENTRA_JWKS_CACHE_TTL_SECONDS = 3600.0
_ENTRA_JWKS_LOCK = threading.Lock()
_ENTRA_JWKS_KEYS_BY_KID: dict[str, dict[str, Any]] = {}
_ENTRA_JWKS_SOURCE: str = ""
_ENTRA_JWKS_LOADED_AT: float = 0.0
_ENTRA_JWKS_LAST_UNKNOWN_KID_REFRESH: float = -1000.0


def reset_entra_jwks_cache() -> None:
    """Clear in-memory Entra JWKS cache and unknown-kid cooldown state."""
    global _ENTRA_JWKS_SOURCE, _ENTRA_JWKS_LOADED_AT, _ENTRA_JWKS_LAST_UNKNOWN_KID_REFRESH
    with _ENTRA_JWKS_LOCK:
        _ENTRA_JWKS_KEYS_BY_KID.clear()
        _ENTRA_JWKS_SOURCE = ""
        _ENTRA_JWKS_LOADED_AT = 0.0
        _ENTRA_JWKS_LAST_UNKNOWN_KID_REFRESH = -1000.0


def _b64url_decode_bytes(segment: str) -> bytes:
    cleaned = str(segment or "").strip()
    if not cleaned:
        raise ValueError("b64url_empty")
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _decode_jwt_part(segment: str) -> dict[str, Any]:
    raw = _b64url_decode_bytes(segment)
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("jwt_part")
    return payload


def _verify_rs256_jwk_signature(
    signing_input: bytes,
    signature: bytes,
    jwk: Mapping[str, Any],
) -> bool:
    """Pure-stdlib RFC 8017 RSASSA-PKCS1-v1_5 SHA-256 verification against an RSA JWK."""
    if str(jwk.get("kty") or "").upper() != "RSA":
        return False
    jwk_alg = str(jwk.get("alg") or "RS256").upper()
    if jwk_alg != "RS256":
        return False
    jwk_use = str(jwk.get("use") or "sig").lower()
    if jwk_use not in {"sig", ""}:
        return False
    try:
        n_bytes = _b64url_decode_bytes(str(jwk.get("n") or ""))
        e_bytes = _b64url_decode_bytes(str(jwk.get("e") or ""))
    except (ValueError, UnicodeError):
        return False
    if not n_bytes or not e_bytes:
        return False
    n = int.from_bytes(n_bytes, "big")
    e = int.from_bytes(e_bytes, "big")
    if n.bit_length() < 2048 or e < 3 or (e % 2 == 0):
        return False
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s <= 0 or s >= n:
        return False
    m = pow(s, e, n)
    em = m.to_bytes(k, "big")
    digest_info = _SHA256_PKCS1_DIGEST_INFO + hashlib.sha256(signing_input).digest()
    ps_len = k - len(digest_info) - 3
    if ps_len < 8:
        return False
    expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    return hmac.compare_digest(em, expected_em)


def _parse_jwks_document(raw_doc: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(raw_doc, Mapping):
        return {}
    keys_raw = raw_doc.get("keys")
    if not isinstance(keys_raw, list):
        return {}
    by_kid: dict[str, dict[str, Any]] = {}
    for item in keys_raw:
        if not isinstance(item, Mapping):
            continue
        kid = str(item.get("kid") or "").strip()
        if not kid or str(item.get("kty") or "").upper() != "RSA":
            continue
        by_kid[kid] = dict(item)
    return by_kid


def _fetch_entra_jwks_keys() -> dict[str, dict[str, Any]]:
    from threatfusion.operations.commercial_hardening import threatfusion_environment

    inline_json = os.environ.get("THREATFUSION_ENTRA_JWKS_JSON", "").strip()
    if inline_json:
        try:
            doc = json.loads(inline_json)
        except json.JSONDecodeError:
            candidate_path = Path(inline_json)
            if candidate_path.is_file() and not candidate_path.is_symlink():
                doc = json.loads(candidate_path.read_text(encoding="utf-8"))
            else:
                return {}
        return _parse_jwks_document(doc)

    jwks_url = os.environ.get("THREATFUSION_ENTRA_JWKS_URL", "").strip()
    if not jwks_url:
        return {}
    is_prod = threatfusion_environment() == "production"
    req = urllib.request.Request(
        jwks_url,
        headers={"Accept": "application/json"},
        method="GET",
    )
    with safe_urlopen(
        req,
        timeout=5.0,
        max_bytes=262_144,
        allowed_schemes=("https",) if is_prod else ("https", "http"),
        allow_loopback=(not is_prod),
    ) as resp:
        raw = resp.read(262_144)
    doc = json.loads(raw.decode("utf-8"))
    return _parse_jwks_document(doc)


def _resolve_entra_jwk(kid: str) -> tuple[dict[str, Any] | None, str]:
    """Lookup JWK by kid with a 5-min single-flight mutex cooldown on unknown kids."""
    global _ENTRA_JWKS_SOURCE, _ENTRA_JWKS_LOADED_AT, _ENTRA_JWKS_LAST_UNKNOWN_KID_REFRESH
    clean_kid = str(kid or "").strip()
    if not clean_kid:
        return None, "entra_jwks_kid_missing"
    source_key = (
        os.environ.get("THREATFUSION_ENTRA_JWKS_JSON", "").strip()
        or os.environ.get("THREATFUSION_ENTRA_JWKS_URL", "").strip()
    )
    if not source_key:
        return None, "entra_jwks_verification_required"

    with _ENTRA_JWKS_LOCK:
        now_mono = time.monotonic()
        source_changed = source_key != _ENTRA_JWKS_SOURCE
        ttl_expired = (
            _ENTRA_JWKS_LOADED_AT <= 0.0
            or (now_mono - _ENTRA_JWKS_LOADED_AT) >= _ENTRA_JWKS_CACHE_TTL_SECONDS
        )
        if not source_changed and not ttl_expired and clean_kid in _ENTRA_JWKS_KEYS_BY_KID:
            return dict(_ENTRA_JWKS_KEYS_BY_KID[clean_kid]), ""

        # If cache is already warm for this source and an unknown kid arrives within the
        # 5-minute single-flight cooldown window, refuse upstream refetch to prevent DoS.
        is_unknown_kid_refresh = (
            not source_changed and _ENTRA_JWKS_LOADED_AT > 0.0 and not ttl_expired
        )
        if (
            is_unknown_kid_refresh
            and (now_mono - _ENTRA_JWKS_LAST_UNKNOWN_KID_REFRESH)
            < _ENTRA_JWKS_UNKNOWN_KID_COOLDOWN_SECONDS
        ):
            return None, "entra_jwks_kid_not_found"

        if is_unknown_kid_refresh:
            _ENTRA_JWKS_LAST_UNKNOWN_KID_REFRESH = now_mono

        try:
            loaded = _fetch_entra_jwks_keys()
        except (
            EgressBlockedError,
            urllib.error.URLError,
            TimeoutError,
            OSError,
            ValueError,
            json.JSONDecodeError,
        ):
            return None, "entra_jwks_fetch_failed"

        if source_changed:
            _ENTRA_JWKS_LAST_UNKNOWN_KID_REFRESH = -1000.0
        _ENTRA_JWKS_KEYS_BY_KID.clear()
        _ENTRA_JWKS_KEYS_BY_KID.update(loaded)
        _ENTRA_JWKS_SOURCE = source_key
        _ENTRA_JWKS_LOADED_AT = now_mono
        found = _ENTRA_JWKS_KEYS_BY_KID.get(clean_kid)
        if found is None:
            _ENTRA_JWKS_LAST_UNKNOWN_KID_REFRESH = now_mono
            return None, "entra_jwks_kid_not_found"
        return dict(found), ""


def entra_identity_status(db_path: Path) -> dict[str, Any]:
    """Microsoft Entra ID app-role roster for the active lab tenant."""
    operators = list_operators(db_path)
    roster = operators.get("operators")
    rows = roster if isinstance(roster, list) else []
    active = next((item for item in rows if item.get("active") is True), None)
    return {
        "schema_version": "live_entra_oidc_v1",
        "evidence_state": "verified",
        "provider": "microsoft_entra_id",
        "oidc": True,
        "entra_tenant_id": _entra_tenant_public(),
        "azure_subscription_tier": _ENTRA_TIER_LABEL,
        "tenant_binding": "bound" if _entra_tenant_id() else "unbound",
        "active_operator": active,
        "operators": rows,
        "app_roles": list(_ENTRA_ROLE_ACTOR),
        "production_fusion_enabled": False,
        "http_status": 200,
    }


def verify_entra_token(db_path: Path, token: str) -> dict[str, Any]:
    """Verify OIDC JWT claims and RS256 JWKS signature; fail closed in production."""
    from threatfusion.operations.commercial_hardening import threatfusion_environment

    refused = {
        "schema_version": "live_entra_oidc_v1",
        "evidence_state": "unavailable",
        "reason": "entra_token_invalid",
        "http_status": 401,
        "production_fusion_enabled": False,
        "execution_authorized": False,
        "token_structure_valid": False,
        "jwks_signature_checked": False,
    }
    is_prod = threatfusion_environment() == "production"
    jwks_configured = bool(
        os.environ.get("THREATFUSION_ENTRA_JWKS_JSON", "").strip()
        or os.environ.get("THREATFUSION_ENTRA_JWKS_URL", "").strip()
    )
    if not jwks_configured:
        refused["reason"] = "entra_jwks_unconfigured"
        return refused
    raw = str(token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    parts = raw.split(".")
    if len(parts) != 3 or any(not part for part in parts):
        return refused
    try:
        header = _decode_jwt_part(parts[0])
        claims = _decode_jwt_part(parts[1])
    except (ValueError, json.JSONDecodeError, UnicodeError):
        return refused
    if str(header.get("typ") or "JWT").upper() != "JWT":
        return refused
    alg = str(header.get("alg") or "")
    # Pin algorithms=["RS256"] strictly when verifying JWKS signatures.
    if alg != "RS256":
        refused["reason"] = "entra_alg_rejected"
        return refused
    now_ts = time.time()
    if "exp" in claims:
        raw_exp = claims.get("exp")
        if isinstance(raw_exp, bool) or not isinstance(raw_exp, (int, float)):
            refused["reason"] = "entra_token_expired"
            return refused
        if not math.isfinite(float(raw_exp)) or float(raw_exp) <= now_ts:
            refused["reason"] = "entra_token_expired"
            return refused
    else:
        refused["reason"] = "entra_token_expired"
        return refused
    if "nbf" in claims:
        raw_nbf = claims.get("nbf")
        if isinstance(raw_nbf, bool) or not isinstance(raw_nbf, (int, float)):
            refused["reason"] = "entra_token_not_yet_valid"
            return refused
        if not math.isfinite(float(raw_nbf)) or float(raw_nbf) > now_ts:
            refused["reason"] = "entra_token_not_yet_valid"
            return refused
    expected_iss = os.environ.get("THREATFUSION_ENTRA_ISSUER", "").strip()
    if is_prod and not expected_iss:
        refused["reason"] = "entra_issuer_unconfigured"
        return refused
    claim_iss = str(claims.get("iss") or "").strip()
    if not claim_iss:
        refused["reason"] = "entra_issuer_mismatch"
        return refused
    if expected_iss and claim_iss != expected_iss:
        refused["reason"] = "entra_issuer_mismatch"
        return refused
    expected_aud = os.environ.get("THREATFUSION_ENTRA_AUDIENCE", "").strip()
    if is_prod and not expected_aud:
        refused["reason"] = "entra_audience_unconfigured"
        return refused
    aud_raw = claims.get("aud")
    aud_values = [
        str(item).strip()
        for item in (
            [aud_raw]
            if isinstance(aud_raw, str)
            else (aud_raw if isinstance(aud_raw, list) else [])
        )
        if str(item).strip()
    ]
    if not aud_values:
        refused["reason"] = "entra_audience_missing"
        return refused
    if expected_aud and expected_aud not in aud_values:
        refused["reason"] = "entra_audience_mismatch"
        return refused
    expected_tenant = _entra_tenant_id()
    if is_prod and not expected_tenant:
        refused["reason"] = "entra_tenant_unconfigured"
        return refused

    kid = str(header.get("kid") or "").strip()
    if not kid:
        refused["reason"] = "entra_jwks_kid_missing"
        return refused
    jwk, jwk_err = _resolve_entra_jwk(kid)
    if jwk is None:
        refused["reason"] = jwk_err or "entra_jwks_kid_not_found"
        return refused
    try:
        sig_bytes = _b64url_decode_bytes(parts[2])
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    except (ValueError, UnicodeError):
        refused["reason"] = "entra_signature_invalid"
        return refused
    if not _verify_rs256_jwk_signature(signing_input, sig_bytes, jwk):
        refused["reason"] = "entra_signature_invalid"
        return refused
    jwks_signature_checked = True

    tenant = str(claims.get("tid") or "")
    object_id = str(claims.get("oid") or "")
    upn = str(claims.get("upn") or claims.get("preferred_username") or "")
    roles_raw = claims.get("roles")
    if isinstance(roles_raw, str):
        roles = [roles_raw]
    elif isinstance(roles_raw, list):
        roles = [str(item) for item in roles_raw if str(item).strip()]
    else:
        roles = []
    if not tenant or not object_id or not upn or not roles:
        refused["reason"] = "entra_claims_incomplete"
        return refused
    if expected_tenant and tenant != expected_tenant:
        refused["reason"] = "entra_claims_incomplete"
        return refused
    canonical_issuers = {
        f"https://login.microsoftonline.com/{tenant}/v2.0",
        f"https://sts.windows.net/{tenant}/",
    }
    if not expected_iss and claim_iss not in canonical_issuers:
        refused["reason"] = "entra_issuer_mismatch"
        return refused
    if expected_iss and tenant not in claim_iss and claim_iss != expected_iss:
        refused["reason"] = "entra_issuer_mismatch"
        return refused
    actor = ""
    for actor_id, directory_entry in _ENTRA_DIRECTORY.items():
        if directory_entry["entra_object_id"] == object_id:
            actor = actor_id
            break
    if not actor:
        for role_name in roles:
            actor = _ENTRA_ROLE_ACTOR.get(role_name, "")
            if actor:
                break
    if not actor:
        refused["reason"] = "entra_role_unmapped"
        refused["http_status"] = 403
        return refused
    role_map = {seed[0]: seed[2] for seed in _OPERATOR_SEEDS}
    operator_role = ""
    if db_path.is_file():
        try:
            with contextlib.closing(_connect_readonly(db_path)) as conn:
                op_row = conn.execute(
                    "SELECT role FROM console_operators WHERE actor_id = ?",
                    (actor,),
                ).fetchone()
            if op_row is not None:
                operator_role = str(op_row["role"] or "")
        except (sqlite3.Error, OSError):
            operator_role = ""
    if not operator_role:
        operator_role = role_map.get(actor, "")
    if not operator_role:
        refused["reason"] = "operator_not_registered"
        refused["http_status"] = 404
        return refused
    profile = _entra_profile(actor, operator_role)
    return {
        "schema_version": "live_entra_oidc_v1",
        "evidence_state": "verified",
        "reason": "entra_token_verified",
        "oidc_claim_check": (
            "rs256_jwks_and_claims" if jwks_signature_checked else "structure_and_claims"
        ),
        "jwks_signature_checked": jwks_signature_checked,
        "token_structure_valid": True,
        "tid": tenant,
        "oid": object_id,
        "upn": upn,
        "roles": roles,
        "actor_id": actor,
        "role": operator_role,
        **profile,
        "production_fusion_enabled": False,
        "http_status": 200,
    }


def register_operator(
    db_path: Path,
    *,
    actor_id: str,
    display_name: str,
    role: str,
    session_token: str = "",
) -> dict[str, Any]:
    from threatfusion.operations.commercial_hardening import threatfusion_environment

    author = str(actor_id or "").strip()
    name = str(display_name or "").strip()
    chosen = str(role or "").strip()
    if threatfusion_environment() == "production":
        caller = _session_row(db_path, session_token) if session_token else None
        if caller is None or caller.get("role") != "soc_approver":
            return {
                "schema_version": "live_operator_v1",
                "evidence_state": "unavailable",
                "reason": "admin_session_required",
                "production_fusion_enabled": False,
                "http_status": 403,
            }
    if _LOCAL_ACTOR.fullmatch(author) is None or not name or len(name) > 120:
        return {
            "schema_version": "live_operator_v1",
            "evidence_state": "unavailable",
            "reason": "operator_invalid",
            "production_fusion_enabled": False,
            "http_status": 400,
        }
    if chosen not in _OPERATOR_ROLES:
        return {
            "schema_version": "live_operator_v1",
            "evidence_state": "unavailable",
            "reason": "operator_role_invalid",
            "production_fusion_enabled": False,
            "http_status": 400,
        }
    with _connect(db_path) as conn:
        existing = conn.execute(
            "SELECT role, display_name FROM console_operators WHERE actor_id = ?",
            (author,),
        ).fetchone()
        if existing is not None:
            return {
                "schema_version": "live_operator_v1",
                "evidence_state": "verified",
                "reason": "operator_already_registered",
                "actor_id": author,
                "display_name": str(existing["display_name"]),
                "role": str(existing["role"]),
                "production_fusion_enabled": False,
                "http_status": 200,
            }
        conn.execute(
            """
            INSERT INTO console_operators (
                actor_id, display_name, role, active, created_at_utc
            ) VALUES (?, ?, ?, 0, ?)
            """,
            (author, name, chosen, datetime.now(UTC).isoformat()),
        )
    return {
        "schema_version": "live_operator_v1",
        "evidence_state": "verified",
        "reason": "operator_registered",
        "actor_id": author,
        "display_name": name,
        "role": chosen,
        "production_fusion_enabled": False,
        "http_status": 200,
    }


_RBAC_ITERATIONS = 200_000
_RBAC_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}$")
_RESERVED_ACTORS = frozenset({"lab_operator", "tier1_analyst", "compliance_auditor"})
_SESSION_AUTH_LABEL = "Session Auth (Tier-3 RBAC · Lab HTTP)"
_DEFAULT_ACTOR_DISPLAY_NAMES = {
    "lab_operator": "Tier-3 SOC Approver",
    "tier1_analyst": "Tier-1 Triage Analyst",
    "compliance_auditor": "Compliance Auditor",
}
_DEFAULT_APPROVER_MTLS_HEADER = (
    "Tier-3 SOC Approver · Tier-3 Approver | verified mTLS cert (/CN=lab_operator)"
)
_DEFAULT_APPROVER_SESSION_HEADER = f"Tier-3 SOC Approver · Tier-3 Approver | {_SESSION_AUTH_LABEL}"
_LAB_SEED_USERNAMES = frozenset(
    {
        "approver@threatfusion.local",
        "analyst@threatfusion.local",
        "auditor@threatfusion.local",
    }
)
_EDU_EMAIL_RE = re.compile(r"@[^@\s]+\.edu(?:\.[a-z]{2,})?$", re.IGNORECASE)


def _is_disallowed_production_username(username: str) -> bool:
    normalized = str(username or "").strip().lower()
    return normalized in _LAB_SEED_USERNAMES or _EDU_EMAIL_RE.search(normalized) is not None


_RBAC_SEEDS: tuple[dict[str, str], ...] = (
    {
        "username": "approver@threatfusion.local",
        "display_name": "Tier-3 SOC Approver",
        "actor_id": "lab_operator",
        "role": "soc_approver",
        "password_hash": (
            "pbkdf2_sha256$200000$a1b2c3d4e5f60718293a4b5c6d7e8f01$"
            "e755437ff24fb46c96364866dab0eeeed62add6c311369e16b4ae0fc86bbb84d"
        ),
        "certificate_subject": "/CN=lab_operator",
    },
    {
        "username": "analyst@threatfusion.local",
        "display_name": "Tier-1 Triage Analyst",
        "actor_id": "tier1_analyst",
        "role": "tier1_triage",
        "password_hash": (
            "pbkdf2_sha256$200000$b2c3d4e5f60718293a4b5c6d7e8f0112$"
            "8f52ab32fea493677fcf7343231728ea72b2c480b9876c90251f18672536beea"
        ),
        "certificate_subject": "",
    },
    {
        "username": "auditor@threatfusion.local",
        "display_name": "Compliance Auditor",
        "actor_id": "compliance_auditor",
        "role": "compliance_auditor",
        "password_hash": (
            "pbkdf2_sha256$200000$c3d4e5f60718293a4b5c6d7e8f011223$"
            "7b0cda81e7b49d2a54148e63d0934e88c360584f3e4a63571338c0c2478aecd2"
        ),
        "certificate_subject": "",
    },
)


def _ensure_rbac_accounts(conn: sqlite3.Connection) -> None:
    """Create account and session tables; seed lab accounts outside production only."""
    from threatfusion.operations.commercial_hardening import threatfusion_environment

    conn.execute("""
        CREATE TABLE IF NOT EXISTS rbac_accounts (
            username TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            role TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            certificate_subject TEXT NOT NULL DEFAULT '',
            created_at_utc TEXT NOT NULL
        )
        """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS rbac_sessions (
            token_hash TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            role TEXT NOT NULL,
            expires_at_utc TEXT NOT NULL,
            created_at_utc TEXT NOT NULL,
            csrf_token TEXT NOT NULL DEFAULT ''
        )
        """)
    session_cols = {
        str(row[1]) for row in conn.execute("PRAGMA table_info(rbac_sessions)").fetchall()
    }
    if "csrf_token" not in session_cols:
        conn.execute("ALTER TABLE rbac_sessions ADD COLUMN csrf_token TEXT NOT NULL DEFAULT ''")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS rbac_runtime (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """)
    created = datetime.now(UTC).isoformat()
    if threatfusion_environment() == "production":
        _ensure_production_admin_account(conn, created)
    else:
        conn.executemany(
            """
            INSERT OR IGNORE INTO rbac_accounts (
                username, display_name, actor_id, role, password_hash,
                certificate_subject, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    seed["username"],
                    seed["display_name"],
                    seed["actor_id"],
                    seed["role"],
                    seed["password_hash"],
                    seed["certificate_subject"],
                    created,
                )
                for seed in _RBAC_SEEDS
            ],
        )
    _lock_demo_passwords_for_production(conn)


def _lab_operator_certificate_enrolled() -> bool:
    directory = os.environ.get("THREATFUSION_OPERATOR_POLICY_DIR", "").strip()
    if not directory:
        return False
    from threatfusion.operations.human_credentials import active_fingerprint

    try:
        return active_fingerprint(Path(directory), "lab_operator") is not None
    except (OSError, ValueError):
        return False


def _production_admin_usernames() -> tuple[str, ...]:
    """Configured TF_ADMIN_EMAIL when valid and allowed in production."""
    extra = os.environ.get("TF_ADMIN_EMAIL", "").strip().lower()
    if (
        extra
        and _RBAC_EMAIL.fullmatch(extra) is not None
        and not _is_disallowed_production_username(extra)
    ):
        return (extra,)
    return ()


def _session_evidence_state(header: Mapping[str, Any]) -> str:
    if header.get("identity_verified") is True:
        return "verified"
    if header.get("identity_label") == "session_authenticated":
        return "session_authenticated"
    return "unavailable"


def operator_header_identity(
    *,
    actor_id: str,
    display_name: str = "",
    role: str = "",
    mtls_verified: bool = False,
) -> dict[str, Any]:
    """One header line per signed-in operator. Password login is not a client certificate."""
    actor = str(actor_id or "").strip()
    name = str(display_name or "").strip() or _DEFAULT_ACTOR_DISPLAY_NAMES.get(actor, actor)
    chosen = str(role or "").strip()
    enrolled = actor == "lab_operator" and _lab_operator_certificate_enrolled()
    subject = ""
    verified = False
    label = "unverified_local_label"
    auth_label = "unverified local label"
    if actor == "lab_operator" and mtls_verified:
        line = f"{name} · Tier-3 Approver | verified mTLS cert (/CN=lab_operator)"
        subject = "/CN=lab_operator"
        verified = True
        label = "verified_mtls_lab_operator"
        auth_label = "verified mTLS cert (/CN=lab_operator)"
    elif actor == "lab_operator":
        line = f"{name} · Tier-3 Approver | {_SESSION_AUTH_LABEL}"
        label = "session_authenticated"
        auth_label = _SESSION_AUTH_LABEL
    elif actor == "tier1_analyst" or chosen == "tier1_triage":
        line = f"{name} · Tier-1 Triage | No SOAR Cert (Triage Only)"
        label = "no_soar_cert_triage_only"
        auth_label = "No SOAR Cert (Triage Only)"
    elif actor == "compliance_auditor" or chosen in _READONLY_ROLES:
        line = f"{name} · Auditor | Read-Only Compliance Token"
        label = "read_only_compliance_token"
        auth_label = "Read-Only Compliance Token"
    elif chosen == "soc_approver":
        line = f"{name} · Tier-3 Approver | unverified local label"
    else:
        line = "unverified local label"
    if actor != "lab_operator":
        subject = ""
        verified = False
        line = line.replace("verified mTLS cert (/CN=lab_operator)", auth_label)
    return {
        "actor_id": actor,
        "display_name": name,
        "role": chosen,
        "header_identity": line,
        "identity_verified": verified,
        "identity_label": label,
        "certificate_subject": subject,
        "operator_auth_label": auth_label,
        "enrollment_state": "enrolled" if enrolled and actor == "lab_operator" else "absent",
    }


def _account_username_and_hash(row: Any) -> tuple[str, str]:
    """Read an account row whether SQLite returned a Row, a dict, or a tuple."""
    if isinstance(row, (sqlite3.Row, dict)):
        return str(row["username"]), str(row["password_hash"])
    return str(row[0]), str(row[1])


def _ensure_production_admin_account(conn: sqlite3.Connection, created: str) -> None:
    """Seed only the explicitly configured production admin account."""
    for username in _production_admin_usernames():
        display_name = os.environ.get("TF_ADMIN_DISPLAY_NAME", "").strip() or username
        conn.execute(
            """
            INSERT OR IGNORE INTO rbac_accounts (
                username, display_name, actor_id, role, password_hash,
                certificate_subject, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                username,
                display_name,
                "lab_operator",
                "soc_approver",
                "__pending_prod_lock__",
                "/CN=lab_operator",
                created,
            ),
        )


_PROD_ADMIN_HASH_CACHE: dict[str, str] = {}
_PROD_LOCKED_DB_CACHE: set[tuple[str, int, str, tuple[str, ...]]] = set()
_PROD_LOCKED_RANDOM_HASH: str | None = None


def _sqlite_main_db_identity(conn: sqlite3.Connection) -> tuple[str, int] | None:
    try:
        rows = conn.execute("PRAGMA database_list").fetchall()
    except sqlite3.Error:
        return None
    for row in rows:
        name = row[1] if len(row) > 1 else ""
        file_path = str(row[2] or "").strip() if len(row) > 2 else ""
        if name == "main" and file_path and file_path != ":memory:":
            try:
                st = os.stat(file_path)
                return str(Path(file_path).resolve()), int(st.st_ino)
            except OSError:
                return None
    return None


def _lock_demo_passwords_for_production(conn: sqlite3.Connection) -> None:
    """Strip lab/edu accounts and lock admin or known demo hashes in production."""
    global _PROD_LOCKED_RANDOM_HASH
    from threatfusion.operations.commercial_hardening import (
        KNOWN_DEMO_PASSWORD_HASHES,
        demo_passwords_enabled,
        ensure_bootstrap_admin_secret,
        resolve_data_dir,
    )

    if demo_passwords_enabled():
        return
    explicit = os.environ.get("TF_ADMIN_SECRET", "").strip()
    secret = explicit or ensure_bootstrap_admin_secret(resolve_data_dir())
    secret_digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    admin_users = tuple(sorted(set(_production_admin_usernames())))
    db_identity = _sqlite_main_db_identity(conn)
    cache_key: tuple[str, int, str, tuple[str, ...]] | None = (
        (db_identity[0], db_identity[1], secret_digest, admin_users)
        if db_identity is not None
        else None
    )
    if cache_key is not None and cache_key in _PROD_LOCKED_DB_CACHE:
        return
    admin_hash = _PROD_ADMIN_HASH_CACHE.get(secret_digest)
    if admin_hash is None:
        admin_hash = _hash_password(secret)
        _PROD_ADMIN_HASH_CACHE[secret_digest] = admin_hash
    admin_set = set(admin_users)
    rows = conn.execute("SELECT username, password_hash FROM rbac_accounts").fetchall()
    disallowed: list[str] = []
    retained: list[tuple[str, str]] = []
    for row in rows:
        username, current_hash = _account_username_and_hash(row)
        if _is_disallowed_production_username(username):
            disallowed.append(username)
        else:
            retained.append((username, current_hash))
    for username in disallowed:
        conn.execute("DELETE FROM rbac_accounts WHERE username = ?", (username,))
        try:
            conn.execute("DELETE FROM rbac_sessions WHERE username = ?", (username,))
        except sqlite3.OperationalError:
            pass
    for username, current_hash in retained:
        pending_lock = current_hash == "__pending_prod_lock__"
        known_demo = current_hash in KNOWN_DEMO_PASSWORD_HASHES
        force_admin = bool(explicit) and username in admin_set
        if not pending_lock and not known_demo and not force_admin:
            continue
        if username in admin_set:
            replacement = admin_hash
        else:
            if _PROD_LOCKED_RANDOM_HASH is None:
                _PROD_LOCKED_RANDOM_HASH = _hash_password(secrets.token_hex(32))
            replacement = _PROD_LOCKED_RANDOM_HASH
        conn.execute(
            "UPDATE rbac_accounts SET password_hash = ? WHERE username = ?",
            (replacement, username),
        )
    if cache_key is not None and not disallowed and retained:
        _PROD_LOCKED_DB_CACHE.add(cache_key)


_DUMMY_PBKDF2_SALT = b"0" * 16


def _dummy_pbkdf2_work() -> None:
    hashlib.pbkdf2_hmac("sha256", b"dummy", _DUMMY_PBKDF2_SALT, _RBAC_ITERATIONS)


def _verify_password(stored: str, password: str) -> bool:
    from threatfusion.operations.commercial_hardening import demo_password_rejected

    secret_text = str(password or "")
    if len(secret_text) > 128:
        _dummy_pbkdf2_work()
        return False
    if demo_password_rejected(secret_text):
        _dummy_pbkdf2_work()
        return False
    parts = str(stored or "").split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        _dummy_pbkdf2_work()
        return False
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
    except ValueError:
        _dummy_pbkdf2_work()
        return False
    if iterations < 100_000 or iterations > 1_000_000 or not salt or not expected:
        _dummy_pbkdf2_work()
        return False
    derived = hashlib.pbkdf2_hmac("sha256", secret_text.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(derived, expected)


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _RBAC_ITERATIONS)
    return f"pbkdf2_sha256${_RBAC_ITERATIONS}${salt.hex()}${derived.hex()}"


def _rbac_secret(conn: sqlite3.Connection) -> bytes:
    row = conn.execute("SELECT value FROM rbac_runtime WHERE key = 'session_secret'").fetchone()
    if row is not None and row["value"]:
        try:
            return bytes.fromhex(str(row["value"]))
        except ValueError:
            pass
    secret = secrets.token_bytes(32)
    conn.execute(
        """
        INSERT INTO rbac_runtime (key, value) VALUES ('session_secret', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        (secret.hex(),),
    )
    return secret


def _sign_session(secret: bytes, payload: Mapping[str, Any]) -> str:
    body = (
        base64.urlsafe_b64encode(
            json.dumps(dict(payload), separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        .decode("ascii")
        .rstrip("=")
    )
    signature = hmac.new(secret, body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"tfs1.{body}.{signature}"


def _bare_token(token: str) -> str:
    raw = str(token or "").strip()
    if raw.lower().startswith("bearer "):
        return raw[7:].strip()
    return raw


def _session_parts(token: str) -> tuple[str, str] | None:
    pieces = _bare_token(token).split(".")
    if len(pieces) != 3 or pieces[0] != "tfs1" or not pieces[1] or not pieces[2]:
        return None
    return pieces[1], pieces[2]


def _token_hash(token: str) -> str:
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


def _account_public(
    row: sqlite3.Row,
    *,
    session_token: str = "",
    csrf_token: str = "",
) -> dict[str, Any]:
    header = operator_header_identity(
        actor_id=str(row["actor_id"]),
        display_name=str(row["display_name"]),
        role=str(row["role"]),
    )
    payload = {
        "schema_version": "rbac_session_v1",
        "authenticated": True,
        "evidence_state": _session_evidence_state(header),
        "username": str(row["username"]),
        "session_token": session_token,
        "csrf_token": csrf_token,
        "production_fusion_enabled": False,
        "http_status": 200,
    }
    payload.update(header)
    return payload


def _issue_session(conn: sqlite3.Connection, row: sqlite3.Row) -> tuple[str, str]:
    expires = datetime.now(UTC) + timedelta(hours=12)
    token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    conn.execute(
        """
        INSERT INTO rbac_sessions (
            token_hash, username, actor_id, role, expires_at_utc, created_at_utc, csrf_token
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            _token_hash(token),
            str(row["username"]),
            str(row["actor_id"]),
            str(row["role"]),
            expires.isoformat(),
            datetime.now(UTC).isoformat(),
            csrf_token,
        ),
    )
    return token, csrf_token


def _session_row(db_path: Path, token: str) -> dict[str, str] | None:
    from threatfusion.operations.commercial_hardening import threatfusion_environment

    bare = _bare_token(token)
    if not bare or len(bare) < 16 or not db_path.is_file():
        return None
    parts = _session_parts(bare)
    with _connect(db_path) as conn:
        _ensure_rbac_accounts(conn)
        if parts is not None:
            body, signature = parts
            secret = _rbac_secret(conn)
            expected = hmac.new(secret, body.encode("ascii"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, signature):
                return None
        row = conn.execute(
            """
            SELECT s.username, s.actor_id, s.role, s.expires_at_utc, s.csrf_token, a.display_name
            FROM rbac_sessions AS s
            JOIN rbac_accounts AS a ON a.username = s.username
            WHERE s.token_hash = ?
            """,
            (_token_hash(bare),),
        ).fetchone()
        if row is None:
            return None
        copied = {key: str(row[key] or "") for key in row.keys()}
    if threatfusion_environment() == "production" and _is_disallowed_production_username(
        copied["username"]
    ):
        return None
    try:
        expires = datetime.fromisoformat(copied["expires_at_utc"])
    except ValueError:
        return None
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=UTC)
    if expires <= datetime.now(UTC):
        return None
    return copied


def rbac_session_status(db_path: Path, token: str) -> dict[str, Any]:
    """Return the signed-in operator, or an anonymous unverified label."""
    row = _session_row(db_path, token)
    if row is None:
        return {
            "schema_version": "rbac_session_v1",
            "authenticated": False,
            "evidence_state": "unavailable",
            "header_identity": "unverified local label",
            "identity_verified": False,
            "identity_label": "unverified_local_label",
            "certificate_subject": "",
            "operator_auth_label": "unverified local label",
            "actor_id": "",
            "production_fusion_enabled": False,
            "http_status": 200,
        }
    header = operator_header_identity(
        actor_id=str(row["actor_id"]),
        display_name=str(row["display_name"]),
        role=str(row["role"]),
    )
    return {
        "schema_version": "rbac_session_v1",
        "authenticated": True,
        "evidence_state": _session_evidence_state(header),
        "username": str(row["username"]),
        "csrf_token": str(row.get("csrf_token") or ""),
        "production_fusion_enabled": False,
        "http_status": 200,
        **header,
    }


def _rbac_refused(reason: str, status: int) -> dict[str, Any]:
    return {
        "schema_version": "rbac_session_v1",
        "authenticated": False,
        "evidence_state": "unavailable",
        "reason": reason,
        "header_identity": "unverified local label",
        "identity_verified": False,
        "identity_label": "unverified_local_label",
        "certificate_subject": "",
        "production_fusion_enabled": False,
        "http_status": status,
        "message": "Invalid credentials" if reason == "invalid_credentials" else reason,
    }


def _audit_auth(
    db_path: Path,
    event_type: str,
    username: str,
    client_ip: str,
    detail: str,
    conn: sqlite3.Connection | None = None,
) -> None:
    from threatfusion.operations.commercial_hardening import record_auth_event

    if conn is not None:
        record_auth_event(conn, event_type, username, client_ip, detail)
        return
    with _connect(db_path) as opened:
        record_auth_event(opened, event_type, username, client_ip, detail)


def rbac_login(
    db_path: Path,
    *,
    username: str = "",
    email: str = "",
    access_code: str = "",
    entra_token: str = "",
    client_ip: str = "",
) -> dict[str, Any]:
    """Authenticate with an access code or a Microsoft Entra ID token, then open a session."""
    from threatfusion.operations.commercial_hardening import threatfusion_environment

    is_production = threatfusion_environment() == "production"
    presented = str(entra_token or "").strip()
    if presented:
        verified = verify_entra_token(db_path, presented)
        if (
            int(verified.get("http_status") or 401) != 200
            or verified.get("jwks_signature_checked") is not True
        ):
            _audit_auth(
                db_path,
                "login_failed",
                str(username or email or verified.get("upn") or "entra"),
                client_ip,
                "entra_jwks_unverified",
            )
            return _rbac_refused("invalid_credentials", 401)
        actor = str(verified.get("actor_id") or "")
        role = str(verified.get("role") or "")
        verified_upn = str(verified.get("upn") or "").strip().lower()
        verified_oid = str(verified.get("oid") or "").strip()
        with _connect(db_path) as conn:
            row = conn.execute(
                "SELECT * FROM rbac_accounts WHERE actor_id = ?",
                (actor,),
            ).fetchone()
            row_disallowed = (
                row is not None
                and is_production
                and _is_disallowed_production_username(str(row["username"]))
            )
            if row is None or row_disallowed:
                if row_disallowed:
                    conn.execute("DELETE FROM rbac_accounts WHERE actor_id = ?", (actor,))
                if (
                    verified_upn
                    and _RBAC_EMAIL.fullmatch(verified_upn) is not None
                    and not (is_production and _is_disallowed_production_username(verified_upn))
                ):
                    principal_username = verified_upn
                else:
                    safe_oid = re.sub(r"[^A-Za-z0-9._-]", "", verified_oid)[:48] or actor
                    principal_username = f"entra.{safe_oid}@entra.verified"
                display_name = _DEFAULT_ACTOR_DISPLAY_NAMES.get(actor, actor)
                locked_hash = f"entra_sso_locked_{secrets.token_hex(16)}"
                conn.execute(
                    """
                    INSERT INTO rbac_accounts (
                        username, display_name, actor_id, role, password_hash,
                        certificate_subject, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(username) DO UPDATE SET
                        display_name = excluded.display_name,
                        actor_id = excluded.actor_id,
                        role = excluded.role,
                        password_hash = excluded.password_hash
                    """,
                    (
                        principal_username,
                        display_name,
                        actor,
                        role or {s[0]: s[2] for s in _OPERATOR_SEEDS}.get(actor, "tier1_triage"),
                        locked_hash,
                        f"/CN={actor}",
                        datetime.now(UTC).isoformat(),
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM rbac_accounts WHERE username = ?",
                    (principal_username,),
                ).fetchone()
            if row is None:
                _audit_auth(
                    db_path,
                    "login_failed",
                    actor,
                    client_ip,
                    "invalid_credentials",
                    conn,
                )
                return _rbac_refused("invalid_credentials", 401)
            token, csrf_token = _issue_session(conn, row)
            public = _account_public(row, session_token=token, csrf_token=csrf_token)
            _audit_auth(db_path, "login_success", str(row["username"]), client_ip, "entra", conn)
        switch_operator(db_path, actor_id=str(public["actor_id"]))
        public["reason"] = "entra_token_verified"
        return public
    user = str(username or email or "").strip().lower()
    raw_secret = str(access_code or "")
    if (
        _RBAC_EMAIL.fullmatch(user) is None
        or not raw_secret
        or len(raw_secret) > 128
        or (is_production and _is_disallowed_production_username(user))
    ):
        _dummy_pbkdf2_work()
        _audit_auth(db_path, "login_failed", user, client_ip, "invalid_credentials")
        return _rbac_refused("invalid_credentials", 401)
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM rbac_accounts WHERE username = ?",
            (user,),
        ).fetchone()
        if (
            row is None
            or (is_production and _is_disallowed_production_username(str(row["username"])))
            or not _verify_password(str(row["password_hash"]), raw_secret)
        ):
            if row is None or (
                is_production and _is_disallowed_production_username(str(row["username"]))
            ):
                _dummy_pbkdf2_work()
            _audit_auth(db_path, "login_failed", user, client_ip, "invalid_credentials", conn)
            return _rbac_refused("invalid_credentials", 401)
        token, csrf_token = _issue_session(conn, row)
        public = _account_public(row, session_token=token, csrf_token=csrf_token)
        _audit_auth(db_path, "login_success", user, client_ip, "access_code_verified", conn)
    switch_operator(db_path, actor_id=str(public["actor_id"]))
    public["reason"] = "access_code_verified"
    return public


def rbac_logout(db_path: Path, token: str) -> dict[str, Any]:
    bare = _bare_token(token)
    if db_path.is_file() and bare:
        digest = _token_hash(bare)
        with _connect(db_path) as conn:
            conn.execute("DELETE FROM rbac_sessions WHERE token_hash = ?", (digest,))
    return {
        "schema_version": "rbac_session_v1",
        "authenticated": False,
        "evidence_state": "unavailable",
        "reason": "logged_out",
        "header_identity": "unverified local label",
        "identity_verified": False,
        "identity_label": "unverified_local_label",
        "certificate_subject": "",
        "production_fusion_enabled": False,
        "http_status": 200,
    }


def _actor_slug(username: str) -> str:
    local = username.split("@", 1)[0]
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "", local)[:64]
    if _LOCAL_ACTOR.fullmatch(cleaned) is None:
        return ""
    return cleaned


def rbac_register(
    db_path: Path,
    *,
    username: str,
    access_code: str,
    display_name: str,
    role: str,
    session_token: str = "",
) -> dict[str, Any]:
    """Create a custom analyst account and sign that account in."""
    from threatfusion.operations.commercial_hardening import threatfusion_environment

    user = str(username or "").strip().lower()
    name = str(display_name or "").strip()
    chosen = str(role or "").strip()
    secret = str(access_code or "")
    caller = _session_row(db_path, session_token) if session_token else None
    is_admin_caller = caller is not None and caller.get("role") == "soc_approver"
    if threatfusion_environment() == "production" and not is_admin_caller:
        return _rbac_refused("admin_session_required", 403)
    if chosen == "soc_approver" and not is_admin_caller:
        return _rbac_refused("approver_registration_forbidden", 403)
    if (
        (threatfusion_environment() == "production" and _is_disallowed_production_username(user))
        or _RBAC_EMAIL.fullmatch(user) is None
        or len(secret) < 8
        or len(secret) > 128
        or not name
        or len(name) > 120
        or chosen not in _OPERATOR_ROLES
    ):
        return _rbac_refused("account_invalid", 400)
    actor = _actor_slug(user)
    if not actor or actor in _RESERVED_ACTORS:
        return _rbac_refused("actor_reserved", 400)
    with _connect(db_path) as conn:
        existing = conn.execute(
            "SELECT username FROM rbac_accounts WHERE username = ?",
            (user,),
        ).fetchone()
        if existing is not None:
            return _rbac_refused("account_exists", 409)
        conn.execute(
            """
            INSERT INTO rbac_accounts (
                username, display_name, actor_id, role, password_hash,
                certificate_subject, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, '', ?)
            """,
            (
                user,
                name,
                actor,
                chosen,
                _hash_password(secret),
                datetime.now(UTC).isoformat(),
            ),
        )
        _audit_auth(db_path, "operator_registered", user, "", "rbac_register", conn)
    registered = register_operator(
        db_path,
        actor_id=actor,
        display_name=name,
        role=chosen,
        session_token=session_token,
    )
    if int(registered.get("http_status") or 400) != 200:
        return _rbac_refused(str(registered.get("reason") or "operator_invalid"), 400)
    if is_admin_caller:
        return {
            "schema_version": "rbac_session_v1",
            "registered": True,
            "authenticated": False,
            "evidence_state": "verified",
            "reason": "operator_registered",
            "username": user,
            "display_name": name,
            "actor_id": actor,
            "role": chosen,
            "production_fusion_enabled": False,
            "http_status": 200,
        }
    return rbac_login(db_path, username=user, access_code=secret)


def _attach_rollback_identity(
    db_path: Path,
    result: dict[str, Any],
    *,
    session_token: str | None,
    preserved: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Publish the signed-in header and keep a verified flow identity from being cleared."""
    result["flow_identity_preserved"] = True
    if preserved is not None:
        result["flow_identity_verified"] = bool(preserved.get("identity_verified"))
        result["flow_identity_label"] = preserved.get("identity_label") or ""
    session = rbac_session_status(db_path, str(session_token or ""))
    if session.get("authenticated") is True:
        for key in (
            "header_identity",
            "identity_verified",
            "identity_label",
            "certificate_subject",
            "operator_auth_label",
            "actor_id",
            "display_name",
            "role",
        ):
            result[key] = session.get(key)
        if session.get("actor_id") != "lab_operator":
            result["certificate_subject"] = ""
            result["identity_verified"] = False
            header = str(result.get("header_identity") or "")
            if "/CN=lab_operator" in header:
                result["header_identity"] = operator_header_identity(
                    actor_id=str(session.get("actor_id") or ""),
                    display_name=str(session.get("display_name") or ""),
                    role=str(session.get("role") or ""),
                )["header_identity"]
        return result
    if preserved is not None and preserved.get("identity_verified"):
        result["identity_verified"] = True
        result["identity_label"] = preserved.get("identity_label") or "verified_mtls_lab_operator"
        if preserved.get("operator_id") == "lab_operator":
            result["certificate_subject"] = "/CN=lab_operator"
            result["operator_auth_label"] = "verified mTLS cert (/CN=lab_operator)"
            result["header_identity"] = _DEFAULT_APPROVER_MTLS_HEADER
    return result


def _playbook_dnn_predicted_class(match: Mapping[str, Any]) -> str:
    """Remap a sub-0.5 DNN probability to Normal. The dataset category stays separate."""
    probability = _finite_number(match.get("dnn_attack_probability"))
    if probability is not None and probability < 0.5:
        return "Normal"
    label = str(match.get("dnn_class") or match.get("predicted_class") or "").strip()
    if label and label.lower() not in {"none", "null"}:
        return label
    return str(match.get("unsw_attack_category") or "")


def preview_soar_playbook(db_path: Path, *, flow_id: int) -> dict[str, Any]:
    """Render the technique responder and the four-step trace for one stored flow."""
    from threatfusion.soar.soar_playbooks_catalog import preview_fields, technique_for_flow

    if flow_id <= 0:
        return {
            "schema_version": "soar_playbook_preview_v1",
            "evidence_state": "unavailable",
            "reason": "flow_not_stored",
            "production_fusion_enabled": False,
            "http_status": 404,
        }
    match = next(
        (
            item
            for item in _flow_rows(db_path, limit=100)
            if int(item.get("flow_id") or 0) == flow_id
        ),
        None,
    )
    if match is None:
        return {
            "schema_version": "soar_playbook_preview_v1",
            "evidence_state": "unavailable",
            "reason": "flow_not_stored",
            "production_fusion_enabled": False,
            "http_status": 404,
        }
    observation = match.get("sensor_observation")
    if not isinstance(observation, Mapping):
        observation = {}
    try:
        sport = int(observation.get("src_port") or 0)
    except (TypeError, ValueError):
        sport = 0
    try:
        observed_dport = int(observation.get("dst_port") or match.get("service_or_port") or 0)
    except (TypeError, ValueError):
        observed_dport = 0
    proto = str(observation.get("proto") or match.get("flow_protocol") or "tcp").lower()
    technique = technique_for_flow(
        decision=str(match.get("decision") or ""),
        case_title=str(match.get("case_title") or ""),
        playbook_id=str(match.get("playbook_id") or ""),
    )
    probability = match.get("rf_attack_probability")
    try:
        rf_probability = float(probability) if probability is not None else None
    except (TypeError, ValueError):
        rf_probability = None
    ae_loss = match.get("ae_loss")
    try:
        ae_mse = float(ae_loss) if ae_loss is not None else None
    except (TypeError, ValueError):
        ae_mse = None
    ledger_state = str(match.get("ledger_state") or match.get("soar_state") or "")
    containment = str(match.get("containment_state") or "")
    approved = ledger_state in {"approved", "executed_simulated"} and bool(
        match.get("audit_chain_verified")
    )
    dispatched = bool(match.get("callback_recorded"))
    contained = containment in {
        "applied",
        "simulated_applied",
        "rolled_back",
        "simulated_rolled_back",
    }
    rolled_back = containment in {"rolled_back", "simulated_rolled_back"}
    preview = preview_fields(
        technique=technique,
        flow_id=flow_id,
        src_ip=str(match.get("src_entity_id") or ""),
        dst_ip=str(match.get("dst_entity_id") or ""),
        sport=sport,
        dport=observed_dport,
        proto=proto,
        rf_attack_probability=rf_probability,
        ae_mse=ae_mse,
        dnn_predicted_class=_playbook_dnn_predicted_class(match),
        hmac_prev_sha256=str(match.get("prev_entry_sha256") or ""),
        approved=approved,
        dispatched=dispatched,
        contained=contained,
        rolled_back=rolled_back,
    )
    safe_proto = proto if proto in {"tcp", "udp", "icmp"} else "tcp"
    safe_dport = observed_dport if observed_dport > 0 else 0
    if safe_dport <= 0:
        try:
            safe_dport = int(str(match.get("service_or_port") or "0"))
        except (TypeError, ValueError):
            safe_dport = 0
    rule = str(preview.get("firewall_rule_preview") or "")
    rule_port = re.search(r"--dport\s+(\d+)", rule)
    rule_proto = re.search(r"-p\s+(tcp|udp|icmp)", rule)
    if rule_port and rule_proto:
        safe_proto = rule_proto.group(1)
        safe_dport = int(rule_port.group(1))
    # Bind the metadata subtitle to this flow's live proto/dport (never a catalog default).
    preview["target_service"] = (
        f"{safe_proto}/{safe_dport}" if safe_dport > 0 else f"{safe_proto}/0"
    )
    preview["schema_version"] = "soar_playbook_preview_v1"
    preview["evidence_state"] = "verified"
    preview["unsw_attack_category"] = str(match.get("unsw_attack_category") or "")
    preview["dnn_predicted_class"] = _playbook_dnn_predicted_class(match)
    preview["flow_id"] = flow_id
    preview["proto"] = safe_proto
    preview["dport"] = safe_dport
    preview["http_status"] = 200
    return preview


def _provider_code(state: Mapping[str, Any], path: Path) -> str:
    raw = str(state.get("provider") or "").strip().lower()
    if raw in {"azure", "aws", "gcp", "generic"}:
        return raw
    if state.get("subscription_id") or state.get("tenant_id"):
        return "azure"
    if state.get("project_id"):
        return "gcp"
    if state.get("account_id"):
        return "aws"
    if state.get("victim_public_ip") or state.get("victim_host"):
        return "generic"
    if state and "azure" in path.name:
        return "azure"
    return "unbound"


def _range_connected(state: Mapping[str, Any], provider: str) -> bool:
    if provider == "azure":
        return bool(state.get("subscription_id") and state.get("tenant_id"))
    if provider == "aws":
        return bool(state.get("account_id") or state.get("subscription_id"))
    if provider == "gcp":
        return bool(state.get("project_id") or state.get("account_id"))
    if provider == "generic":
        return bool(
            state.get("victim_public_ip")
            or state.get("victim_host")
            or state.get("attacker_public_ip")
        )
    return False


def _nested_host(state: Mapping[str, Any], role: str) -> dict[str, Any]:
    host = state.get(role)
    if isinstance(host, Mapping):
        return dict(host)
    vms = state.get("vms")
    names = {"victim": "tf-soc-victim-vm", "attacker": "tf-attacker-redteam-vm"}
    if isinstance(vms, Mapping) and isinstance(vms.get(names[role]), Mapping):
        return dict(vms[names[role]])
    return {}


def cloud_range_status(state_path: Path | None = None) -> dict[str, Any]:
    """Report the operator's recorded cloud range. This route does not call a cloud CLI."""
    path = _resolve_range_state_path(state_path)
    state = _read_range_state_dict(path)
    provider = _provider_code(state, path)
    connected = _range_connected(state, provider)
    victim = _nested_host(state, "victim")
    attacker = _nested_host(state, "attacker")
    victim_private = str(victim.get("private_ip") or state.get("victim_vm_ip") or "172.29.0.20")
    attacker_private = str(
        attacker.get("private_ip") or state.get("attacker_vm_ip") or "172.29.0.10"
    )
    victim_public = str(victim.get("public_ip") or state.get("victim_public_ip") or "")
    attacker_public = str(attacker.get("public_ip") or state.get("attacker_public_ip") or "")
    victim_power = str(
        victim.get("power_state") or victim.get("state") or state.get("victim_state") or ""
    )
    attacker_power = str(
        attacker.get("power_state") or attacker.get("state") or state.get("attacker_state") or ""
    )
    account_id = str(
        state.get("account_id") or state.get("subscription_id") or state.get("project_id") or ""
    )
    region = str(state.get("region") or state.get("location") or "")
    if not region and provider in {"azure", "unbound"}:
        region = "southeastasia"
    resource_group = str(state.get("resource_group") or state.get("stack_name") or "")
    if not resource_group and provider in {"azure", "unbound"}:
        resource_group = "ThreatFusion-RG"
    auto_label = str(
        state.get("auto_shutdown_label")
        or state.get("cost_guardrail")
        or "Enabled (02:00 PKT / 21:00 UTC)"
    )
    return {
        "schema_version": "cloud_range_status_v1",
        "evidence_state": "verified" if connected else "unavailable",
        "provider": provider,
        "provider_label": _PROVIDER_LABELS[provider],
        "azure_cli_present": shutil.which("az") is not None,
        "aws_cli_present": shutil.which("aws") is not None,
        "gcloud_cli_present": shutil.which("gcloud") is not None,
        "connected": connected,
        "state_path": str(path),
        "portal_state": state,
        "account_id": account_id,
        "tenant_id": str(state.get("tenant_id") or ""),
        "project_id": str(state.get("project_id") or ""),
        "subscription_id": str(state.get("subscription_id") or ""),
        "app_id": str(state.get("app_id") or ""),
        "resource_group": resource_group,
        "location": region,
        "region": region,
        "victim_vm_name": "tf-soc-victim-vm",
        "attacker_vm_name": "tf-attacker-redteam-vm",
        "victim_vm_ip": victim_private,
        "attacker_vm_ip": attacker_private,
        "victim_public_ip": victim_public,
        "attacker_public_ip": attacker_public,
        "victim_host": {
            "private_ip": victim_private,
            "public_ip": victim_public,
            "state": victim_power,
        },
        "attacker_host": {
            "private_ip": attacker_private,
            "public_ip": attacker_public,
            "state": attacker_power,
        },
        "ssh_user": _ssh_user_from_state(state) if state else "",
        "auto_shutdown_utc": str(state.get("auto_shutdown_utc") or "2100"),
        "auto_shutdown_pkt": str(state.get("auto_shutdown_pkt") or "02:00"),
        "auto_shutdown_label": auto_label,
        "cost_guardrail": str(state.get("cost_guardrail") or auto_label),
        "setup_guide": _CLOUD_SETUP_GUIDE,
        "terminal_snippet": "scripts/deploy_cloud_range.sh --provision-range",
        "status_snippet": "scripts/deploy_cloud_range.sh --status",
        "deallocate_snippet": "scripts/deploy_cloud_range.sh --teardown",
        "production_fusion_enabled": False,
        "http_status": 200,
    }


def azure_portal_status(state_path: Path | None = None) -> dict[str, Any]:
    """Report the recorded Azure subscription file. This route does not call az."""
    payload = cloud_range_status(state_path)
    state = payload.get("portal_state")
    loaded = state if isinstance(state, dict) else {}
    connected = bool(loaded.get("subscription_id") and loaded.get("tenant_id"))
    payload["schema_version"] = "azure_portal_status_v1"
    payload["connected"] = connected
    payload["evidence_state"] = "verified" if connected else "unavailable"
    payload["terminal_snippet"] = "scripts/deploy_azure_cyber_range.sh --provision-live-azure"
    payload["status_snippet"] = "scripts/deploy_azure_cyber_range.sh --status"
    payload["deallocate_snippet"] = "scripts/deploy_azure_cyber_range.sh --deallocate-vms"
    payload["location"] = str(loaded.get("location") or payload.get("location") or "southeastasia")
    payload["resource_group"] = str(loaded.get("resource_group") or "ThreatFusion-RG")
    payload["victim_vm_ip"] = str(loaded.get("victim_vm_ip") or "172.29.0.20")
    payload["attacker_vm_ip"] = str(loaded.get("attacker_vm_ip") or "172.29.0.10")
    payload["auto_shutdown_label"] = "Enabled (02:00 PKT / 21:00 UTC)"
    return payload


_AI_GOVERNANCE_FRAMEWORKS: tuple[str, ...] = (
    "ISO/IEC 42001:2023 (A.6.2.6 / A.9.3)",
    "NIST AI RMF 1.0 (GOVERN 1.2 / MAP 2.3 / MEASURE 2.5)",
    "OWASP LLM01:2025 Prompt Injection Shield",
)

_HUNTING_GUIDE_CATALOG: tuple[dict[str, str], ...] = (
    {
        "guide_id": "hunt-t1046",
        "title": "T1046 Network Service Discovery",
        "adversary_profile": "Reconnaissance scanner",
        "mitre_technique": "T1046",
        "category": "Discovery",
    },
    {
        "guide_id": "hunt-t1110",
        "title": "T1110 Credential Brute Force",
        "adversary_profile": "Password-spraying operator",
        "mitre_technique": "T1110",
        "category": "Credential Access",
    },
    {
        "guide_id": "hunt-t1190",
        "title": "T1190 Public-Facing Exploit",
        "adversary_profile": "Initial-access exploit operator",
        "mitre_technique": "T1190",
        "category": "Initial Access",
    },
    {
        "guide_id": "hunt-t1498",
        "title": "T1498 Network DoS",
        "adversary_profile": "Volumetric network DoS operator",
        "mitre_technique": "T1498",
        "category": "Impact",
    },
    {
        "guide_id": "hunt-inv4",
        "title": "INV-4 Baseline Verification",
        "adversary_profile": "INV-4 Baseline Verification",
        "mitre_technique": "INV-4",
        "category": "Baseline",
    },
)

_HUNT_DEFAULT_PORTS: dict[str, int] = {
    "T1046": 445,
    "T1110": 22,
    "T1190": 80,
    "T1498": 53,
    "INV-4": 443,
}

_HUNT_DEFAULT_PROTOS: dict[str, str] = {
    "T1046": "tcp",
    "T1110": "tcp",
    "T1190": "tcp",
    "T1498": "udp",
    "INV-4": "tcp",
}

_HUNT_HYPOTHESES: dict[str, str] = {
    "T1046": (
        "H1: If a host is performing network service discovery, then its stored "
        "flows reach more destination ports than the rest of the recorded queue."
    ),
    "T1110": (
        "H1: If credential guessing is underway, then one source repeats "
        "authentication against one stored service beyond the other sources."
    ),
    "T1190": (
        "H1: If a public-facing service is being exploited, then the stored flow "
        "carries an exploit technique against that service rather than the benign profile."
    ),
    "T1498": (
        "H1: If network denial of service is in progress, then the peak source-byte "
        "count for the stored destination sits above the queue mean."
    ),
    "INV-4": (
        "H1: If the stored flow is baseline traffic, then the frozen-forest decision "
        "stays Benign and the source-byte z-score stays inside the stored distribution."
    ),
}

_HUNT_RULE_FORMATS: tuple[str, ...] = ("suricata", "sigma_yaml", "spl", "yara_l")
_HUNT_RULE_BADGES: tuple[str, ...] = ("Suricata", "Sigma YAML", "SPL", "YARA-L")

# Published NVD CVSS v3 base scores for CVEs already mapped in the local corpus.
_PUBLISHED_CVSS_V3: dict[str, float] = {
    "CVE-2017-0144": 8.1,
    "CVE-2023-48795": 5.9,
    "CVE-2021-44228": 10.0,
    "CVE-2023-22515": 10.0,
    "CVE-2023-44487": 7.5,
}

# Non-destructive n8n dry-run estimate metadata.
# MTTR reduction remains unmeasured until empirical analyst trials close TF-009.
N8N_DRY_RUN_MTTR_STATUS = "unmeasured_tf009_open"

_HUNT_PROGRESSION: dict[str, tuple[str, str, str, str]] = {
    "T1046": (
        "1. Reconnaissance uses T1046 Network Service Discovery on the stored destination.",
        "2. Repeated probes collapse into one SimHash cluster inside the 60-second burst window.",
        "3. The frozen Random Forest stays the alert authority. Autoencoder MSE and the 9-class DNN stay unfused.",
        "4. ChromaDB document mitre_doc_t1046 supplies the discovery playbook. Fusion stays disabled.",
    ),
    "T1110": (
        "1. Credential access uses T1110 brute force against the stored authentication service.",
        "2. Short repeated sessions share one SimHash cluster before the analyst opens a case.",
        "3. The frozen Random Forest stays the alert authority. Secondary scores do not change the verdict.",
        "4. ChromaDB document mitre_doc_t1110 supplies the brute-force playbook. Fusion stays disabled.",
    ),
    "T1190": (
        "1. Initial access uses T1190 against the stored public-facing service.",
        "2. Exploit attempts that share a SimHash signature stay one cluster in the queue.",
        "3. The frozen Random Forest stays the alert authority. The 9-class DNN remains a secondary label.",
        "4. ChromaDB document mitre_doc_t1190 supplies the exploit playbook. Fusion stays disabled.",
    ),
    "T1498": (
        "1. Impact uses T1498 network denial of service against the stored destination service.",
        "2. Volumetric repeats collapse under one SimHash cluster so the queue is not flooded.",
        "3. The frozen Random Forest stays the alert authority. Autoencoder MSE stays a rank signal only.",
        "4. ChromaDB document mitre_doc_t1498 supplies the DoS playbook. Fusion stays disabled.",
    ),
    "INV-4": (
        "1. Baseline verification compares the stored flow with the expected benign profile.",
        "2. Identical benign observations share a SimHash cluster so the queue does not repeat them.",
        "3. The frozen Random Forest verdict remains the authority. Secondary scores do not flip it.",
        "4. No containment playbook is staged from a baseline row. Fusion stays disabled.",
    ),
}

_HUNT_ACTIONS: tuple[str, str, str, str] = (
    "1. Stage the Suricata and Sigma YAML drafts as REVIEW_ONLY. A human must approve deployment.",
    "2. Tier-3 SOAR runs Approve -> Dispatch -> Isolate -> Rollback only after the hash chain verifies.",
    "3. Dispatch, then Isolate, only an allowlisted lab target named on the stored flow.",
    "4. Rollback restores that target from the same ledger entry. Containment stays reversible.",
)

_TITLE_TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def _percent_number(value: float) -> int | float:
    rounded = round(float(value), 2)
    if rounded.is_integer():
        return int(rounded)
    return rounded


def _llm_tokens_saved_pct(raw: int, clusters: int) -> float:
    """SimHash token reuse only. Static field omission is a separate percentage.

    ``round((raw - clusters) / max(raw, 1) * 100, 1)``. Five distinct clusters
    from five events report 0.0. Envelope compaction is not added here.
    """
    denominator = raw if raw > 0 else 1
    reuse = (raw - clusters) * 100.0 / float(denominator)
    if reuse < 0:
        reuse = 0.0
    return round(reuse, 1)


def _envelope_field_compaction_pct() -> float:
    from threatfusion.advisory.telemetry_shield import envelope_field_prune_floor_pct

    return round(float(envelope_field_prune_floor_pct()), 1)


def _compression_funnel_empty() -> dict[str, Any]:
    return {
        "schema_version": "alert_fatigue_compression_funnel_v1",
        "raw_telemetry_events": 0,
        "simhash_unique_clusters": 0,
        "simhash_deduplicated_clusters": 0,
        "high_confidence_incidents": 0,
        "noise_reduction_pct": 0,
        "llm_tokens_saved_pct": 0,
        "envelope_field_compaction_pct": _envelope_field_compaction_pct(),
        "replay_mode": "SIMHASH_ZERO_COST_REPLAY",
        "synthetic_burst_weight": 0,
        "production_fusion_enabled": False,
    }


def _epoch_seconds(value: Any) -> float | None:
    numeric = _finite_number(value)
    if numeric is not None:
        return numeric
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def build_alert_fatigue_compression_funnel(db_path: Path) -> dict[str, Any]:
    """Compress stored bursts into the executive alert-fatigue funnel.

    ``raw_telemetry_events`` is the sum of ``max(burst_count, 1)`` across every
    stored flow. ``burst_count`` already includes the synthetic weight of a
    repeated burst, so that surplus is reported as ``synthetic_burst_weight``
    and is not added a second time. Blank SimHash values stay per-flow clusters.
    A cluster is high-confidence when any member flow was an Attack decision
    or its probability is at least 0.5. Counts stay ordered
    ``raw_telemetry_events >= simhash_deduplicated_clusters >= high_confidence_incidents``.
    ``noise_reduction_pct`` is that raw-to-incident reduction.
    ``llm_tokens_saved_pct`` is SimHash reuse only.
    ``envelope_field_compaction_pct`` is the static omitted-field share.
    """
    path = Path(db_path)
    if not path.is_file():
        return _compression_funnel_empty()
    try:
        conn = _connect_readonly(path)
    except (sqlite3.Error, OSError):
        return _compression_funnel_empty()
    try:
        select_list = _live_flow_select_sql(
            conn,
            (
                "flow_id",
                "burst_count",
                "simhash_signature",
                "decision",
                "rf_attack_probability",
                "burst_key",
                "last_seen_at",
            ),
        )
        if not select_list:
            return _compression_funnel_empty()
        rows = conn.execute(
            f"SELECT {select_list} FROM live_flows ORDER BY flow_id ASC LIMIT 2000"
        ).fetchall()
    except sqlite3.Error:
        return _compression_funnel_empty()
    finally:
        conn.close()
    raw = 0
    synthetic = 0
    signatures: set[str] = set()
    high_signatures: set[str] = set()
    by_burst_key: dict[str, list[tuple[float | None, int]]] = {}
    for row in rows:
        try:
            weight = int(row["burst_count"]) if row["burst_count"] is not None else 1
        except (TypeError, ValueError):
            weight = 1
        if weight < 1:
            weight = 1
        signature = str(row["simhash_signature"] or "").strip()
        if not signature:
            signature = f"flow:{int(row['flow_id'])}"
        signatures.add(signature)
        probability = _finite_number(row["rf_attack_probability"])
        if str(row["decision"] or "") == "Attack" or (
            probability is not None and probability >= 0.5
        ):
            high_signatures.add(signature)
        bkey = str(row["burst_key"] or "").strip()
        group_key = bkey if bkey else f"flow:{int(row['flow_id'])}"
        seen_at = _epoch_seconds(row["last_seen_at"])
        by_burst_key.setdefault(group_key, []).append((seen_at, weight))
    for entries in by_burst_key.values():
        ordered = sorted(entries, key=lambda item: (item[0] is None, item[0] or 0.0))
        buckets: list[list[int]] = []
        bucket_last: float | None = None
        for seen_at, weight in ordered:
            if (
                not buckets
                or seen_at is None
                or bucket_last is None
                or abs(seen_at - bucket_last) > 60.0
            ):
                buckets.append([weight])
                bucket_last = seen_at
            else:
                buckets[-1].append(weight)
                bucket_last = seen_at
        for weights in buckets:
            n_rows = len(weights)
            bucket_raw = max(n_rows, max(weights))
            raw += bucket_raw
            if bucket_raw > n_rows:
                synthetic += bucket_raw - n_rows
    high = len(high_signatures)
    clusters = len(signatures)
    if raw <= 0:
        percent = 0.0
    else:
        if high == 0:
            percent = 100.0
        else:
            percent = round((raw - high) * 100.0 / float(raw), 1)
            percent = min(99.9, max(0.0, percent))
    return {
        "schema_version": "alert_fatigue_compression_funnel_v1",
        "raw_telemetry_events": raw,
        "simhash_unique_clusters": clusters,
        "simhash_deduplicated_clusters": clusters,
        "high_confidence_incidents": high,
        "noise_reduction_pct": percent,
        "llm_tokens_saved_pct": _llm_tokens_saved_pct(raw, clusters),
        "envelope_field_compaction_pct": _envelope_field_compaction_pct(),
        "replay_mode": "SIMHASH_ZERO_COST_REPLAY",
        "synthetic_burst_weight": synthetic,
        "production_fusion_enabled": False,
    }


def _rag_doc_ids_for_flow(row: Mapping[str, Any]) -> list[str]:
    found: list[str] = []
    hits = row.get("chroma_rag_hits")
    techniques: list[str] = []
    if isinstance(hits, list):
        for hit in hits:
            if not isinstance(hit, Mapping):
                continue
            doc_id = str(hit.get("doc_id") or "").strip()
            if doc_id and doc_id not in found:
                found.append(doc_id)
            technique = str(hit.get("technique_id") or "").strip()
            if technique and technique not in techniques:
                techniques.append(technique)
    if not techniques:
        mapped = _attack_technique_id(row) or ""
        if mapped:
            techniques.append(mapped)
    for technique in techniques:
        for doc in CANONICAL_MITRE_AND_PLAYBOOK_CORPUS:
            if doc.technique_id == technique and doc.doc_id not in found:
                found.append(doc.doc_id)
    return found


def _ai_governance_controls(
    row: Mapping[str, Any],
    *,
    envelope_text: str,
    envelope_sha256: str,
    ledger: Mapping[str, Any],
) -> dict[str, Any]:
    breakdown = ledger if isinstance(ledger, Mapping) else {}
    return {
        "frameworks": list(_AI_GOVERNANCE_FRAMEWORKS),
        "inspectable_evidence": {
            "untrusted_telemetry_envelope": envelope_text,
            "envelope_sha256": envelope_sha256,
            "rag_doc_ids": _rag_doc_ids_for_flow(row),
            "ledger_verification": {
                "verified_indicators": list(breakdown.get("verified_indicators") or []),
                "ungrounded_indicators": list(breakdown.get("ungrounded_indicators") or []),
            },
        },
    }


def _hunting_guide_spec(guide_id: str | None) -> dict[str, str] | None:
    token = str(guide_id or "").strip()
    if not token:
        return None
    for spec in _HUNTING_GUIDE_CATALOG:
        if spec["guide_id"] == token:
            return spec
    return None


def _title_technique_token(title: str) -> str | None:
    match = _TITLE_TECHNIQUE_RE.search(title)
    if match:
        return match.group(0).upper()
    lowered = title.lower()
    if "inv-4" in lowered or "baseline" in lowered:
        return "INV-4"
    return None


def _flow_matches_hunting_guide(row: Mapping[str, Any], technique: str) -> bool:
    token = _title_technique_token(str(row.get("case_title") or ""))
    mapped = _attack_technique_id(row)
    if technique == "INV-4":
        if token == "INV-4":
            return True
        if token or mapped:
            return False
        return str(row.get("decision") or "") == "Benign"
    if token:
        return token.split(".", 1)[0] == technique
    return mapped == technique


_HUNT_QUEUE_COLUMNS: tuple[str, ...] = (
    "flow_id",
    "decision",
    "rf_attack_probability",
    "case_title",
    "service_or_port",
    "flow_protocol",
    "src_entity_id",
    "dst_entity_id",
    "simhash_signature",
    "burst_count",
    "features_json",
    "observed_at_utc",
)


def _hunt_queue_rows(db_path: Path) -> list[dict[str, Any]]:
    path = Path(db_path)
    if not path.is_file():
        return []
    try:
        conn = _connect_readonly(path)
    except (sqlite3.Error, OSError):
        return []
    try:
        select_list = _live_flow_select_sql(conn, _HUNT_QUEUE_COLUMNS)
        if not select_list:
            return []
        rows = conn.execute(
            f"SELECT {select_list} FROM live_flows ORDER BY flow_id DESC LIMIT 2000"
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    return [dict(row) for row in rows]


def _match_percent(found: int, total: int) -> int:
    if total <= 0 or found <= 0:
        return 0
    percent = int(round((found * 100.0) / float(total)))
    return min(100, max(0, percent))


def _hunt_indicator(row: Mapping[str, Any]) -> dict[str, Any]:
    port = row.get("service_or_port")
    if port in (None, ""):
        port = row.get("dst_port")
    return {
        "src_ip": str(row.get("src_entity_id") or row.get("src_ip") or ""),
        "dst_ip": str(row.get("dst_entity_id") or row.get("dst_ip") or ""),
        "dst_port": port if port not in (None, "") else 0,
        "proto": str(row.get("flow_protocol") or row.get("proto") or ""),
        "simhash_signature": str(row.get("simhash_signature") or ""),
        "model_scores": {
            "Frozen RF": _finite_number(row.get("rf_attack_probability")),
            "Autoencoder MSE": _finite_number(row.get("ae_loss")),
            "9-Class DNN": _finite_number(row.get("dnn_attack_probability")),
        },
    }


def _technique_from_hunt_query(query: str) -> str:
    upper = str(query or "").upper()
    for technique in ("T1046", "T1110", "T1190", "T1498", "INV-4"):
        if technique in upper:
            return technique
    lowered = str(query or "").lower()
    if "brute" in lowered or "credential" in lowered:
        return "T1110"
    if "dos" in lowered or "denial" in lowered:
        return "T1498"
    if "exploit" in lowered:
        return "T1190"
    if "baseline" in lowered or "benign" in lowered:
        return "INV-4"
    return "T1046"


def _corpus_doc_id(technique_id: str) -> str:
    for doc in CANONICAL_MITRE_AND_PLAYBOOK_CORPUS:
        if doc.technique_id == technique_id:
            return doc.doc_id
    return ""


def build_hunt_ai_summary(
    flow: Mapping[str, Any] | None,
    *,
    technique_id: str,
    matched_rows: Sequence[Mapping[str, Any]] | None = None,
    query: str = "",
) -> dict[str, Any]:
    """Deterministic four-section hunt brief. Citations stay inside the ledger."""
    from threatfusion.advisory.telemetry_shield import verify_advisory_against_ledger

    technique = technique_id or _technique_from_hunt_query(query)
    spec = next(
        (item for item in _HUNTING_GUIDE_CATALOG if item["mitre_technique"] == technique),
        None,
    )
    title = spec["title"] if spec else technique
    profile = spec["adversary_profile"] if spec else technique
    source = dict(flow or {})
    rows = [dict(item) for item in (matched_rows or ()) if isinstance(item, Mapping)]
    if not rows and source:
        rows = [source]
    primary = dict(rows[0]) if rows else source
    src = str(primary.get("src_entity_id") or primary.get("src_ip") or "").strip() or "unavailable"
    dst = str(primary.get("dst_entity_id") or primary.get("dst_ip") or "").strip() or "unavailable"
    proto = str(primary.get("flow_protocol") or primary.get("proto") or "tcp").strip() or "tcp"
    raw_port = primary.get("service_or_port")
    if raw_port in (None, ""):
        raw_port = primary.get("dst_port")
    try:
        port = int(float(raw_port))
    except (TypeError, ValueError):
        port = 0
    count = len(rows)
    doc_id = _corpus_doc_id(technique)
    if doc_id:
        retrieval = f"ChromaDB document {doc_id} grounds this hunt."
    else:
        retrieval = "No ChromaDB technique document is retrieved for this baseline profile."
    overview = (
        f"{count} stored flow(s) match {title}. "
        f"Observed {proto} from {src} to {dst} with dst_port {port}. "
        f"Actor profile: {profile}. {retrieval}"
    )
    progression = list(
        _HUNT_PROGRESSION.get(
            technique,
            _HUNT_PROGRESSION["T1046"],
        )
    )
    actions = list(_HUNT_ACTIONS)
    indicators = [_hunt_indicator(row) for row in rows[:8]]
    ledger_flow: dict[str, Any] = {
        "src_ip": "" if src == "unavailable" else src,
        "dst_ip": "" if dst == "unavailable" else dst,
        "dst_port": port,
        "technique_id": technique if technique.startswith("T") else "",
        "cve_ids": [],
    }
    rag_docs = [{"technique_id": technique, "doc_id": doc_id}] if doc_id else []
    prose = "\n".join([overview, *progression, *actions])
    ledger = verify_advisory_against_ledger(prose, ledger_flow, rag_docs)
    return {
        "overview": overview,
        "key_indicators": indicators,
        "attack_progression": progression,
        "recommended_actions": actions,
        "ledger_verification_status": str(ledger.get("status") or "FLAGGED_UNGROUNDED"),
        "ledger_verification": {
            "verified_indicators": list(ledger.get("verified_indicators") or []),
            "ungrounded_indicators": list(ledger.get("ungrounded_indicators") or []),
        },
        "production_fusion_enabled": False,
    }


def _row_sbytes(row: Mapping[str, Any]) -> float | None:
    raw = row.get("features_json")
    parsed: Any = None
    if isinstance(raw, str) and raw:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
    elif isinstance(raw, Mapping):
        parsed = raw
    if not isinstance(parsed, Mapping):
        return None
    value = parsed.get("sbytes", parsed.get("fwd_bytes"))
    return _finite_number(value)


def _max_sbytes_zscore(values: Sequence[float]) -> float:
    """``round((max - mean) / max(population std, 1.0), 2)`` across stored flows."""
    series = [float(item) for item in values]
    if not series:
        return 0.0
    mean = sum(series) / float(len(series))
    if len(series) < 2:
        std = 0.0
    else:
        variance = sum((item - mean) ** 2 for item in series) / float(len(series))
        std = math.sqrt(variance)
    return round((max(series) - mean) / max(std, 1.0), 2)


def _prevalence_hosts(rows: Sequence[Mapping[str, Any]]) -> int:
    hosts: set[str] = set()
    for row in rows:
        for key in ("src_entity_id", "dst_entity_id", "src_ip", "dst_ip"):
            host = str(row.get(key) or "").strip()
            if host:
                hosts.add(host)
    return len(hosts)


def _row_ae_loss(row: Mapping[str, Any], repo_root: Path) -> float | None:
    raw = row.get("features_json")
    parsed: Any = None
    if isinstance(raw, str) and raw:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
    elif isinstance(raw, Mapping):
        parsed = raw
    if not isinstance(parsed, Mapping):
        return None
    vector, _reason = _finite_feature_vector(parsed)
    if vector is None:
        return None
    ae = _score_autoencoder(vector, repo_root)
    return _finite_number(ae.get("ae_loss"))


def _guide_per_match_metrics(
    matched: Sequence[Mapping[str, Any]],
    repo_root: Path,
) -> dict[str, Any]:
    matched_sbytes = [value for value in (_row_sbytes(row) for row in matched) if value is not None]
    guide_zscore = _max_sbytes_zscore(matched_sbytes)
    matched_rf = [
        value
        for value in (_finite_number(row.get("rf_attack_probability")) for row in matched)
        if value is not None
    ]
    max_rf = round(max(matched_rf), 4) if matched_rf else None
    matched_ae = [
        value for value in (_row_ae_loss(row, repo_root) for row in matched) if value is not None
    ]
    max_ae = round(max(matched_ae), 6) if matched_ae else None
    if not matched:
        label = "0 matched"
    elif max_rf is not None and max_ae is not None:
        ae_text = f"{max_ae:.6f}" if 0 < max_ae < 0.01 else f"{max_ae:.4f}"
        label = f"Max RF {max_rf * 100:.1f}% · Max AE MSE {ae_text}"
    elif max_rf is not None:
        label = f"Max RF {max_rf * 100:.1f}%"
    elif max_ae is not None:
        label = f"Max AE MSE {max_ae:.6f}"
    else:
        label = f"{len(matched)} matched"
    return {
        "max_sbytes_zscore": guide_zscore,
        "max_rf_probability": max_rf,
        "max_ae_mse": max_ae,
        "guide_metric_label": label,
    }


def _published_hunting_guide(
    spec: Mapping[str, str],
    *,
    flow_ids: list[int],
    total: int,
    zscore: float,
    prevalence: int,
    max_rf_probability: float | None = None,
    max_ae_mse: float | None = None,
    guide_metric_label: str = "0 matched",
) -> dict[str, Any]:
    found = len(flow_ids)
    technique = spec["mitre_technique"]
    return {
        "guide_id": spec["guide_id"],
        "title": spec["title"],
        "adversary_profile": spec["adversary_profile"],
        "mitre_technique": technique,
        "category": spec["category"],
        "active_match_pct": _match_percent(found, total),
        "results_found_count": found,
        "matching_flow_ids": list(flow_ids),
        "rule_formats": list(_HUNT_RULE_FORMATS),
        "badges": list(_HUNT_RULE_BADGES),
        "hypothesis": _HUNT_HYPOTHESES.get(technique, ""),
        "max_sbytes_zscore": zscore,
        "max_rf_probability": max_rf_probability,
        "max_ae_mse": max_ae_mse,
        "guide_metric_label": guide_metric_label,
        "prevalence_hosts": prevalence,
        "deployment_mode": "REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED",
    }


def list_recommended_hunting_guides(
    db_path: Path, *, guide_id: str | None = None
) -> dict[str, Any]:
    """Read-only hunting guides with live queue hit counts."""
    rows = _hunt_queue_rows(Path(db_path))
    total = len(rows)
    repo_root = _console_repo_root()
    guides: list[dict[str, Any]] = []
    for spec in _HUNTING_GUIDE_CATALOG:
        matched = [row for row in rows if _flow_matches_hunting_guide(row, spec["mitre_technique"])]
        metrics = _guide_per_match_metrics(matched, repo_root)
        guides.append(
            _published_hunting_guide(
                spec,
                flow_ids=[int(row["flow_id"]) for row in matched],
                total=total,
                zscore=float(metrics["max_sbytes_zscore"]),
                prevalence=_prevalence_hosts(matched),
                max_rf_probability=metrics["max_rf_probability"],
                max_ae_mse=metrics["max_ae_mse"],
                guide_metric_label=str(metrics["guide_metric_label"]),
            )
        )
    selected_id = str(guide_id or "").strip()
    if selected_id:
        selected = next((item for item in guides if item["guide_id"] == selected_id), None)
        if selected is None:
            return {
                "schema_version": "recommended_hunting_guides_v1",
                "evidence_state": "unavailable",
                "reason": "guide_not_found",
                "guides": [],
                "deployment_mode": "REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED",
                "production_fusion_enabled": False,
                "http_status": 404,
            }
        matched_rows = [
            row for row in rows if int(row["flow_id"]) in set(selected["matching_flow_ids"])
        ]
        scored: dict[str, Any] | None = None
        if selected["matching_flow_ids"] and Path(db_path).is_file():
            loaded = _flow_rows(
                Path(db_path), limit=1, flow_id=int(selected["matching_flow_ids"][0])
            )
            if loaded:
                scored = loaded[0]
                matched_rows = [
                    scored if int(row["flow_id"]) == int(scored["flow_id"]) else row
                    for row in matched_rows
                ]
        summary = build_hunt_ai_summary(
            scored or (matched_rows[0] if matched_rows else None),
            technique_id=str(selected["mitre_technique"]),
            matched_rows=matched_rows,
            query=str(selected["title"]),
        )
        chosen = dict(selected)
        chosen["hunt_ai_summary"] = summary
        return {
            "schema_version": "recommended_hunting_guides_v1",
            "evidence_state": "verified",
            "guides": [chosen],
            "hunt_ai_summary": summary,
            "deployment_mode": "REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED",
            "production_fusion_enabled": False,
            "http_status": 200,
        }
    return {
        "schema_version": "recommended_hunting_guides_v1",
        "evidence_state": "verified",
        "guides": guides,
        "deployment_mode": "REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED",
        "production_fusion_enabled": False,
        "http_status": 200,
    }


_RETROHUNT_COLUMNS: tuple[str, ...] = (
    "flow_id",
    "observed_at_utc",
    "decision",
    "rf_attack_probability",
    "case_title",
    "source_label",
    "service_or_port",
    "flow_protocol",
    "src_entity_id",
    "dst_entity_id",
    "features_json",
)
_RETROHUNT_PROTOCOLS = frozenset({"all", "", "tcp", "udp", "icmp"})


def _retrohunt_error(
    reason: str,
    *,
    proto_filter: str = "all",
    dst_port: int | None = None,
    ip_needle: str = "",
    min_rf_prob: float | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "live_retrohunt_v1",
        "mode": "READ_ONLY_SQLITE_RETROHUNT",
        "deployment_mode": "REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED",
        "evidence_state": "unavailable",
        "reason": reason,
        "error": reason,
        "production_fusion_enabled": False,
        "filters": {
            "protocol": proto_filter or "all",
            "dst_port": dst_port,
            "ip": ip_needle,
            "min_rf_prob": min_rf_prob if min_rf_prob is not None else 0.0,
        },
        "total_flows_scanned": 0,
        "bridge_flow_count": 0,
        "matched_count": 0,
        "intel_sources": {
            "suricata_bridge_flows": 0,
            "stored_live_flows": 0,
            "chromadb_doc_count": len(CANONICAL_MITRE_AND_PLAYBOOK_CORPUS),
            "misp_privacy_guard": "RFC1918_HTTP_422_ACTIVE",
        },
        "flows": [],
        "http_status": 400,
    }


def query_live_retrohunt(
    db_path: Path,
    *,
    protocol: str = "all",
    dst_port: int | None = None,
    ip_query: str = "",
    min_rf_prob: float | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Execute a strictly read-only SQLite retrohunt across stored live_flows."""
    proto_filter = str(protocol or "all").strip().lower()
    ip_needle = str(ip_query or "").strip().lower()[:64]
    if proto_filter not in _RETROHUNT_PROTOCOLS:
        return _retrohunt_error(
            "invalid_protocol_filter",
            proto_filter=proto_filter,
            dst_port=(
                dst_port if isinstance(dst_port, int) and not isinstance(dst_port, bool) else None
            ),
            ip_needle=ip_needle,
            min_rf_prob=None,
        )
    if dst_port is not None and (
        isinstance(dst_port, bool)
        or not isinstance(dst_port, int)
        or dst_port < 1
        or dst_port > 65535
    ):
        return _retrohunt_error(
            "invalid_dst_port",
            proto_filter=proto_filter,
            dst_port=None,
            ip_needle=ip_needle,
            min_rf_prob=None,
        )
    parsed_min_rf: float | None = None
    if min_rf_prob is not None:
        parsed_min_rf = _finite_number(min_rf_prob)
        if parsed_min_rf is None or parsed_min_rf < 0.0 or parsed_min_rf > 1.0:
            return _retrohunt_error(
                "invalid_min_rf_prob",
                proto_filter=proto_filter,
                dst_port=dst_port,
                ip_needle=ip_needle,
                min_rf_prob=None,
            )
    capped_limit = max(1, min(int(limit) if not isinstance(limit, bool) else 100, 200))

    path = Path(db_path)
    rows: list[dict[str, Any]] = []
    if path.is_file():
        try:
            conn = _connect_readonly(path)
        except (sqlite3.Error, OSError):
            conn = None
        if conn is not None:
            try:
                select_list = _live_flow_select_sql(conn, _RETROHUNT_COLUMNS)
                if select_list:
                    rows = [
                        dict(row)
                        for row in conn.execute(
                            f"SELECT {select_list} FROM live_flows ORDER BY flow_id DESC LIMIT 2000"
                        ).fetchall()
                    ]
            except sqlite3.Error:
                rows = []
            finally:
                conn.close()

    total_flows_scanned = len(rows)
    bridge_flow_count = sum(
        1 for row in rows if str(row.get("source_label") or "") == SENSOR_BRIDGE_SOURCE
    )
    matched_all: list[dict[str, Any]] = []
    for row in rows:
        row_proto = str(row.get("flow_protocol") or "").strip().lower()
        if proto_filter not in {"", "all"} and row_proto != proto_filter:
            continue
        raw_port = row.get("service_or_port")
        try:
            row_port = int(float(raw_port)) if raw_port not in (None, "") else 0
        except (TypeError, ValueError):
            row_port = 0
        if dst_port is not None and row_port != dst_port:
            continue
        src_ip = str(row.get("src_entity_id") or "").strip()
        dst_ip = str(row.get("dst_entity_id") or "").strip()
        if ip_needle and ip_needle not in src_ip.lower() and ip_needle not in dst_ip.lower():
            continue
        rf_prob = _finite_number(row.get("rf_attack_probability"))
        if parsed_min_rf is not None and parsed_min_rf > 0.0:
            if rf_prob is None or rf_prob < parsed_min_rf:
                continue
        matched_all.append(
            {
                "row": row,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dst_port": row_port,
                "proto": row_proto or "flow",
                "rf_prob": rf_prob,
            }
        )

    repo_root = _console_repo_root()
    serialized_flows: list[dict[str, Any]] = []
    for item in matched_all[:capped_limit]:
        row = item["row"]
        ae_loss = _row_ae_loss(row, repo_root)
        serialized_flows.append(
            {
                "flow_id": int(row["flow_id"]),
                "observed_at_utc": str(row.get("observed_at_utc") or ""),
                "src_ip": item["src_ip"],
                "dst_ip": item["dst_ip"],
                "dst_port": item["dst_port"],
                "proto": item["proto"],
                "rf_attack_probability": item["rf_prob"],
                "ae_loss": ae_loss,
                "decision": str(row.get("decision") or "withheld"),
                "source_label": str(row.get("source_label") or "live_flow"),
                "case_title": str(row.get("case_title") or ""),
                "technique_id": _attack_technique_id(row) or "",
            }
        )

    return {
        "schema_version": "live_retrohunt_v1",
        "mode": "READ_ONLY_SQLITE_RETROHUNT",
        "deployment_mode": "REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED",
        "evidence_state": "verified" if total_flows_scanned > 0 else "unavailable",
        "production_fusion_enabled": False,
        "filters": {
            "protocol": proto_filter or "all",
            "dst_port": dst_port,
            "ip": ip_needle,
            "min_rf_prob": parsed_min_rf if parsed_min_rf is not None else 0.0,
        },
        "total_flows_scanned": total_flows_scanned,
        "bridge_flow_count": bridge_flow_count,
        "matched_count": len(matched_all),
        "intel_sources": {
            "suricata_bridge_flows": bridge_flow_count,
            "stored_live_flows": total_flows_scanned,
            "chromadb_doc_count": len(CANONICAL_MITRE_AND_PLAYBOOK_CORPUS),
            "misp_privacy_guard": "RFC1918_HTTP_422_ACTIVE",
        },
        "flows": serialized_flows,
        "http_status": 200,
    }


def _resolve_trace_model_used(cached: Mapping[str, Any] | None, narrative: str | None) -> str:
    if isinstance(cached, Mapping):
        cached_model = str(cached.get("model_name") or "").strip()
        if cached_model:
            return cached_model
        if str(narrative or "").strip() and str(cached.get("provider") or "").strip() == "gemini":
            from threatfusion.advisory.gemini_client import resolve_gemini_model

            return resolve_gemini_model()
    return "local_air_gapped"


def _attach_trace_governance(
    row: Mapping[str, Any],
    payload: dict[str, Any],
    *,
    narrative: str | None,
    cached: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    from threatfusion.advisory.telemetry_shield import (
        build_fenced_advisory_prompt,
        verify_advisory_against_ledger,
        wrap_untrusted_telemetry_envelope,
    )

    is_benign = str(row.get("decision") or "") == "Benign"
    technique = "" if is_benign else (_attack_technique_id(row) or "")
    trace_cves: list[Any] = []
    if not is_benign:
        trace_cves = list(row.get("cve_ids") or ())
        if technique:
            for cve in _CORPUS_TECHNIQUE_CVES.get(technique, ()):
                if cve not in trace_cves:
                    trace_cves.append(cve)
    untrusted_fields = {
        "src_ip": str(row.get("src_entity_id") or ""),
        "dst_ip": str(row.get("dst_entity_id") or ""),
        "alert_signature": _extract_alert_signature(row),
        "payload_excerpt": "",
        "dns_query": "",
        "http_uri": "",
    }
    wrapped = wrap_untrusted_telemetry_envelope(untrusted_fields)
    fence = build_fenced_advisory_prompt(
        trusted_preamble="ThreatFusion Stage-5 advisory trace.",
        untrusted_fields=untrusted_fields,
    )
    cached_sha = (
        str(cached.get("envelope_sha256") or "").strip() if isinstance(cached, Mapping) else ""
    )
    cached_filtered = (
        bool(cached.get("prompt_injection_filtered")) if isinstance(cached, Mapping) else False
    )
    effective_sha = cached_sha or str(fence.get("envelope_sha256") or "")
    effective_filtered = bool(fence.get("prompt_injection_filtered")) or cached_filtered
    envelope = dict(fence["evidence_envelope"])
    envelope["envelope_sha256"] = effective_sha
    envelope["prompt_injection_filtered"] = effective_filtered
    if str(narrative or "").strip():
        ledger = verify_advisory_against_ledger(
            str(narrative or ""),
            {
                "src_ip": row.get("src_entity_id"),
                "dst_ip": row.get("dst_entity_id"),
                "src_port": 0,
                "dst_port": row.get("service_or_port"),
                "technique_id": technique,
                "cve_ids": trace_cves,
            },
            (
                ()
                if is_benign
                else (
                    row.get("chroma_rag_hits")
                    if isinstance(row.get("chroma_rag_hits"), list)
                    else []
                )
            ),
        )
    else:
        ledger = {
            "status": "UNAVAILABLE",
            "verified_indicators": [],
            "ungrounded_indicators": [],
            "annotated_summary": "",
            "cited_count": 0,
        }
    payload["model_used"] = _resolve_trace_model_used(cached, narrative)
    payload["evidence_envelope"] = envelope
    payload["prompt_injection_filtered"] = effective_filtered
    payload["envelope_sha256"] = effective_sha
    payload["ledger_verification"] = ledger
    payload["ai_governance_controls"] = _ai_governance_controls(
        row,
        envelope_text=str(wrapped.get("envelope_text") or ""),
        envelope_sha256=effective_sha,
        ledger=ledger,
    )
    return payload


def read_advisory_trace(db_path: Path, flow_id: int) -> dict[str, Any]:
    """Read one flow's advisory trace. A missing flow does not create a database."""
    from threatfusion.advisory.advisory_trace import (
        build_advisory_trace,
        read_cached_narratives,
    )

    number = _positive_flow_id(flow_id)
    if number is None or not Path(db_path).is_file():
        payload = build_advisory_trace(None)
        payload["flow_id"] = flow_id
        payload["reason"] = "flow_not_stored"
        payload["http_status"] = 404
        payload["model_used"] = None
        payload["production_fusion_enabled"] = False
        return payload
    rows = _flow_rows(db_path, limit=1, flow_id=number)
    if not rows:
        payload = build_advisory_trace(None)
        payload["flow_id"] = number
        payload["reason"] = "flow_not_stored"
        payload["http_status"] = 404
        payload["model_used"] = None
        payload["production_fusion_enabled"] = False
        return payload
    row = rows[0]
    if not isinstance(row.get("chroma_rag_hits"), list):
        technique = _attack_technique_id(row) or ""
        hit = _corpus_technique_hit(technique) if technique else None
        row["chroma_rag_hits"] = [hit] if hit else []
    cached = read_cached_narratives(db_path).get(number, {})
    narrative = cached.get("narrative") or None
    payload = build_advisory_trace(
        row,
        narrative=narrative,
        narrative_recorded_at=cached.get("recorded_at_utc") or None,
    )
    payload["flow_id"] = number
    payload["decision"] = row.get("decision")
    payload["reason"] = "advisory_trace"
    payload["http_status"] = 200
    payload["production_fusion_enabled"] = False
    payload["burst_count"] = int(row.get("burst_count") or 1)
    payload["simhash_signature"] = str(row.get("simhash_signature") or "")
    _attach_trace_governance(row, payload, narrative=narrative, cached=cached)
    return payload


def _hunter_flow_record(scored_row: Mapping[str, Any], flow_number: int) -> dict[str, Any]:
    technique = _attack_technique_id(scored_row) or ""
    return {
        "flow_id": flow_number,
        "proto": scored_row.get("flow_protocol") or "tcp",
        "flow_protocol": scored_row.get("flow_protocol") or "tcp",
        "src_ip": scored_row.get("src_entity_id") or "",
        "src_entity_id": scored_row.get("src_entity_id") or "",
        "dst_ip": scored_row.get("dst_entity_id") or "",
        "dst_entity_id": scored_row.get("dst_entity_id") or "",
        "dst_port": scored_row.get("service_or_port") or 0,
        "service_or_port": scored_row.get("service_or_port") or 0,
        "technique_id": technique,
        "vector": scored_row.get("case_title") or technique,
        "vector_id": technique,
        "simhash_signature": scored_row.get("simhash_signature") or "",
        "rf_attack_probability": scored_row.get("rf_attack_probability"),
        "ae_loss": scored_row.get("ae_loss"),
        "dnn_attack_probability": scored_row.get("dnn_attack_probability"),
    }


def draft_live_hunter_rule(
    db_path: Path,
    *,
    flow_id: int | None = None,
    query: str = "",
    rule_format: str = "both",
    guide_id: str | None = None,
    technique_id: str | None = None,
) -> dict[str, Any]:
    """Draft a review-only Suricata/Sigma rule grounded in a stored flow when present."""
    from threatfusion.advisory.telemetry_shield import draft_detection_rule

    guide = _hunting_guide_spec(guide_id)
    flow_record: dict[str, Any] = {}
    scored_row: dict[str, Any] | None = None
    number = _positive_flow_id(flow_id) if flow_id is not None else None
    if number is not None and Path(db_path).is_file():
        rows = _flow_rows(db_path, limit=1, flow_id=number)
        if rows:
            scored_row = rows[0]
            flow_record = _hunter_flow_record(scored_row, number)
    if guide is not None and scored_row is not None:
        if not _flow_matches_hunting_guide(scored_row, guide["mitre_technique"]):
            scored_row = None
            flow_record = {}
            number = None
    requested_technique = str(technique_id or "").strip().upper()
    if not re.fullmatch(r"(?:T\d{4}(?:\.\d{3})?|INV-\d+)", requested_technique):
        requested_technique = ""
    if requested_technique:
        resolved_technique = requested_technique
    elif guide is not None:
        resolved_technique = guide["mitre_technique"]
    elif flow_record.get("technique_id"):
        resolved_technique = str(flow_record["technique_id"])
    else:
        resolved_technique = _technique_from_hunt_query(query)
    flow_record["technique_id"] = resolved_technique or str(
        flow_record.get("technique_id") or "T1046"
    )
    if guide is not None:
        flow_record["vector"] = guide["title"]
    elif requested_technique and not flow_record.get("vector"):
        flow_record["vector"] = requested_technique
    if "proto" not in flow_record:
        flow_record["proto"] = _HUNT_DEFAULT_PROTOS.get(resolved_technique, "tcp")
        flow_record["dst_port"] = _HUNT_DEFAULT_PORTS.get(resolved_technique, 80)
    drafted = draft_detection_rule(
        query=query,
        flow_record=flow_record,
        rule_format=rule_format,
    )
    summary_source = dict(scored_row or flow_record)
    summary_source.setdefault("src_entity_id", flow_record.get("src_ip") or "")
    summary_source.setdefault("dst_entity_id", flow_record.get("dst_ip") or "")
    summary_source.setdefault("flow_protocol", flow_record.get("proto") or "tcp")
    summary_source.setdefault("service_or_port", flow_record.get("dst_port") or 0)
    drafted["flow_id"] = number
    drafted["guide_id"] = guide["guide_id"] if guide else ""
    drafted["hunt_ai_summary"] = build_hunt_ai_summary(
        summary_source,
        technique_id=resolved_technique,
        matched_rows=[summary_source],
        query=query,
    )
    rules = drafted.get("rules") if isinstance(drafted.get("rules"), Mapping) else {}
    syntax_ok = _rule_syntax_verified(rules)
    replay = _readonly_rule_replay(
        Path(db_path),
        technique=str(resolved_technique or ""),
        grounding=drafted.get("grounding") if isinstance(drafted.get("grounding"), Mapping) else {},
        syntax_ok=syntax_ok,
    )
    drafted["rule_syntax_verified"] = syntax_ok
    drafted["synthetic_replay"] = replay
    drafted["http_status"] = 200
    drafted["production_fusion_enabled"] = False
    return drafted


def _rule_syntax_verified(rules: Mapping[str, Any]) -> bool:
    """True only when all four review-only drafts contain their structural blocks."""
    suricata = str(rules.get("suricata") or "")
    sigma = str(rules.get("sigma_yaml") or "")
    spl = str(rules.get("spl") or "")
    yara = str(rules.get("yara_l") or "")
    if not suricata.startswith("alert "):
        return False
    if 'msg:"' not in suricata or "sid:" not in suricata or "rev:1;" not in suricata:
        return False
    for token in (
        "title:",
        "status: experimental",
        "logsource:",
        "detection:",
        "condition:",
        "level:",
    ):
        if token not in sigma:
            return False
    if "index=threatfusion" not in spl:
        return False
    if "| stats count by src_ip, dst_ip, dst_port" not in spl:
        return False
    if "| where count >= " not in spl:
        return False
    for token in ("meta:", "events:", "match:", "outcome:", "condition:"):
        if token not in yara:
            return False
    try:
        import yaml

        parsed = yaml.safe_load(sigma)
    except (OSError, ValueError, TypeError, yaml.YAMLError):
        return False
    if not isinstance(parsed, dict) or "detection" not in parsed:
        return False
    match_at = yara.find("match:")
    outcome_at = yara.find("outcome:")
    if match_at < 0 or outcome_at <= match_at or "5m" not in yara[match_at:outcome_at]:
        return False
    return True


def _readonly_flow_rows(db_path: Path) -> list[dict[str, Any]]:
    """SELECT stored flows. This never inserts a row and never opens alerts.sqlite3."""
    path = Path(db_path)
    if not path.is_file():
        return []
    try:
        conn = _connect_readonly(path)
    except (sqlite3.Error, OSError):
        return []
    try:
        select_list = _live_flow_select_sql(
            conn,
            (
                "flow_id",
                "observed_at_utc",
                "decision",
                "case_title",
                "src_entity_id",
                "dst_entity_id",
                "service_or_port",
                "flow_protocol",
                "campaign_id",
                "ledger_state",
                "features_json",
            ),
        )
        if not select_list:
            return []
        rows = conn.execute(
            f"SELECT {select_list} FROM live_flows ORDER BY observed_at_utc ASC, flow_id ASC LIMIT 2000"
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    return [dict(row) for row in rows]


def _flow_triggers_draft(row: Mapping[str, Any], grounding: Mapping[str, Any]) -> bool:
    proto = str(row.get("flow_protocol") or row.get("proto") or "").strip().lower()
    rule_proto = str(grounding.get("proto") or "").strip().lower()
    technique = str(grounding.get("technique_id") or "").strip().upper()
    try:
        port = int(float(row.get("service_or_port") or row.get("dst_port") or 0))
    except (TypeError, ValueError):
        port = 0
    try:
        rule_port = int(float(grounding.get("dst_port") or 0))
    except (TypeError, ValueError):
        rule_port = 0
    if rule_proto:
        if technique == "T1498" and rule_proto in {"tcp", "udp"} and proto in {"tcp", "udp"}:
            pass
        elif proto != rule_proto:
            return False
    if rule_port and port != rule_port:
        return False
    return bool(rule_proto or rule_port)


def _readonly_rule_replay(
    db_path: Path,
    *,
    technique: str,
    grounding: Mapping[str, Any],
    syntax_ok: bool,
) -> dict[str, Any]:
    """Evaluate drafted predicates against stored flows without writing."""
    matched = [
        row
        for row in _readonly_flow_rows(db_path)
        if technique and _flow_matches_hunting_guide(row, technique)
    ]
    triggered = sum(1 for row in matched if _flow_triggers_draft(row, grounding))
    events = len(matched)
    if events == 0:
        status = "NO_MATCHING_TELEMETRY_TO_REPLAY"
        closed = False
    elif not syntax_ok:
        status = "SYNTAX_REJECTED"
        closed = False
    elif triggered <= 0:
        status = "UNTRIGGERED_COVERAGE_GAP"
        closed = False
    else:
        status = "VERIFIED_AGAINST_LIVE_TELEMETRY"
        closed = True
    return {
        "mode": "READ_ONLY_SQLITE_EVALUATION",
        "events_replayed": events,
        "rules_triggered": triggered,
        "coverage_gap_closed": closed,
        "verify_status": status,
    }


def _empty_forensic_scope() -> dict[str, Any]:
    return {
        "patient_zero": {
            "host_ip": "",
            "first_seen_utc": "",
            "distinct_assets_affected": 0,
        },
        "composite_multi_stage": {
            "is_composite": False,
            "tactic_count": 0,
            "techniques": [],
            "badge": "Composite Multi-Stage Chain",
        },
        "attack_story_timeline": [],
        "decomposed_cti": {
            "tactical_ttps": [],
            "operational_iocs": {"ips": [], "ports": []},
            "max_cvss_score": 0.0,
        },
    }


def _dedupe_technique_phrase(text: str) -> str:
    """Collapse a repeated technique token such as ``T1498 T1498``."""
    collapsed: list[str] = []
    for token in str(text or "").split():
        if (
            collapsed
            and collapsed[-1].upper() == token.upper()
            and _TITLE_TECHNIQUE_RE.fullmatch(token)
        ):
            continue
        collapsed.append(token)
    return " ".join(collapsed)


def _parsed_flow_blob(value: Any) -> Mapping[str, Any] | None:
    if isinstance(value, Mapping):
        return value
    if isinstance(value, str) and value.strip().startswith("{"):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return None
        if isinstance(parsed, Mapping):
            return parsed
    return None


def _nested_endpoint(payload: Mapping[str, Any], side: str) -> str:
    """Walk provenance and scenario metadata for a stored source or destination."""
    names = (
        ("src_ip", "src_entity_id", "source_ip", "attacker_ip")
        if side == "src"
        else ("dst_ip", "dst_entity_id", "dest_ip", "victim_ip", "destination_ip")
    )
    rejected = {"", "unknown", "unknown host", "unavailable", "any", "none", "null"}
    stack: list[Mapping[str, Any]] = [payload]
    seen = 0
    while stack and seen < 40:
        current = stack.pop()
        seen += 1
        for name in names:
            text = str(current.get(name) or "").strip()
            if text.lower() not in rejected:
                return text
        for value in current.values():
            nested = _parsed_flow_blob(value)
            if nested is not None and nested is not current:
                stack.append(nested)
    return ""


def _flow_endpoint(row: Mapping[str, Any], side: str) -> str:
    """Endpoint from the row, nested metadata, or a deterministic flow descriptor."""
    direct_names = ("src_entity_id", "src_ip") if side == "src" else ("dst_entity_id", "dst_ip")
    rejected = {"", "unknown", "unknown host", "unavailable", "any", "none", "null"}
    for name in direct_names:
        text = str(row.get(name) or "").strip()
        if text.lower() not in rejected:
            return text
    for key in ("features_json", "sensor_observation", "provenance", "scenario", "metadata"):
        blob = _parsed_flow_blob(row.get(key))
        if blob is None:
            continue
        found = _nested_endpoint(blob, side)
        if found:
            return found
    try:
        flow_id = int(row.get("flow_id") or 0)
    except (TypeError, ValueError):
        flow_id = 0
    proto = str(row.get("flow_protocol") or row.get("proto") or "").strip()
    service = str(row.get("service_or_port") or row.get("service") or "").strip()
    if not proto and not service:
        return f"dataset_flow#{flow_id} (unsw_dataset)"
    return f"dataset_flow#{flow_id} ({proto}/{service})"


def _technique_of_row(row: Mapping[str, Any]) -> str:
    titled = _title_technique_token(str(row.get("case_title") or ""))
    if titled:
        return titled
    mapped = _attack_technique_id(row)
    return mapped or ""


def _tactic_for_technique(technique: str) -> str:
    if technique == "INV-4":
        return "Baseline"
    for doc in CANONICAL_MITRE_AND_PLAYBOOK_CORPUS:
        if doc.technique_id == technique:
            return str(doc.tactic or "")
    return ""


def build_forensic_scope(
    rows: Sequence[Mapping[str, Any]],
    *,
    flow_id: int | None = None,
) -> dict[str, Any]:
    """Deterministic patient-zero, timeline, chain, and CTI fields for one scope."""
    scoped = [
        dict(row)
        for row in rows
        if isinstance(row, Mapping)
        and str(row.get("decision") or "Attack").strip().lower() != "benign"
    ]
    if flow_id is not None:
        chosen = next((row for row in scoped if int(row.get("flow_id") or 0) == int(flow_id)), None)
        if chosen is None:
            return _empty_forensic_scope()
        campaign = str(chosen.get("campaign_id") or "").strip()
        if campaign:
            scoped = [row for row in scoped if str(row.get("campaign_id") or "") == campaign]
        else:
            scoped = [chosen]
    if not scoped:
        return _empty_forensic_scope()
    ordered = sorted(
        scoped,
        key=lambda row: (
            str(row.get("observed_at_utc") or ""),
            int(row.get("flow_id") or 0),
        ),
    )
    first = ordered[0]
    hosts: set[str] = set()
    ips: list[str] = []
    ports: list[int] = []
    techniques: list[str] = []
    tactics: list[str] = []
    cvss_scores: list[float] = []
    for row in ordered:
        for side in ("src", "dst"):
            host = _flow_endpoint(row, side)
            if host and host not in hosts:
                hosts.add(host)
                if not host.startswith("dataset_flow#"):
                    ips.append(host)
        try:
            port = int(float(row.get("service_or_port") or 0))
        except (TypeError, ValueError):
            port = 0
        if port > 0 and port not in ports:
            ports.append(port)
        technique = _technique_of_row(row)
        if technique and technique not in techniques:
            techniques.append(technique)
            tactic = _tactic_for_technique(technique)
            if tactic and tactic not in tactics:
                tactics.append(tactic)
            for cve in _cves_for_technique(technique):
                score = _PUBLISHED_CVSS_V3.get(cve)
                if score is not None:
                    cvss_scores.append(float(score))
    timeline: list[dict[str, Any]] = []
    for index, row in enumerate(ordered[:8], start=1):
        technique = _dedupe_technique_phrase(_technique_of_row(row))
        src = _flow_endpoint(row, "src")
        dst = _flow_endpoint(row, "dst")
        if src.lower() in {"", "unknown host"}:
            src = _flow_endpoint(row, "src")
        stage = "First Seen" if index == 1 else "Later Observation"
        if index == 1:
            summary = f"{src} is the earliest stored host in this scope"
        else:
            summary = f"{src} observed toward {dst}"
        summary = _dedupe_technique_phrase(summary)
        timeline.append(
            {
                "step": index,
                "stage": stage,
                "technique": technique,
                "summary": summary,
            }
        )
    tactic_count = len(tactics)
    return {
        "patient_zero": {
            "host_ip": _flow_endpoint(first, "src"),
            "first_seen_utc": str(first.get("observed_at_utc") or ""),
            "distinct_assets_affected": len(hosts) if hosts else 1,
        },
        "composite_multi_stage": {
            "is_composite": tactic_count > 1 or len(techniques) > 1,
            "tactic_count": tactic_count,
            "techniques": techniques,
            "badge": "Composite Multi-Stage Chain",
        },
        "attack_story_timeline": timeline,
        "decomposed_cti": {
            "tactical_ttps": techniques,
            "operational_iocs": {"ips": ips, "ports": ports},
            "max_cvss_score": max(cvss_scores) if cvss_scores else 0.0,
        },
    }


def build_portable_handoff_brief(
    *,
    incident_id: str,
    forensic: Mapping[str, Any],
    funnel: Mapping[str, Any],
    ledger_status: str,
    soar_state: str,
) -> str:
    """Structured shift brief. It copies stored fields and does not execute a playbook."""
    patient = (
        forensic.get("patient_zero") if isinstance(forensic.get("patient_zero"), Mapping) else {}
    )
    host = str(patient.get("host_ip") or "unavailable")
    seen = str(patient.get("first_seen_utc") or "unavailable")
    assets = int(patient.get("distinct_assets_affected") or 0)
    return "\n".join(
        (
            f"Incident ID: {incident_id}",
            (f"Patient Zero: {host} first_seen_utc={seen} " f"distinct_assets_affected={assets}"),
            (
                "Compression Funnel: "
                f"raw={int(funnel.get('raw_telemetry_events') or 0)} "
                f"clusters={int(funnel.get('simhash_unique_clusters') or 0)} "
                f"incidents={int(funnel.get('high_confidence_incidents') or 0)} "
                f"noise_reduction_pct={funnel.get('noise_reduction_pct')} "
                f"llm_tokens_saved_pct={funnel.get('llm_tokens_saved_pct')} "
                f"replay_mode={funnel.get('replay_mode')}"
            ),
            f"Ledger Verification: {ledger_status}",
            f"SOAR state: {soar_state}",
        )
    )


def assemble_live_queue(db_path: Path, funnel: Mapping[str, Any]) -> dict[str, Any]:
    """Queue payload with the fatigue funnel and forensic scope fields."""
    flows = list_live_flows(db_path)
    rows = _readonly_flow_rows(db_path)
    scope = build_forensic_scope(rows)
    published: list[dict[str, Any]] = []
    for flow in flows:
        item = dict(flow)
        try:
            flow_number = int(flow.get("flow_id") or 0)
        except (TypeError, ValueError):
            flow_number = 0
        if flow_number > 0:
            item.update(build_forensic_scope(rows, flow_id=flow_number))
        published.append(item)
    payload: dict[str, Any] = {
        "flows": published,
        "compression_funnel": dict(funnel),
        "production_fusion_enabled": False,
    }
    payload.update(scope)
    return payload


def assemble_live_workbench(
    db_path: Path,
    workflow_path: Path,
    funnel: Mapping[str, Any],
    soar_db_path: Path | None = None,
) -> dict[str, Any]:
    """Workbench payload plus the portable shift handoff brief."""
    payload = read_n8n_workbench(workflow_path)
    rows = _readonly_flow_rows(db_path)
    if not rows:
        payload["evidence_state"] = "unavailable"
        payload["flow_count"] = 0
    scope = build_forensic_scope(rows)
    funnel_payload = dict(funnel)
    payload["compression_funnel"] = funnel_payload
    payload.update(scope)
    newest = rows[-1] if rows else None
    incident_id = f"flow {int(newest['flow_id'])}" if newest else "none"
    ledger_status = _snapshot_chain_status(soar_db_path)
    soar_state = "execution_authorized=false"
    if newest and str(newest.get("ledger_state") or "").strip():
        soar_state = str(newest.get("ledger_state"))
    payload["portable_handoff_brief"] = build_portable_handoff_brief(
        incident_id=incident_id,
        forensic=scope,
        funnel=funnel_payload,
        ledger_status=ledger_status,
        soar_state=soar_state,
    )
    payload["production_fusion_enabled"] = False
    return payload


def _sanitize_n8n_value(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            lowered = str(key).lower()
            if any(
                token in lowered
                for token in ("secret", "password", "token", "apikey", "api_key", "authorization")
            ):
                cleaned[str(key)] = "redacted"
                continue
            if key == "jsCode":
                cleaned[str(key)] = "redacted_code_block"
                continue
            cleaned[str(key)] = _sanitize_n8n_value(item)
        return cleaned
    if isinstance(value, list):
        return [_sanitize_n8n_value(item) for item in value]
    return value


def read_n8n_workflow_schema(workflow_path: Path) -> dict[str, Any]:
    """Read-only sanitized n8n workflow plus the dry-run and 3 A.M. policy blocks."""
    document: Any = {}
    if workflow_path.is_file():
        try:
            document = json.loads(workflow_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            document = {}
    if isinstance(document, list) and document:
        document = document[0]
    if not isinstance(document, dict):
        document = {}
    sanitized = _sanitize_n8n_value(document)
    if not isinstance(sanitized, dict):
        sanitized = {}
    nodes = sanitized.get("nodes") if isinstance(sanitized.get("nodes"), list) else []
    return {
        "schema_version": "n8n_workflow_schema_v1",
        "workflow": sanitized,
        "node_count": len(nodes),
        "dry_run_simulation": {
            "simulation_mode": "DRY_RUN_NON_DESTRUCTIVE",
            "est_mttr_reduction_pct": None,
            "mttr_measurement_status": N8N_DRY_RUN_MTTR_STATUS,
            "status": "READY",
        },
        "three_am_policy": {
            "headline": "AI Prepares · Tier-3 Human Decides",
            "auto_actions": [
                "MISP Enrichment",
                "ChromaDB MITRE RAG",
                "Candidate Staging",
            ],
            "human_gated_actions": [
                "Host Isolation (iptables DROP)",
                "Credential Revocation",
            ],
        },
        "execution_authorized": False,
        "production_fusion_enabled": False,
        "http_status": 200,
    }


def list_sensors(db_path: Path) -> dict[str, Any]:
    with _connect(db_path) as conn:
        rows = conn.execute("""
            SELECT sensor_id, monitored_cidr, status
            FROM registered_sensors
            ORDER BY sensor_id
            """).fetchall()
    return {
        "schema_version": "live_sensor_registry_v1",
        "evidence_state": "verified",
        "sensors": [
            {
                "sensor_id": str(row["sensor_id"]),
                "monitored_cidr": str(row["monitored_cidr"]),
                "status": str(row["status"]),
            }
            for row in rows
        ],
        "production_fusion_enabled": False,
        "http_status": 200,
    }


def register_sensor(
    db_path: Path,
    *,
    sensor_id: str,
    monitored_cidr: str,
    status: str = "enrolled",
    actor_id: str | None = None,
) -> dict[str, Any]:
    if actor_id is not None:
        refused_role = _refuse_soar_role(db_path, actor_id)
        if refused_role is not None:
            refused_role["schema_version"] = "live_sensor_registry_v1"
            return refused_role
    identifier = str(sensor_id or "").strip()
    cidr = str(monitored_cidr or "").strip()
    sensor_status = str(status or "enrolled").strip() or "enrolled"
    if _SENSOR_ID.fullmatch(identifier) is None or not _valid_network(cidr):
        return {
            "schema_version": "live_sensor_registry_v1",
            "evidence_state": "unavailable",
            "reason": "sensor_invalid",
            "production_fusion_enabled": False,
            "http_status": 400,
        }
    if len(sensor_status) > 32:
        sensor_status = sensor_status[:32]
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO registered_sensors (
                sensor_id, monitored_cidr, status, created_at_utc
            ) VALUES (?, ?, ?, ?)
            ON CONFLICT(sensor_id) DO UPDATE SET
                monitored_cidr = excluded.monitored_cidr,
                status = excluded.status
            """,
            (identifier, cidr, sensor_status, datetime.now(UTC).isoformat()),
        )
    listed = list_sensors(db_path)
    listed["reason"] = "sensor_registered"
    listed["sensor_id"] = identifier
    return listed


def _stage_funnel_counts(db_path: Path) -> dict[str, int]:
    empty = {
        "stage1_ingested_flows": 0,
        "stage2_schema_valid": 0,
        "stage3_rf_attack_alerts": 0,
        "stage4_campaigns": 0,
    }
    if not db_path.is_file():
        return empty
    with _connect(db_path) as conn:
        stage1 = int(conn.execute("SELECT COUNT(*) FROM live_flows").fetchone()[0])
        stage2 = int(
            conn.execute(
                "SELECT COUNT(*) FROM live_flows WHERE evidence_state = 'verified'"
            ).fetchone()[0]
        )
        stage3 = int(
            conn.execute("SELECT COUNT(*) FROM live_flows WHERE decision = 'Attack'").fetchone()[0]
        )
        stage4 = int(conn.execute("""
                SELECT COUNT(DISTINCT campaign_id) FROM live_flows
                WHERE campaign_id IS NOT NULL AND campaign_id != ''
                """).fetchone()[0])
    return {
        "stage1_ingested_flows": stage1,
        "stage2_schema_valid": stage2,
        "stage3_rf_attack_alerts": stage3,
        "stage4_campaigns": stage4,
    }


def _playbook_ledger_verification(soar_db_path: Path | None) -> dict[str, Any]:
    if soar_db_path is None or not Path(soar_db_path).is_file():
        return {
            "algorithm": "HMAC-SHA256",
            "verified": False,
            "reason": "ledger_not_stored",
        }
    try:
        repository = SoarPlaybookSqliteRepository(Path(soar_db_path))
        verified, message = repository.verify_audit_chain_integrity()
    except (OSError, sqlite3.Error, ValueError, TypeError) as exc:
        return {
            "algorithm": "HMAC-SHA256",
            "verified": False,
            "reason": exc.__class__.__name__,
        }
    return {
        "algorithm": "HMAC-SHA256",
        "verified": bool(verified),
        "message": str(message),
    }


def build_compliance_dossier(
    db_path: Path,
    *,
    repo_root: Path | None = None,
    soar_db_path: Path | None = None,
) -> dict[str, Any]:
    """Assemble the executive workspace, model, funnel, and ledger report."""
    root = repo_root or _console_repo_root()
    workspaces = list_workspaces(db_path)
    operators = list_operators(db_path)
    sensors = list_sensors(db_path)
    scorecard = _benchmark_scorecard(root)
    funnel = _stage_funnel_counts(db_path)
    ledger = _playbook_ledger_verification(soar_db_path)
    registry = {
        key: spec["expected_sha256"] for key, spec in FROZEN_MODEL_SUPPLY_CHAIN_REGISTRY.items()
    }
    active = workspaces.get("active_workspace_id")
    from threatfusion.operations.commercial_hardening import (
        ADVISORY_TRACE_DOSSIER_LINE,
        build_readiness,
        console_posture,
    )

    posture = console_posture()
    try:
        readiness = build_readiness(root, db_path)
    except (OSError, sqlite3.Error, TypeError, ValueError):
        readiness = {
            "status": "degraded",
            "pill": "DB UNAVAILABLE · Models 0/4 · RAG Unavailable",
            "sqlite_wal": False,
            "models_verified": "0/4",
            "chromadb_ready": False,
        }
    advisory_line = ADVISORY_TRACE_DOSSIER_LINE
    lines = [
        "# ThreatFusion Executive Compliance Dossier",
        "",
        f"Active workspace: {active}",
        "",
        "## Workspaces",
    ]
    for item in workspaces["workspaces"]:
        marker = "active" if item["active"] else "inactive"
        lines.append(
            f"- {item['workspace_id']} ({marker}): {item['display_name']}; "
            f"{item['monitored_cidr']} service {item['default_service']}"
        )
    lines.extend(["", "## RBAC roster"])
    for item in operators["operators"]:
        marker = "active" if item["active"] else "inactive"
        lines.append(
            f"- {item['actor_id']} ({marker}): {item['display_name']}; role {item['role']}"
        )
    lines.extend(["", "## Sensor registry"])
    for item in sensors["sensors"]:
        lines.append(f"- {item['sensor_id']}: {item['monitored_cidr']} status {item['status']}")
    lines.extend(
        [
            "",
            "## Three-model digests and benchmarks",
            f"- Frozen Random Forest SHA-256: {registry['random_forest']}",
            (
                "- January UNSW flows: 216,568; 4,246 RF alerts (98.039% volume reduction); "
                "precision 95.266%; recall 92.818%; FPR 0.095%"
            ),
            f"- Frozen v2 Autoencoder SHA-256: {registry['autoencoder_v2']}",
            (
                f"- Autoencoder threshold: {_AE_THRESHOLD}; "
                "+2.203 pp recall gain; production_fusion_enabled = False"
            ),
            f"- Same-split 9-class DNN SHA-256: {_DNN_MODEL_SHA256}",
            (
                f"- Held-out rows: train {scorecard.get('train_rows')} / "
                f"test {scorecard.get('test_rows')}; "
                f"nine-class attack accuracy {scorecard.get('nine_class_attack_accuracy')}"
            ),
            f"- Logistic regression SHA-256: {registry['logistic_regression']}",
            f"- Rate-log1p candidate SHA-256: {registry['rate_log1p_candidate']}",
            "",
            "## Stage 1-4 funnel",
            f"- Stage 1 ingested flows: {funnel['stage1_ingested_flows']}",
            f"- Stage 2 schema-valid flows: {funnel['stage2_schema_valid']}",
            f"- Stage 3 frozen RF Attack alerts: {funnel['stage3_rf_attack_alerts']}",
            f"- Stage 4 campaigns: {funnel['stage4_campaigns']}",
            "",
            "## Playbook ledger",
            f"- Algorithm: {ledger['algorithm']}",
            f"- Verified: {ledger['verified']}",
            f"- Detail: {ledger.get('message') or ledger.get('reason') or 'unavailable'}",
            "",
            "## Advisory Trace",
            advisory_line,
            "",
            "## Posture / Readiness",
            str(posture.get("posture_label") or ""),
            str(readiness.get("pill") or ""),
            f"- Readiness: {readiness.get('status')}",
            f"- SQLite WAL: {readiness.get('sqlite_wal')}",
            f"- Frozen models: {readiness.get('models_verified')}",
            f"- ChromaDB: {readiness.get('chromadb_ready')}",
            "",
            "TF-008, TF-009, TF-010, and TF-011 remain open.",
            "production_fusion_enabled = False. The frozen Random Forest remains the alert authority.",
        ]
    )
    return {
        "schema_version": "live_compliance_dossier_v1",
        "evidence_state": "verified",
        "production_fusion_enabled": False,
        "active_workspace_id": active,
        "workspaces": workspaces["workspaces"],
        "operators": operators["operators"],
        "sensors": sensors["sensors"],
        "model_digests": {
            "random_forest": registry["random_forest"],
            "autoencoder_v2": registry["autoencoder_v2"],
            "same_split_dnn": _DNN_MODEL_SHA256,
            "logistic_regression": registry["logistic_regression"],
            "rate_log1p_candidate": registry["rate_log1p_candidate"],
        },
        "benchmark_scorecard": scorecard,
        "funnel": funnel,
        "playbook_ledger": ledger,
        "open_gates": ["TF-008", "TF-009", "TF-010", "TF-011"],
        "advisory_trace": advisory_line,
        "posture": posture,
        "readiness": readiness,
        "dossier_markdown": "\n".join(lines) + "\n",
        "http_status": 200,
    }


def _range_vector_features(vector_id: str) -> dict[str, float] | None:
    if vector_id == "BENIGN_WEB":
        return _stored_profile(_BENIGN_WEB_CANONICAL, _BENIGN_WEB_RAW)
    if vector_id in _ATTACK_PROFILE_CANONICAL:
        return _attack_study_profile(vector_id)
    return None


def _range_probe_argv(vector_id: str) -> tuple[str, ...]:
    """Bounded packet probe. The scored profile carries the traffic shape."""
    victim = RANGE_VICTIM_ADDRESS
    if vector_id == "T1046":
        script = (
            f"for p in 22 80 443 445; do "
            f"timeout 1 sh -c 'echo >/dev/tcp/{victim}/'$p || true; "
            f"done"
        )
        return ("timeout", "4", "sh", "-c", script)
    if vector_id == "T1110":
        return (
            "timeout",
            "3",
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=2",
            f"root@{victim}",
            "exit",
        )
    if vector_id == "T1498":
        script = (
            'i=0; while [ "$i" -lt 4 ]; do '
            f"timeout 1 sh -c 'echo >/dev/tcp/{victim}/80' || true; "
            "i=$((i+1)); done"
        )
        return ("timeout", "4", "sh", "-c", script)
    return (
        "timeout",
        "3",
        "curl",
        "-fsS",
        "--max-time",
        "2",
        f"http://{victim}/",
    )


_RANGE_INSPECT_TTL_SECONDS = 5.0
_range_inspect_lock = threading.Lock()
_range_inspect_cache: tuple[float, bool] | None = None


def _range_containers_running() -> bool:
    import subprocess
    import time

    if _pytest_isolates_live_range():
        return False
    global _range_inspect_cache
    now = time.monotonic()
    with _range_inspect_lock:
        cached = _range_inspect_cache
        if cached is not None and (now - cached[0]) < _RANGE_INSPECT_TTL_SECONDS:
            return cached[1]
        running = True
        for name in (RANGE_ATTACKER_CONTAINER, RANGE_VICTIM_CONTAINER):
            try:
                result = subprocess.run(
                    ["docker", "inspect", "-f", "{{.State.Running}}", name],
                    capture_output=True,
                    text=True,
                    timeout=2,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                running = False
                break
            if result.returncode != 0 or result.stdout.strip().lower() != "true":
                running = False
                break
        _range_inspect_cache = (time.monotonic(), running)
        return running


def _start_range_vector_probe(vector_id: str) -> dict[str, Any]:
    """Start a short attacker-to-victim probe when both range containers are up."""
    base = {
        "bounded": True,
        "non_blocking": True,
        "src_ip": RANGE_CONTAINMENT_SOURCE,
        "dst_ip": RANGE_VICTIM_ADDRESS,
        "vector_id": vector_id,
    }
    if not _range_containers_running():
        base["started"] = False
        base["reason"] = "range_containers_not_running"
        return base
    import subprocess

    command = ("docker", "exec", RANGE_ATTACKER_CONTAINER, *_range_probe_argv(vector_id))
    try:
        subprocess.Popen(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except (OSError, subprocess.SubprocessError):
        base["started"] = False
        base["reason"] = "probe_not_started"
        return base
    base["started"] = True
    base["reason"] = "probe_started"
    return base


def _record_range_probe(db_path: Path, vector_id: str, probe: Mapping[str, Any]) -> None:
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO range_probe_events (
                vector_id, started, reason, detail_json, created_at_utc
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                vector_id,
                1 if probe.get("started") else 0,
                str(probe.get("reason") or ""),
                json.dumps(dict(probe), sort_keys=True),
                datetime.now(UTC).isoformat(),
            ),
        )


def _latest_reachability_probe(db_path: Path) -> dict[str, Any]:
    if not db_path.is_file():
        return {
            "status": "not_probed",
            "reachable": None,
            "src_ip": RANGE_CONTAINMENT_SOURCE,
            "dst_ip": RANGE_VICTIM_ADDRESS,
        }
    with _connect(db_path) as conn:
        row = conn.execute("""
            SELECT vector_id, started, reason, detail_json, created_at_utc
            FROM range_probe_events
            ORDER BY probe_id DESC
            LIMIT 1
            """).fetchone()
    if row is None:
        return {
            "status": "not_probed",
            "reachable": None,
            "src_ip": RANGE_CONTAINMENT_SOURCE,
            "dst_ip": RANGE_VICTIM_ADDRESS,
        }
    try:
        detail = json.loads(str(row["detail_json"]))
    except json.JSONDecodeError:
        detail = {}
    if not isinstance(detail, dict):
        detail = {}
    detail["status"] = str(row["reason"] or "not_probed")
    detail["vector_id"] = str(row["vector_id"])
    detail["observed_at_utc"] = str(row["created_at_utc"])
    detail.setdefault("reachable", None)
    return detail


def _merge_live_firewall_probe(historical: Mapping[str, Any]) -> dict[str, Any]:
    """Overlay the live local and Azure victim firewall check on the stored probe."""
    merged = dict(historical)
    try:
        live = probe_local_and_azure_firewall()
    except Exception:
        return merged
    if str(live.get("reason") or "") == "live_probe_suppressed":
        return merged
    merged["local_drop_active"] = bool(live.get("local_drop_active"))
    merged["azure_drop_active"] = bool(live.get("azure_drop_active"))
    merged["local_reachable"] = live.get("local_reachable")
    merged["azure_reachable"] = live.get("azure_reachable")
    public_ip = str(live.get("azure_victim_public_ip") or "")
    if public_ip:
        merged["azure_victim_public_ip"] = public_ip
    if live.get("badge"):
        merged["badge"] = live["badge"]
        merged["status"] = "blocked_azure_and_local"
        merged["firewall_scope"] = "azure_and_local"
    return merged


def range_telemetry(db_path: Path) -> dict[str, Any]:
    """Return the lab range topology, firewall state, and launchable profiles."""
    containment_state = "clear"
    blocked_sources: list[str] = []
    soar_receipts = 0
    if db_path.is_file():
        with _connect(db_path) as conn:
            latest = conn.execute(
                """
                SELECT containment_state FROM live_flows
                WHERE src_entity_id = ?
                ORDER BY flow_id DESC
                LIMIT 1
                """,
                (RANGE_CONTAINMENT_SOURCE,),
            ).fetchone()
            if latest is not None and latest["containment_state"]:
                containment_state = str(latest["containment_state"])
            blocked_rows = conn.execute("""
                SELECT DISTINCT src_entity_id FROM live_flows
                WHERE containment_state = 'applied'
                  AND src_entity_id IS NOT NULL
                  AND src_entity_id != ''
                """).fetchall()
            blocked_sources = [str(row["src_entity_id"]) for row in blocked_rows]
            soar_receipts = int(
                conn.execute(
                    "SELECT COUNT(*) FROM live_flows WHERE callback_recorded = 1"
                ).fetchone()[0]
            )
    return {
        "schema_version": "live_range_telemetry_v1",
        "evidence_state": "verified",
        "production_fusion_enabled": False,
        "attacker_node": {
            "ip": "172.29.0.10",
            "container": "threatfusion_range_attacker",
            "role": "Red-Team Attacker VM / Container",
        },
        "victim_node": {
            "ip": "172.29.0.20",
            "container": "threatfusion_range_victim",
            "role": "Protected Enterprise Victim Host",
        },
        "sensor_node": {
            "container": "threatfusion_range_suricata",
            "eve_log": "var/log/suricata/eve.json",
            "role": "Suricata NDR IDS/IPS Bridge",
        },
        "soar_node": {
            "container": "threatfusion_n8n_live",
            "port": 5678,
            "role": "n8n SOAR Webhook Orchestrator",
        },
        "containment_state": containment_state,
        "blocked_sources": blocked_sources,
        "reachability_probe": _merge_live_firewall_probe(_latest_reachability_probe(db_path)),
        "soar_receipts": soar_receipts,
        "attack_catalog": [dict(item) for item in _RANGE_ATTACK_CATALOG],
        "http_status": 200,
    }


def ingest_live_flow(
    db_path: Path,
    features: Mapping[str, Any],
    *,
    repo_root: Path,
    src_ip: str,
    dst_ip: str,
    source_label: str = "suricata_eve_bridge",
    case_title: str | None = None,
    vector_id: str | None = None,
) -> dict[str, Any]:
    """Score one canonical flow with the raw RF, v2 AE, and 9-class DNN and store it."""
    score = score_canonical_flow(features, repo_root=repo_root)
    if score.get("reason") != "frozen_random_forest_scored":
        refused = dict(score)
        refused["http_status"] = 503
        refused["src_ip"] = src_ip
        refused["dst_ip"] = dst_ip
        refused["source_label"] = source_label
        refused["vector_id"] = vector_id
        return refused
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    campaign_id = f"campaign_range_vector:{vector_id or 'flow'}:{stamp}"
    try:
        dst_port = int(float(features.get("dst_port", 0)))
    except (TypeError, ValueError):
        dst_port = 0
    service = str(dst_port)
    if float(features.get("protocol_udp") or 0) >= 1.0:
        protocol = "udp"
    elif float(features.get("protocol_icmp") or 0) >= 1.0:
        protocol = "icmp"
    else:
        protocol = "tcp"
    profile_kind = (
        "unsw_benchmark_replay_profile"
        if source_label == "unsw_benchmark_replay_profile"
        else f"range vector {vector_id or 'flow'}"
    )
    observation = {
        "proto": protocol,
        "src_port": 0,
        "dst_port": dst_port,
        "suricata_line": (f"{protocol} {src_ip}:0 -> {dst_ip}:{dst_port}, {profile_kind}"),
        "forest_line": (
            f"{score.get('decision')}, {_probability_text(score.get('rf_attack_probability'))}"
        ),
    }
    stored = persist_scored_flow(
        db_path,
        features,
        score,
        campaign_id=campaign_id,
        source_label=source_label,
        case_title=case_title,
        provenance={
            "entity_namespace_id": "lab:cyber-range",
            "src_entity_id": src_ip,
            "dst_entity_id": dst_ip,
            "protocol": protocol,
            "service_or_port": service,
            "clock_synchronized": True,
        },
        sensor_observation_json=json.dumps(observation, sort_keys=True),
        sensor_node="threatfusion_range_suricata",
    )
    if stored.get("reason") != "frozen_random_forest_scored":
        stored["http_status"] = 400
        stored["src_ip"] = src_ip
        stored["dst_ip"] = dst_ip
        return stored
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO live_campaigns (
                campaign_id, title, source_label, created_at_utc, member_count
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                campaign_id,
                case_title or campaign_id,
                source_label,
                datetime.now(UTC).isoformat(),
                1,
            ),
        )
    stored["schema_version"] = "live_range_vector_v1"
    stored["src_ip"] = src_ip
    stored["dst_ip"] = dst_ip
    stored["vector_id"] = vector_id
    stored["source_label"] = source_label
    stored["http_status"] = 200
    stored["production_fusion_enabled"] = False
    return stored


def launch_range_vector(
    db_path: Path,
    *,
    vector_id: str,
    src_ip: str,
    dst_ip: str,
    repo_root: Path | None = None,
    actor_id: str | None = None,
) -> dict[str, Any]:
    """Probe the lab pair when it is up, then ingest and score that vector."""
    vector = str(vector_id or "").strip()
    source = str(src_ip or "").strip()
    destination = str(dst_ip or "").strip()
    refused = {
        "schema_version": "live_range_vector_v1",
        "evidence_state": "unavailable",
        "production_fusion_enabled": False,
        "vector_id": vector,
        "src_ip": source,
        "dst_ip": destination,
    }
    effective_actor = "lab_operator" if actor_id is None else actor_id
    refused_role = _refuse_soar_role(db_path, effective_actor)
    if refused_role is not None:
        refused.update(refused_role)
        refused["schema_version"] = "live_range_vector_v1"
        return refused
    if vector not in _RANGE_VECTOR_IDS:
        refused["reason"] = "unknown_vector"
        refused["http_status"] = 400
        return refused
    if source != RANGE_CONTAINMENT_SOURCE or destination != RANGE_VICTIM_ADDRESS:
        refused["reason"] = "range_pair_required"
        refused["http_status"] = 400
        return refused
    features = _range_vector_features(vector)
    if features is None:
        refused["reason"] = "unknown_vector"
        refused["http_status"] = 400
        return refused
    root = repo_root or _console_repo_root()
    probe = _start_range_vector_probe(vector)
    _record_range_probe(db_path, vector, probe)
    title = next(item["title"] for item in _RANGE_ATTACK_CATALOG if item["vector_id"] == vector)
    scenario_label = vector if vector != "BENIGN_WEB" else None
    if scenario_label:
        title = f"{title} (scenario label {scenario_label})"
    stored = ingest_live_flow(
        db_path,
        features,
        repo_root=root,
        src_ip=source,
        dst_ip=destination,
        source_label="unsw_benchmark_replay_profile",
        case_title=title,
        vector_id=vector,
    )
    stored["range_probe"] = probe
    stored["attack_catalog_title"] = title
    stored["scenario_label"] = scenario_label
    stored["replay_profile"] = "unsw_benchmark_replay_profile"
    return stored
