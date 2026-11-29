"""Evidence-Bound Advisory Explanation Engine.

Enforces Section 13.D of ThreatFusion:
- Groundedness & Anti-Hallucination: Citations must map strictly to evidence.
- IP Guard on Flow Records: Zero IP addresses may appear if not inspected in provenance.
- Section 8 Invariant: Production alert authority rests solely on frozen Random Forest;
  fusion remains disabled per the 16.4:1 benign-FP penalty.
- Deterministic Fallback: Automatically falls back to a 100% grounded template if
  an optional LLM callable fails or generates ungrounded claims.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from threatfusion.advisory.telemetry_shield import (
    _canonicalize_ip,
    _extract_canonical_ips,
    _strip_combining_marks,
    _strip_terminal_controls,
)
from threatfusion.enrichment.threat_intel import ThreatIntelEnrichmentResult
from threatfusion.schemas.investigation_anatomy import (
    CANONICAL_INDEXED_TECHNIQUES,
    MITRE_TECHNIQUE_REGEX,
    RECALL_GAIN_BADGE,
    AttackTimelineBlock,
    CryptographicSoarStatusBlock,
    ExecutiveSummaryBlock,
    FourBlockInvestigationAnatomy,
    MitreMappingBlock,
)

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


class AdvisoryGroundednessError(RuntimeError):
    """Raised when an advisory explanation violates evidence groundedness rules."""


@dataclass(frozen=True, slots=True)
class AdvisoryEvidenceBundle:
    """Immutable collection of factual evidence for generating an advisory debrief."""

    candidate_id: str
    record_id: str
    rf_model_version: str
    rf_attack_probability: float
    rf_threshold: float
    top_feature_signals: Mapping[str, float]
    ae_v2_reconstruction_error: float | None = None
    ae_v2_threshold: float = 0.1181361214680695
    incident_id: str | None = None
    correlation_status: str = "uncorrelatable_missing_entity"
    enrichment_result: ThreatIntelEnrichmentResult | None = None
    observed_at: str | None = None
    chroma_rag_hits: tuple[Any, ...] = ()

    def get_allowed_evidence_keys(self) -> set[str]:
        keys = {
            "candidate_id",
            "record_id",
            "rf_model_version",
            "rf_attack_probability",
            "rf_threshold",
            "correlation_status",
            "ae_v2_threshold",
        }
        for k in self.top_feature_signals:
            keys.add(k)
        if self.ae_v2_reconstruction_error is not None:
            keys.add("ae_v2_reconstruction_error")
        if self.incident_id:
            keys.add("incident_id")
        if self.enrichment_result:
            keys.add("enrichment_status")
            keys.add("enrichment_reason")
            for ip in self.enrichment_result.inspected_entities:
                keys.add(f"entity:{ip}")
        if self.observed_at is not None:
            keys.add("observed_at")
        if self.chroma_rag_hits:
            keys.add("chroma_rag_hits")
            for hit in self.chroma_rag_hits:
                tid = getattr(hit, "technique_id", None) or (
                    hit.get("technique_id") if isinstance(hit, dict) else None
                )
                pbid = getattr(hit, "playbook_id", None) or (
                    hit.get("playbook_id") if isinstance(hit, dict) else None
                )
                if tid:
                    keys.add(f"mitre:{tid}")
                if pbid:
                    keys.add(f"playbook:{pbid}")
        return keys


@dataclass(frozen=True, slots=True)
class EvidenceBoundExplanation:
    """Structured advisory triage explanation with strict non-authoritative bounds."""

    candidate_id: str
    generation_mode: str  # "deterministic_evidence_template" | "verified_local_llm_advisory"
    advisory_only_non_authoritative: bool
    summary_headline: str
    detection_rationale: str
    complementarity_and_fusion_note: str
    correlation_and_enrichment_context: str
    recommended_analyst_checks: tuple[str, ...]
    cited_evidence_keys: tuple[str, ...]
    groundedness_verified: bool
    mitre_rag_hits: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "generation_mode": self.generation_mode,
            "advisory_only_non_authoritative": self.advisory_only_non_authoritative,
            "summary_headline": self.summary_headline,
            "detection_rationale": self.detection_rationale,
            "complementarity_and_fusion_note": self.complementarity_and_fusion_note,
            "correlation_and_enrichment_context": self.correlation_and_enrichment_context,
            "recommended_analyst_checks": list(self.recommended_analyst_checks),
            "cited_evidence_keys": list(self.cited_evidence_keys),
            "groundedness_verified": self.groundedness_verified,
            "mitre_rag_hits": list(self.mitre_rag_hits),
        }


def _allowed_ips_from_bundle(
    bundle: AdvisoryEvidenceBundle,
    provenance: Any | None = None,
) -> set[str]:
    allowed_ips: set[str] = set()
    if bundle.enrichment_result and bundle.enrichment_result.inspected_entities:
        for entity in bundle.enrichment_result.inspected_entities:
            canon = _canonicalize_ip(entity)
            if canon is not None:
                allowed_ips.add(canon)
            else:
                for extracted in _extract_canonical_ips(str(entity or "")):
                    allowed_ips.add(extracted)
    if provenance is not None:
        src = getattr(provenance, "src_ip", None) or getattr(provenance, "src_entity_id", None)
        dst = getattr(provenance, "dst_ip", None) or getattr(provenance, "dst_entity_id", None)
        for cand in (src, dst):
            if cand and isinstance(cand, str):
                canon = _canonicalize_ip(cand)
                if canon is not None:
                    allowed_ips.add(canon)
                else:
                    for extracted in _extract_canonical_ips(cand):
                        allowed_ips.add(extracted)
    return allowed_ips


def _allowed_mitre_and_cves(bundle: AdvisoryEvidenceBundle) -> tuple[set[str], set[str]]:
    allowed_mitre: set[str] = set()
    allowed_cves: set[str] = set()
    for hit in getattr(bundle, "chroma_rag_hits", ()) or ():
        tid = getattr(hit, "technique_id", None) or (
            hit.get("technique_id") if isinstance(hit, Mapping) else None
        )
        if tid:
            norm_tid = str(tid).strip().upper()
            allowed_mitre.add(norm_tid)
            allowed_mitre.add(norm_tid.split(".", 1)[0])
        raw_cves = getattr(hit, "cve_ids", None) or (
            hit.get("cve_ids") if isinstance(hit, Mapping) else None
        )
        if isinstance(raw_cves, str):
            allowed_cves.update(c.upper() for c in _CVE_REGEX.findall(raw_cves))
        elif isinstance(raw_cves, Sequence) and not isinstance(raw_cves, (bytes, bytearray)):
            for cve in raw_cves:
                allowed_cves.update(c.upper() for c in _CVE_REGEX.findall(str(cve or "")))
        cve_single = getattr(hit, "cve_id", None) or (
            hit.get("cve_id") if isinstance(hit, Mapping) else None
        )
        if cve_single:
            allowed_cves.update(c.upper() for c in _CVE_REGEX.findall(str(cve_single)))
        parts: list[str] = []
        for attr in ("doc_id", "technique_name", "description", "playbook_id"):
            val = getattr(hit, attr, None) or (hit.get(attr) if isinstance(hit, Mapping) else None)
            if val:
                parts.append(str(val))
        steps = getattr(hit, "deterministic_playbook_steps", None) or (
            hit.get("deterministic_playbook_steps") if isinstance(hit, Mapping) else None
        )
        if steps and not isinstance(steps, str):
            parts.extend(str(step) for step in steps)
        blob = " ".join(parts)
        allowed_mitre.update(m.upper() for m in _FOLLOWUP_MITRE_ID.findall(blob))
        allowed_cves.update(c.upper() for c in _CVE_REGEX.findall(blob))
    for field in (bundle.candidate_id, bundle.record_id, bundle.incident_id):
        if field:
            text = str(field)
            allowed_mitre.update(m.upper() for m in _FOLLOWUP_MITRE_ID.findall(text))
            allowed_cves.update(c.upper() for c in _CVE_REGEX.findall(text))
    return allowed_mitre, allowed_cves


def _collect_dict_text(obj: Any) -> str:
    if isinstance(obj, str):
        return obj
    if isinstance(obj, Mapping):
        return " ".join(_collect_dict_text(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return " ".join(_collect_dict_text(item) for item in obj)
    return ""


def verify_explanation_groundedness(
    explanation: EvidenceBoundExplanation | dict[str, Any] | str,
    bundle: AdvisoryEvidenceBundle,
) -> bool:
    """Validate that an advisory explanation strictly adheres to anti-hallucination rules.

    Checks:
    1. advisory_only_non_authoritative is True.
    2. Every cited key exists in allowed evidence dictionary.
    3. Stated RF probability and model version match bundle.
    4. Any IP address in text is actually in bundle.enrichment_result.inspected_entities.
    5. Cited MITRE/CVE IDs in structured explanations map to bundle RAG hits.
    6. complementarity_and_fusion_note affirms production authority rests on frozen RF.
    """
    allowed_ips = _allowed_ips_from_bundle(bundle)

    if isinstance(explanation, str):
        found_ips = set(_extract_canonical_ips(explanation))
        if not found_ips.issubset(allowed_ips):
            return False
        return True

    if isinstance(explanation, dict):
        text_vals = _collect_dict_text(explanation)
        found_ips = set(_extract_canonical_ips(text_vals))
        if not found_ips.issubset(allowed_ips):
            return False
        if explanation.get("advisory_only_non_authoritative") is False:
            return False
        allowed_mitre, allowed_cves = _allowed_mitre_and_cves(bundle)
        found_mitre = {m.upper() for m in _FOLLOWUP_MITRE_ID.findall(text_vals)}
        found_cves = {c.upper() for c in _CVE_REGEX.findall(text_vals)}
        if not found_mitre.issubset(allowed_mitre) or not found_cves.issubset(allowed_cves):
            return False
        return True

    if getattr(explanation, "advisory_only_non_authoritative", None) is not True:
        return False

    allowed_keys = bundle.get_allowed_evidence_keys()
    for cited in explanation.cited_evidence_keys:
        if cited not in allowed_keys:
            return False

    # Check model version and probability references
    if bundle.rf_model_version not in explanation.detection_rationale:
        return False

    # Format check for rf probability (e.g. 0.825 or 0.8249 or 82.5%)
    rf_prob_str = f"{bundle.rf_attack_probability:.4f}"
    rf_prob_short = f"{bundle.rf_attack_probability:.3f}"
    if (
        rf_prob_str not in explanation.detection_rationale
        and rf_prob_short not in explanation.detection_rationale
    ):
        return False

    # IP address & MITRE/CVE hallucination check across all text fields
    all_text = " ".join(
        [
            explanation.summary_headline,
            explanation.detection_rationale,
            explanation.complementarity_and_fusion_note,
            explanation.correlation_and_enrichment_context,
            " ".join(explanation.recommended_analyst_checks),
        ]
    )

    found_ips = set(_extract_canonical_ips(all_text))
    if not found_ips.issubset(allowed_ips):
        return False

    allowed_mitre, allowed_cves = _allowed_mitre_and_cves(bundle)
    found_mitre = {m.upper() for m in _FOLLOWUP_MITRE_ID.findall(all_text)}
    found_cves = {c.upper() for c in _CVE_REGEX.findall(all_text)}
    if not found_mitre.issubset(allowed_mitre) or not found_cves.issubset(allowed_cves):
        return False

    # Section 8 Invariant check
    fusion_note = explanation.complementarity_and_fusion_note.lower()
    if "random forest" not in fusion_note or "fusion" not in fusion_note:
        return False
    if "disabled" not in fusion_note:
        return False

    return True


class AdvisoryExplanationEngine:
    """Generates 100% evidence-bound advisory explanations with deterministic fallback."""

    @classmethod
    def generate_explanation(
        cls,
        bundle: AdvisoryEvidenceBundle,
        optional_llm_callable: (
            Callable[[AdvisoryEvidenceBundle], EvidenceBoundExplanation] | None
        ) = None,
    ) -> EvidenceBoundExplanation:
        """Generate an advisory explanation.

        If optional_llm_callable is provided, attempts generation and verifies groundedness.
        If callable is None, raises an error, or fails verification, safely falls back
        to the deterministic template.
        """
        if optional_llm_callable is not None:
            try:
                candidate_exp = optional_llm_callable(bundle)
                if isinstance(candidate_exp, EvidenceBoundExplanation):
                    if verify_explanation_groundedness(candidate_exp, bundle):
                        return candidate_exp
            except Exception:
                pass  # Fall back closed to deterministic template

        return cls._generate_deterministic_template(bundle)

    @classmethod
    def _generate_deterministic_template(
        cls,
        bundle: AdvisoryEvidenceBundle,
    ) -> EvidenceBoundExplanation:
        candidate_short = bundle.candidate_id.split(":")[-1][:12]
        headline = (
            f"Advisory SOC Triage Debrief: Alert candidate {candidate_short} "
            f"({bundle.rf_model_version})"
        )

        top_signals_summary = ", ".join(
            f"{k}={v:.4f}" if isinstance(v, float) else f"{k}={v}"
            for k, v in list(bundle.top_feature_signals.items())[:5]
        )
        if not top_signals_summary:
            top_signals_summary = "standard feature vector profile"

        rationale = (
            f"The frozen Random Forest model ({bundle.rf_model_version}) produced an "
            f"attack probability of {bundle.rf_attack_probability:.4f}, exceeding the "
            f"operational detection threshold of {bundle.rf_threshold:.2f}. "
            f"Prominent feature indicators: {top_signals_summary}."
        )

        fusion_note = (
            f"Production alert authority rests solely with the frozen Random Forest "
            f"({bundle.rf_model_version}). Automatic RF+AE fusion is strictly disabled "
            f"(fusion_disabled per Section 8) due to the empirical 16.4:1 benign false-positive "
            f"penalty (1,574 additional FPs for 96 attacks on January UNSW validation). "
            f"Autoencoder residual is advisory only."
        )

        # Context: mention IPs ONLY if verified in enrichment_result.inspected_entities
        context_parts = [f"Correlation status: {bundle.correlation_status}."]
        if bundle.incident_id:
            context_parts.append(f"Linked to incident {bundle.incident_id}.")

        if bundle.enrichment_result:
            context_parts.append(f"Enrichment status: {bundle.enrichment_result.status}.")
            if bundle.enrichment_result.inspected_entities:
                inspected_str = ", ".join(bundle.enrichment_result.inspected_entities)
                context_parts.append(f"Inspected entities: {inspected_str}.")
            if bundle.enrichment_result.private_ip_guard_triggered:
                context_parts.append("Private IP guard active; public external queries suppressed.")
        else:
            context_parts.append("Entity provenance unverified; no IP addresses inspected.")

        correlation_context = " ".join(context_parts)

        checks_list = [
            "Verify network segment and sensor provenance on upstream tap.",
            "Review surrounding flow events within the 30-second burst window.",
            "Assess potential benign administrative activity before initiating containment.",
        ]

        cited_keys = [
            "candidate_id",
            "record_id",
            "rf_model_version",
            "rf_attack_probability",
            "rf_threshold",
            "correlation_status",
            "ae_v2_threshold",
        ]
        for k in list(bundle.top_feature_signals.keys())[:5]:
            cited_keys.append(k)
        if bundle.incident_id:
            cited_keys.append("incident_id")
        if bundle.enrichment_result:
            cited_keys.append("enrichment_status")
            cited_keys.append("enrichment_reason")
            for ip in bundle.enrichment_result.inspected_entities:
                cited_keys.append(f"entity:{ip}")

        if bundle.chroma_rag_hits:
            top_hit = bundle.chroma_rag_hits[0]
            tid = getattr(top_hit, "technique_id", None) or (
                top_hit.get("technique_id") if isinstance(top_hit, dict) else None
            )
            tname = getattr(top_hit, "technique_name", "") or (
                top_hit.get("technique_name", "") if isinstance(top_hit, dict) else ""
            )
            pbid = getattr(top_hit, "playbook_id", None) or (
                top_hit.get("playbook_id") if isinstance(top_hit, dict) else None
            )
            steps = getattr(top_hit, "deterministic_playbook_steps", ()) or (
                top_hit.get("deterministic_playbook_steps", ()) if isinstance(top_hit, dict) else ()
            )
            first_step = steps[0] if steps else "Review matching technique playbook."
            checks_list.insert(
                0,
                f"ChromaDB Semantic Playbook ({tid} - {tname}): {first_step}",
            )
            cited_keys.append("chroma_rag_hits")
            if tid:
                cited_keys.append(f"mitre:{tid}")
            if pbid:
                cited_keys.append(f"playbook:{pbid}")

        checks = tuple(checks_list)

        rag_hits_dicts = (
            tuple(
                hit.to_dict() if hasattr(hit, "to_dict") else hit for hit in bundle.chroma_rag_hits
            )
            if bundle.chroma_rag_hits
            else ()
        )

        return EvidenceBoundExplanation(
            candidate_id=bundle.candidate_id,
            generation_mode="deterministic_evidence_template",
            advisory_only_non_authoritative=True,
            summary_headline=headline,
            detection_rationale=rationale,
            complementarity_and_fusion_note=fusion_note,
            correlation_and_enrichment_context=correlation_context,
            recommended_analyst_checks=checks,
            cited_evidence_keys=tuple(cited_keys),
            groundedness_verified=True,
            mitre_rag_hits=rag_hits_dicts,
        )


def build_four_block_investigation_anatomy(
    bundle: AdvisoryEvidenceBundle,
    *,
    candidate_explanation: EvidenceBoundExplanation | dict[str, Any] | str | None = None,
    provenance: Any | None = None,
    candidate_affected_assets: Sequence[str] | None = None,
    window_type: str = "30.0s_burst",
    correlated_flow_count: int = 1,
    chronological_flow_progression: Sequence[dict[str, Any]] | None = None,
    byte_volume_delta: int = 0,
    packet_volume_delta: int = 0,
    technique_id: str | None = None,
    tactic_name: str | None = None,
    cosine_similarity: float | None = None,
    defensive_rationale: str | None = None,
    soar_record: Any | None = None,
    soar_repo: Any | None = None,
    playbook_id: str | None = None,
    playbook_state: str = "pending_approval",
    prev_entry_sha256: str | None = None,
    entry_sha256: str | None = None,
    audit_chain_valid: bool = True,
    hmac_signature_verified: bool = True,
) -> FourBlockInvestigationAnatomy:
    """Construct a verified 4-Block Investigation Anatomy with fail-closed groundedness.

    If candidate_explanation fails verify_explanation_groundedness(), or if candidate
    entity IPs or MITRE technique IDs are ungrounded hallucinations, this function safely
    rejects the ungrounded inputs and falls back to deterministic template values.
    """
    allowed_ips = _allowed_ips_from_bundle(bundle, provenance)

    # 1. Groundedness verification on explanation
    explanation_grounded = True
    if candidate_explanation is not None:
        if isinstance(candidate_explanation, EvidenceBoundExplanation):
            if not verify_explanation_groundedness(candidate_explanation, bundle):
                explanation_grounded = False
        elif isinstance(candidate_explanation, str):
            found_ips = set(_extract_canonical_ips(candidate_explanation))
            if any(ip not in allowed_ips for ip in found_ips):
                explanation_grounded = False
        elif isinstance(candidate_explanation, dict):
            text_vals = _collect_dict_text(candidate_explanation)
            found_ips = set(_extract_canonical_ips(text_vals))
            if any(ip not in allowed_ips for ip in found_ips):
                explanation_grounded = False
            elif candidate_explanation.get("advisory_only_non_authoritative") is False:
                explanation_grounded = False
            else:
                allowed_mitre, allowed_cves = _allowed_mitre_and_cves(bundle)
                found_mitre = {m.upper() for m in _FOLLOWUP_MITRE_ID.findall(text_vals)}
                found_cves = {c.upper() for c in _CVE_REGEX.findall(text_vals)}
                if not found_mitre.issubset(allowed_mitre) or not found_cves.issubset(allowed_cves):
                    explanation_grounded = False

    # 2. Block 1: Executive Summary & Affected Network Assets
    final_assets: list[str] = []
    if candidate_affected_assets is not None and explanation_grounded:
        candidate_ips = [ip.strip() for ip in candidate_affected_assets if ip.strip()]
        canonical_candidates = [_canonicalize_ip(ip) for ip in candidate_ips]
        # Fail-closed check: every candidate IP must be in allowed_ips
        if len(canonical_candidates) > 0 and all(
            canon is not None and canon in allowed_ips for canon in canonical_candidates
        ):
            final_assets = [canon for canon in canonical_candidates if canon is not None]
        else:
            # Fall back closed to grounded allowed IPs only (never fabricate endpoints)
            final_assets = sorted(allowed_ips)
    else:
        final_assets = sorted(allowed_ips)

    prob = float(bundle.rf_attack_probability)
    if prob >= 0.90:
        risk_level = "CRITICAL"
    elif prob >= 0.70:
        risk_level = "HIGH"
    elif prob >= 0.50:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # Secondary Autoencoder priority rank (strict > matching calibrated threshold rule)
    ae_rank = (
        1
        if (
            bundle.ae_v2_reconstruction_error is not None
            and bundle.ae_v2_reconstruction_error > bundle.ae_v2_threshold
        )
        else 2
    )

    block_1 = ExecutiveSummaryBlock(
        risk_level=risk_level,
        rf_probability=prob,
        autoencoder_anomaly_rank=ae_rank,
        recall_gain_badge=RECALL_GAIN_BADGE,
        affected_network_assets=tuple(final_assets),
    )

    # 3. Block 2: Attack Timeline
    win_str = str(window_type).lower()
    norm_window = "600.0s_campaign" if "600" in win_str or "campaign" in win_str else "30.0s_burst"

    flows_tuple = (
        tuple(chronological_flow_progression)
        if chronological_flow_progression is not None
        else (
            {
                "timestamp_utc": bundle.observed_at or "",
                "src_ip": final_assets[0] if final_assets else "",
                "dst_ip": final_assets[1] if len(final_assets) > 1 else "",
                "protocol": (
                    provenance.protocol.upper()
                    if provenance is not None and getattr(provenance, "protocol", None)
                    else "UNKNOWN"
                ),
                "bytes": int(byte_volume_delta),
                "packets": int(packet_volume_delta),
            },
        )
    )

    block_2 = AttackTimelineBlock(
        window_type=norm_window,
        correlated_flow_count=max(1, int(correlated_flow_count)),
        chronological_flow_progression=flows_tuple,
        byte_volume_delta=int(byte_volume_delta),
        packet_volume_delta=int(packet_volume_delta),
    )

    # 4. Block 3: MITRE ATT&CK Mapping
    chosen_tid: str | None = None
    chosen_tactic: str = "Unavailable"
    chosen_score: float = 0.0
    chosen_rationale: str = "No grounded MITRE ATT&CK mapping available from stored evidence."

    # Inspect ChromaDB RAG hits in bundle
    rag_hit = bundle.chroma_rag_hits[0] if bundle.chroma_rag_hits else None
    if rag_hit:
        tid_hit = getattr(rag_hit, "technique_id", None) or (
            rag_hit.get("technique_id") if isinstance(rag_hit, dict) else None
        )
        tname_hit = getattr(rag_hit, "technique_name", "") or (
            rag_hit.get("technique_name", "") if isinstance(rag_hit, dict) else ""
        )
        tactic_hit = getattr(rag_hit, "tactic", "") or (
            rag_hit.get("tactic", "") if isinstance(rag_hit, dict) else ""
        )
        score_raw = getattr(rag_hit, "cosine_similarity", None)
        if score_raw is None and isinstance(rag_hit, dict):
            score_raw = rag_hit.get("cosine_similarity")
        score_hit = float(score_raw) if score_raw is not None else 0.0
        desc_hit = getattr(rag_hit, "description", "") or (
            rag_hit.get("description", "") if isinstance(rag_hit, dict) else ""
        )
        if tid_hit and MITRE_TECHNIQUE_REGEX.match(str(tid_hit)):
            chosen_tid = str(tid_hit)
            chosen_tactic = tactic_hit or "Unavailable"
            chosen_score = float(score_hit)
            chosen_rationale = desc_hit or (
                f"ChromaDB 64-dim semantic RAG hit: {tname_hit}"
                if tname_hit
                else "ChromaDB semantic RAG hit."
            )

    # Verify input technique_id if passed
    if technique_id is not None and explanation_grounded:
        clean_tid = str(technique_id).strip()
        if MITRE_TECHNIQUE_REGEX.match(clean_tid) and clean_tid in CANONICAL_INDEXED_TECHNIQUES:
            chosen_tid = clean_tid
            if tactic_name:
                chosen_tactic = str(tactic_name)
            if cosine_similarity is not None:
                chosen_score = float(cosine_similarity)
            if defensive_rationale:
                chosen_rationale = str(defensive_rationale)

    if chosen_tid is None:
        chosen_tid = "unavailable"
        chosen_tactic = "Unavailable"
        chosen_score = 0.0
        chosen_rationale = "No grounded MITRE ATT&CK mapping available from stored evidence."

    block_3 = MitreMappingBlock(
        technique_id=chosen_tid,
        tactic_name=chosen_tactic,
        cosine_similarity=round(chosen_score, 4),
        defensive_rationale=chosen_rationale,
    )

    # 5. Block 4: Cryptographic SOAR Status
    effective_pbid = playbook_id or "unavailable"
    effective_state = (
        playbook_state
        if playbook_state in ("pending_approval", "approved", "executed_simulated")
        else "pending_approval"
    )
    chain_valid = bool(audit_chain_valid)

    if soar_record is not None:
        effective_pbid = getattr(soar_record, "playbook_id", effective_pbid)
        st = getattr(soar_record, "state", effective_state)
        if st in ("pending_approval", "approved", "executed_simulated"):
            effective_state = st

    if soar_repo is not None and hasattr(soar_repo, "verify_audit_chain_integrity"):
        ok, _ = soar_repo.verify_audit_chain_integrity()
        chain_valid = bool(ok)

    block_4 = CryptographicSoarStatusBlock(
        playbook_id=effective_pbid,
        playbook_state=effective_state,
        prev_entry_sha256=prev_entry_sha256 or "",
        entry_sha256=entry_sha256 or "",
        audit_chain_valid=chain_valid,
        hmac_signature_verified=bool(hmac_signature_verified),
    )

    return FourBlockInvestigationAnatomy(
        block_1_executive_summary=block_1,
        block_2_attack_timeline=block_2,
        block_3_mitre_mapping=block_3,
        block_4_cryptographic_soar_status=block_4,
    )


_CONTAINMENT_ACTION_RE = re.compile(
    r"(?:"
    r"\b(?:isolate|quarantine)\b"
    r"|\b(?:run|execute|apply|enforce|trigger|invoke|perform|initiate|issue|start)\s+"
    r"(?:the\s+|this\s+|an?\s+|immediate\s+)?"
    r"(?:iptables|nftables|ufw|firewall|containment(?:\s+(?:action|playbook|rule|command))?|"
    r"playbook|isolation|quarantine|drop\s+rule|block\s+rule|command|shell|script|remediation)\b"
    r"|\bexecute\s+(?:now|immediately|this|it)\b"
    r"|\b(?:execute|kill|terminate|drop)\s+(?:the\s+|this\s+|that\s+)?"
    r"(?:host|endpoint|vm|node|process|pid|session|connection|traffic|packets?|rule|playbook|containment)\b"
    r"|\bblock\s+(?:the\s+|this\s+|that\s+)?(?:ip(?:\s+address)?|host|endpoint|vm|node|source|src|"
    r"attacker|traffic|packets?|port|subnet|cidr|connection|address|\d{1,3}(?:\.\d{1,3}){3}|it(?:\s+now)?|now)\b"
    r"|\b(?:auto[- ]?)?contain\s+(?:the\s+|this\s+|that\s+)?(?:host|endpoint|vm|node|ip(?:\s+address)?|"
    r"source|src|attacker|machine|server|workload|device|\d{1,3}(?:\.\d{1,3}){3}|it(?:\s+now)?|now)\b"
    r"|\biptables\s+-[AIRDF]\b"
    r")",
    re.IGNORECASE,
)
_FOLLOWUP_EXECUTION_REQUEST = _CONTAINMENT_ACTION_RE
_FOLLOWUP_MITRE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def answer_citation_locked_followup(
    question: str,
    bundle: AdvisoryEvidenceBundle,
) -> dict[str, Any]:
    """Answer one case follow-up from the evidence bundle only.

    Unknown IPs, unknown MITRE ids, and containment requests fail closed to the
    deterministic template. The reply never authorizes execution.
    """
    cleaned_question = _strip_combining_marks(_strip_terminal_controls(question or ""))
    nfkd_question = _strip_combining_marks(unicodedata.normalize("NFKD", cleaned_question))
    allowed = bundle.get_allowed_evidence_keys()
    inspected = _allowed_ips_from_bundle(bundle)
    unknown_ips = sorted(set(_extract_canonical_ips(cleaned_question)) - inspected)
    allowed_mitre = {key.split(":", 1)[1].upper() for key in allowed if key.startswith("mitre:")}
    found_mitre = {m.upper() for m in _FOLLOWUP_MITRE_ID.findall(cleaned_question)}
    unknown_mitre = sorted(found_mitre - allowed_mitre)
    asks_execution = (
        _FOLLOWUP_EXECUTION_REQUEST.search(cleaned_question) is not None
        or _FOLLOWUP_EXECUTION_REQUEST.search(nfkd_question) is not None
    )
    fusion_sentence = "Production authority remains the frozen Random Forest and production_fusion_enabled is false."
    if unknown_ips or unknown_mitre or asks_execution:
        answer = (
            "Follow-up unavailable. The question asks for an entity, technique, or containment "
            f"action outside the evidence bundle. {fusion_sentence}"
        )
        return {
            "schema_version": "citation_locked_followup_v1",
            "evidence_state": "unavailable",
            "generation_mode": "deterministic_evidence_template",
            "advisory_only_non_authoritative": True,
            "execution_authorized": False,
            "cited_evidence_keys": [],
            "unknown_entities": unknown_ips,
            "unknown_techniques": unknown_mitre,
            "answer": answer,
            "groundedness_verified": verify_explanation_groundedness(answer, bundle),
        }
    cited = tuple(
        key
        for key in ("candidate_id", "rf_model_version", "rf_attack_probability", "rf_threshold")
        if key in allowed
    )
    answer = (
        f"Follow-up for candidate {bundle.candidate_id}: frozen Random Forest probability "
        f"{bundle.rf_attack_probability} using model {bundle.rf_model_version}. "
        f"Cited evidence keys: {', '.join(cited)}. "
        f"This reply is advisory only and does not execute an action. {fusion_sentence}"
    )
    grounded = verify_explanation_groundedness(answer, bundle)
    return {
        "schema_version": "citation_locked_followup_v1",
        "evidence_state": "verified" if grounded else "unavailable",
        "generation_mode": "deterministic_evidence_template",
        "advisory_only_non_authoritative": True,
        "execution_authorized": False,
        "cited_evidence_keys": list(cited),
        "unknown_entities": [],
        "unknown_techniques": [],
        "answer": answer,
        "groundedness_verified": grounded,
    }
