"""YAML-driven check engine — the core of pipeline v2.

Reads a check definition YAML, executes the source DAG, evaluates
checks, and produces a ScorecardReport. No per-asset-class Python.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
import httpx

from scorecard.engine.connector_registry import create_connector
from scorecard.engine.template import (
    evaluate_condition,
    evaluate_when,
    resolve_path,
    resolve_template,
)
from scorecard.engine.transforms import apply_transform
from scorecard.models.asset import AssetType
from scorecard.models.evidence import Evidence
from scorecard.models.report import ScorecardReport
from scorecard.models.score import (
    CompositeScore,
    Grade,
    ParameterScore,
    PillarScore,
    ReasonCode,
)
from scorecard.utils.http_client import create_client

logger = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_CHECKS_DIR = _PROJECT_ROOT / "checks"

# Evidence quality config defaults
_DEFAULT_CONFIDENCE = {1: 1.0, 2: 0.9, 3: 0.7}
_SUPPRESSION_THRESHOLD = 0.40


# ── YAML Loading ─────────────────────────────────────────────────────────────

@lru_cache(maxsize=8)
def _load_yaml(path: Path) -> dict:
    with open(path) as f:
        return yaml.safe_load(f) or {}


def load_check_config(asset_type: str) -> dict:
    path = _CHECKS_DIR / f"{asset_type}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"Check config not found: {path}")
    return _load_yaml(path)


def load_evidence_config() -> dict[int, float]:
    path = _PROJECT_ROOT / "config" / "evidence.yaml"
    if path.exists():
        raw = _load_yaml(path)
        tiers = raw.get("confidence_tiers", {})
        return {int(k): float(v) for k, v in tiers.items()}
    return dict(_DEFAULT_CONFIDENCE)


# ── Source DAG Execution ─────────────────────────────────────────────────────

def _build_dag(sources: dict[str, dict]) -> list[list[str]]:
    """Topological sort of sources into execution waves."""
    deps: dict[str, set[str]] = {}
    for name, src in sources.items():
        deps[name] = set(src.get("depends_on", []))

    waves: list[list[str]] = []
    resolved: set[str] = set()

    while deps:
        # Find all sources whose dependencies are resolved
        wave = [name for name, d in deps.items() if d <= resolved]
        if not wave:
            # Remaining sources have unresolvable deps — execute them anyway
            wave = list(deps.keys())
            logger.warning("Unresolvable source dependencies: %s", wave)
        waves.append(wave)
        resolved.update(wave)
        for name in wave:
            del deps[name]

    return waves


async def _execute_source(
    name: str,
    src_def: dict,
    context: dict[str, Any],
    connectors: dict[str, Any],
    client: httpx.AsyncClient,
) -> tuple[str, Any]:
    """Execute a single source and return (name, result)."""

    # Check `when` condition
    when = src_def.get("when")
    if when and not evaluate_when(when, context):
        logger.debug("Source %s skipped (when=%s)", name, when)
        return name, None

    try:
        # Derived source (no API call)
        if "derive" in src_def:
            result = {}
            for key, expr in src_def["derive"].items():
                if key.startswith("_"):
                    continue
                result[key] = resolve_template(expr, context)
            # Apply source-level transform if present
            if "transform" in src_def:
                raw = resolve_template(list(src_def["derive"].values())[0], context)
                result = apply_transform(
                    src_def["transform"], raw,
                    src_def.get("transform_args"),
                )
            return name, result

        # Connector-based source
        connector_name = src_def.get("connector")
        method_name = src_def.get("method")
        if not connector_name or not method_name:
            logger.warning("Source %s missing connector/method", name)
            return name, None

        # Get or create connector instance
        if connector_name not in connectors:
            connectors[connector_name] = create_connector(connector_name, client)
        connector = connectors[connector_name]

        # Resolve args
        raw_args = src_def.get("args", {})
        resolved_args = {}
        for k, v in raw_args.items():
            resolved_args[k] = resolve_template(v, context) if isinstance(v, str) else v

        # Call the method
        method = getattr(connector, method_name)
        result = await method(**resolved_args)
        return name, result

    except Exception:
        if src_def.get("optional", True):
            logger.debug("Optional source %s failed", name, exc_info=True)
            return name, None
        logger.exception("Required source %s failed", name)
        return name, None


async def execute_sources(
    sources: dict[str, dict],
    identifier: str,
    client: httpx.AsyncClient,
) -> dict[str, Any]:
    """Execute all sources in DAG order, return results dict."""
    context: dict[str, Any] = {"identifier": identifier}
    connectors: dict[str, Any] = {}
    waves = _build_dag(sources)

    for wave in waves:
        coros = []
        for name in wave:
            src_def = sources[name]
            coros.append(_execute_source(name, src_def, context, connectors, client))

        results = await asyncio.gather(*coros)
        for src_name, result in results:
            context[src_name] = result

    return context


# ── Check Value Extraction ───────────────────────────────────────────────────

def _extract_value(check: dict, context: dict[str, Any]) -> tuple[Any, int]:
    """Extract the check value from source results. Returns (value, confidence_tier)."""
    value_def = check.get("value", {})

    # Simple extraction: from + path + optional transform
    if "from" in value_def:
        return _extract_simple(value_def, context)

    # Combine: multiple sources → derive
    if "combine" in value_def:
        return _extract_combine(value_def, context)

    # Fallback chain
    if "fallback" in value_def:
        return _extract_fallback(value_def, context)

    return None, 3


def _extract_simple(vdef: dict, context: dict[str, Any]) -> tuple[Any, int]:
    source = context.get(vdef["from"])
    path = vdef.get("path", "")
    tier = vdef.get("confidence_tier", 1)

    value = resolve_path(source, path) if path else source

    if "transform" in vdef:
        value = apply_transform(vdef["transform"], value, vdef.get("transform_args"))

    return value, tier


def _extract_combine(vdef: dict, context: dict[str, Any]) -> tuple[Any, int]:
    tier = vdef.get("confidence_tier", 2)
    local_vars: dict[str, Any] = {}

    for var_name, var_def in vdef["combine"].items():
        source = context.get(var_def.get("from", ""))
        path = var_def.get("path", "")
        val = resolve_path(source, path) if path else source
        if "transform" in var_def:
            val = apply_transform(var_def["transform"], val, var_def.get("transform_args"))
        local_vars[var_name] = val

    # Evaluate derive conditions
    for rule in vdef.get("derive", []):
        if "default" in rule:
            return rule["default"], tier
        when = rule.get("when", "")
        if _eval_derive_condition(when, local_vars):
            result = rule.get("result")
            # Resolve template references in result
            if isinstance(result, str) and "{{" in result:
                result = resolve_template(result, {**context, **local_vars})
            return result, tier

    return None, tier


def _extract_fallback(vdef: dict, context: dict[str, Any]) -> tuple[Any, int]:
    for option in vdef["fallback"]:
        when = option.get("when")
        if when and not evaluate_when(when, context):
            continue
        source = context.get(option.get("from", ""))
        path = option.get("path", "")
        val = resolve_path(source, path) if path else source
        if val is not None:
            tier = option.get("confidence_tier", 2)
            if "transform" in vdef:
                val = apply_transform(vdef["transform"], val, vdef.get("transform_args"))
            return val, tier
    return None, 3


def _eval_derive_condition(condition: str, local_vars: dict[str, Any]) -> bool:
    """Evaluate a derive condition like 'npm_signed and has_slsa'."""
    if not condition:
        return False
    try:
        return bool(eval(condition, {"__builtins__": {}}, local_vars))
    except Exception:
        return False


# ── Scoring ──────────────────────────────────────────────────────────────────

def _score_check(check: dict, value: Any) -> float:
    """Apply scoring rules to produce a raw score."""
    scoring = check.get("scoring", {})
    max_points = scoring.get("max_points", 0)
    evaluator = scoring.get("evaluator", "threshold")

    if evaluator == "proportional":
        formula = scoring.get("formula", "0")
        try:
            numeric_value = float(value) if value is not None else 0.0
            result = float(eval(formula, {"__builtins__": {}}, {
                "value": numeric_value, "max_points": max_points,
            }))
            return max(0.0, min(result, max_points))
        except Exception:
            return 0.0

    # Threshold evaluation
    rules = scoring.get("rules", [])
    for rule in rules:
        if "default" in rule:
            return min(float(rule["default"]), max_points)
        when = rule.get("when", "")
        if evaluate_condition(when, value):
            return min(float(rule.get("score", 0)), max_points)

    return 0.0


def _check_auto_fail(check: dict, value: Any, context: dict[str, Any]) -> str | None:
    """Return auto-fail reason if triggered, else None."""
    af = check.get("auto_fail")
    if not af:
        return None
    when = af.get("when", "")
    if evaluate_condition(when, value):
        # Check extra_condition if present
        extra = af.get("extra_condition")
        if extra:
            if not evaluate_when(extra, context):
                return None
        return af.get("reason", "Auto-fail triggered")
    return None


# ── Report Assembly ──────────────────────────────────────────────────────────

def _adjust_score(raw: float, tier: int, confidence_map: dict[int, float]) -> float:
    multiplier = confidence_map.get(tier, 0.5)
    return raw * multiplier


def assemble_report(
    asset_type: AssetType,
    identifier: str,
    config: dict,
    context: dict[str, Any],
) -> ScorecardReport:
    """Build the full report from config and collected evidence."""
    confidence_map = load_evidence_config()
    pillars_def = config.get("pillars", {})
    checks = config.get("checks", [])

    # Group checks by pillar
    pillar_checks: dict[str, list[dict]] = {pid: [] for pid in pillars_def}
    for check in checks:
        if not check.get("enabled", True):
            continue
        pid = check.get("pillar", "")
        if pid in pillar_checks:
            pillar_checks[pid].append(check)

    # Score each check
    all_param_scores: dict[str, ParameterScore] = {}
    auto_fail_reasons: list[str] = []
    pillar_scores: list[PillarScore] = []

    for pillar_id, pillar_def in pillars_def.items():
        param_scores: list[ParameterScore] = []

        for check in pillar_checks.get(pillar_id, []):
            check_id = check["id"]
            value, tier = _extract_value(check, context)
            has_evidence = value is not None
            raw_score = _score_check(check, value) if has_evidence else 0.0
            adjusted = _adjust_score(raw_score, tier, confidence_map) if has_evidence else 0.0
            max_pts = check.get("scoring", {}).get("max_points", 0)

            ps = ParameterScore(
                parameter_id=check_id,
                name=check["name"],
                raw_score=raw_score,
                max_points=max_pts,
                adjusted_score=adjusted,
                source_confidence=confidence_map.get(tier, 0.5),
                evidence_freshness=1.0,
                has_evidence=has_evidence,
                reason=f"value={value}" if has_evidence else "Evidence of existence not found",
            )
            param_scores.append(ps)
            all_param_scores[check_id] = ps

            # Auto-fail
            af_reason = _check_auto_fail(check, value, context)
            if af_reason:
                auto_fail_reasons.append(af_reason)

        raw_total = sum(ps.adjusted_score for ps in param_scores)
        max_total = sum(ps.max_points for ps in param_scores)
        pct = (raw_total / max_total * 100) if max_total > 0 else 0.0

        pillar_scores.append(PillarScore(
            pillar_id=pillar_id,
            display_name=pillar_def.get("display_name", pillar_id),
            weight=pillar_def.get("weight", 0),
            raw_total=raw_total,
            max_total=max_total,
            percentage=pct,
            parameter_scores=param_scores,
        ))

    # Composite score
    total_weight = sum(ps.weight for ps in pillar_scores)
    composite_value = 0.0
    if total_weight > 0:
        composite_value = sum(ps.percentage * ps.weight for ps in pillar_scores) / total_weight
    composite_value = max(0.0, min(composite_value, 100.0))
    grade = Grade.from_score(composite_value)
    # Convert to /10 scale for display
    score_out_of_10 = round(composite_value / 10, 1)

    # Evidence coverage
    with_evidence = 0.0
    total_weighted = 0.0
    for psc in pillar_scores:
        for param in psc.parameter_scores:
            w_cap = param.max_points * psc.weight
            total_weighted += w_cap
            if param.has_evidence:
                with_evidence += w_cap
    coverage = (with_evidence / total_weighted * 100) if total_weighted > 0 else 0.0
    suppressed = (100 - coverage) > (_SUPPRESSION_THRESHOLD * 100)

    # Reason codes
    all_params = [(psc.pillar_id, p) for psc in pillar_scores for p in psc.parameter_scores]
    top_positive = sorted(all_params, key=lambda x: x[1].adjusted_score, reverse=True)
    top_negative = sorted(all_params, key=lambda x: x[1].max_points - x[1].adjusted_score, reverse=True)

    pos_codes = [
        ReasonCode(
            parameter_id=p.parameter_id, parameter_name=p.name, pillar=pid,
            impact="positive", points_delta=p.adjusted_score,
            explanation=f"Scored {p.adjusted_score:.1f} of {p.max_points:.1f}",
        )
        for pid, p in top_positive[:5] if p.adjusted_score > 0
    ]
    neg_codes = [
        ReasonCode(
            parameter_id=p.parameter_id, parameter_name=p.name, pillar=pid,
            impact="negative", points_delta=p.max_points - p.adjusted_score,
            explanation=f"Missing {p.max_points - p.adjusted_score:.1f} of {p.max_points:.1f} pts",
        )
        for pid, p in top_negative[:5] if (p.max_points - p.adjusted_score) > 0
    ]

    # Apply overrides
    if auto_fail_reasons:
        grade = Grade.F
    if suppressed:
        grade = Grade.INSUFFICIENT

    composite = CompositeScore(
        score=score_out_of_10,
        grade=grade,
        suppressed=suppressed,
        auto_fail=bool(auto_fail_reasons),
        auto_fail_reasons=auto_fail_reasons,
        evidence_coverage=round(coverage, 2),
        pillar_scores=pillar_scores,
        top_positive=pos_codes,
        top_negative=neg_codes,
    )

    return ScorecardReport(
        report_id=str(uuid.uuid4()),
        asset_type=asset_type,
        identifier=identifier,
        display_name=identifier,
        composite=composite,
        config_version=config.get("version", "2.0"),
    )


# ── Public API ───────────────────────────────────────────────────────────────

async def run_scorecard(asset_type: AssetType, identifier: str) -> ScorecardReport:
    """Run the full YAML-driven scoring pipeline."""
    config = load_check_config(asset_type.value)
    sources = config.get("sources", {})

    async with create_client() as client:
        context = await execute_sources(sources, identifier, client)

    return assemble_report(asset_type, identifier, config, context)
