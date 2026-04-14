"""Built-in transform functions for the YAML check engine.

Each transform is a pure function: (value, **args) -> result.
Transforms handle None gracefully — they never raise on missing data.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any


# ── Registry ─────────────────────────────────────────────────────────────────

_REGISTRY: dict[str, callable] = {}


def register(name: str):
    def decorator(fn):
        _REGISTRY[name] = fn
        return fn
    return decorator


def get_transform(name: str):
    if name not in _REGISTRY:
        raise ValueError(f"Unknown transform: {name!r}. Available: {sorted(_REGISTRY)}")
    return _REGISTRY[name]


def apply_transform(name: str, value: Any, args: dict | None = None) -> Any:
    fn = get_transform(name)
    return fn(value, **(args or {}))


# ── General ──────────────────────────────────────────────────────────────────

@register("length")
def t_length(value: Any, **_) -> int:
    if value is None:
        return 0
    if isinstance(value, (list, dict, str)):
        return len(value)
    return 0


@register("is_not_null")
def t_is_not_null(value: Any, **_) -> bool:
    return value is not None


@register("is_null")
def t_is_null(value: Any, **_) -> bool:
    return value is None


@register("to_bool")
def t_to_bool(value: Any, **_) -> bool:
    return bool(value)


@register("not_bool")
@register("bool_invert")
def t_not_bool(value: Any, **_) -> bool:
    return not bool(value)


@register("gt_zero")
def t_gt_zero(value: Any, **_) -> bool:
    try:
        return float(value) > 0
    except (TypeError, ValueError):
        return False


@register("any_values_true")
def t_any_values_true(value: Any, **_) -> bool:
    if isinstance(value, dict):
        return any(value.values())
    if isinstance(value, list):
        return any(value)
    return bool(value)


@register("any_verified")
def t_any_verified(value: Any, **_) -> bool:
    if not isinstance(value, list):
        return False
    return any(item.get("verified") for item in value if isinstance(item, dict))


@register("identity")
def t_identity(value: Any, **_) -> Any:
    return value


# ── Numeric / Date ───────────────────────────────────────────────────────────

@register("days_since")
def t_days_since(value: Any, **_) -> float | None:
    if not value:
        return None
    try:
        if isinstance(value, str):
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        elif isinstance(value, datetime):
            dt = value
        else:
            return None
        now = datetime.now(timezone.utc)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (now - dt).total_seconds() / 86400
    except (TypeError, ValueError):
        return None


@register("strip_v")
def t_strip_v(value: Any, **_) -> str:
    if not value:
        return ""
    return str(value).lstrip("vV")


@register("upper")
def t_upper(value: Any, **_) -> str:
    return str(value).upper() if value else ""


@register("lower")
def t_lower(value: Any, **_) -> str:
    return str(value).lower() if value else ""


# ── Vulnerability ────────────────────────────────────────────────────────────

@register("extract_cve_ids")
def t_extract_cve_ids(value: Any, **_) -> list[str]:
    if not isinstance(value, list):
        return []
    cves: set[str] = set()
    for v in value:
        if not isinstance(v, dict):
            continue
        vid = v.get("id", "")
        if vid.startswith("CVE-"):
            cves.add(vid)
        for alias in v.get("aliases", []):
            if isinstance(alias, str) and alias.startswith("CVE-"):
                cves.add(alias)
    return sorted(cves)


@register("max_cvss")
def t_max_cvss(value: Any, **_) -> float:
    if not isinstance(value, list):
        return 0.0
    max_score = 0.0
    for v in value:
        if not isinstance(v, dict):
            continue
        db = v.get("database_specific", {})
        if isinstance(db, dict):
            cvss = db.get("cvss", {})
            if isinstance(cvss, dict):
                s = cvss.get("score", 0)
                if isinstance(s, (int, float)):
                    max_score = max(max_score, float(s))
            severity_text = str(db.get("severity", "")).upper()
            severity_map = {"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 5.0, "LOW": 2.0}
            max_score = max(max_score, severity_map.get(severity_text, 0.0))
    return max_score


# ── OpenSSF Scorecard ────────────────────────────────────────────────────────

@register("scorecard_check")
def t_scorecard_check(value: Any, *, name: str = "", **_) -> int:
    if not isinstance(value, dict) or not name:
        return -1
    for chk in value.get("checks", []):
        if isinstance(chk, dict) and chk.get("name") == name:
            return int(chk.get("score", -1))
    return -1


# ── GitHub / File Analysis ───────────────────────────────────────────────────

@register("parse_github_url")
def t_parse_github_url(value: Any, **_) -> dict[str, str] | None:
    if not value or not isinstance(value, str):
        return None
    value = value.strip().rstrip("/")
    # Full URL: https://github.com/owner/repo
    pattern = r"(?:https?://)?(?:www\.)?github\.com[/:](?P<owner>[^/]+)/(?P<repo>[^/.]+?)(?:\.git)?/?$"
    m = re.search(pattern, value)
    if m:
        return {"owner": m.group("owner"), "repo": m.group("repo")}
    # Plain owner/repo (no dots — to exclude hostnames)
    if "/" in value and "." not in value:
        parts = value.split("/", 1)
        if len(parts) == 2 and parts[0] and parts[1]:
            return {"owner": parts[0], "repo": parts[1]}
    return None


@register("check_gitignore")
def t_check_gitignore(value: Any, *, pattern: str = ".env", **_) -> bool:
    if not isinstance(value, str):
        return False
    for line in value.splitlines():
        stripped = line.strip()
        if stripped in (pattern, f"{pattern}*", f"{pattern}.*", f"*{pattern}"):
            return True
    return False


@register("file_in_tree")
def t_file_in_tree(value: Any, *, pattern: str = ".env", **_) -> bool:
    if not isinstance(value, list):
        # If value is a dict with "tree" key, use that
        if isinstance(value, dict):
            value = value.get("tree", [])
        else:
            return False
    for entry in value:
        if isinstance(entry, dict):
            path = entry.get("path", "")
            if path == pattern or path.endswith(f"/{pattern}"):
                return True
    return False


@register("has_install_scripts")
def t_has_install_scripts(value: Any, **_) -> bool:
    if not isinstance(value, dict):
        return False
    return bool(value.get("postinstall") or value.get("preinstall"))


@register("classify_capabilities")
def t_classify_capabilities(value: Any, **_) -> str:
    if not isinstance(value, list):
        return "NONE"
    cap_names = set()
    for c in value:
        name = ""
        if isinstance(c, dict):
            name = c.get("capability", "")
        elif isinstance(c, str):
            name = c
        if name:
            cap_names.add(name.upper())
    dangerous = {"NETWORK", "PROCESS", "EXEC", "OPERATING_SYSTEM"}
    fs_caps = {"FILESYSTEM", "FILES"}
    if cap_names & dangerous:
        found = sorted(cap_names & (dangerous | fs_caps))
        return "+".join(found) if found else "NETWORK"
    if cap_names & fs_caps:
        return "FILESYSTEM"
    return "NONE"


@register("has_section")
def t_has_section(value: Any, *, keywords: list[str] | None = None, **_) -> bool:
    if not keywords:
        return False
    text = ""
    if isinstance(value, str):
        text = value.lower()
    elif isinstance(value, dict):
        # Collect all text-like fields from HF model response
        text = str(value.get("description", "")).lower()
        card = value.get("cardData", {}) or {}
        if isinstance(card, dict):
            tags = card.get("tags", [])
            if isinstance(tags, list):
                text += " " + " ".join(str(t).lower() for t in tags)
            # Check all string values in cardData
            for k, v in card.items():
                if isinstance(v, str):
                    text += " " + v.lower()
        # Check top-level tags
        top_tags = value.get("tags", [])
        if isinstance(top_tags, list):
            text += " " + " ".join(str(t).lower() for t in top_tags)
    for kw in keywords:
        if kw.lower() in text:
            return True
    return False


# ── Package Signing ──────────────────────────────────────────────────────────

@register("npm_is_signed")
def t_npm_is_signed(value: Any, **_) -> bool:
    if not isinstance(value, dict):
        return False
    dist_tags = value.get("dist-tags", {})
    latest = dist_tags.get("latest", "")
    versions = value.get("versions", {})
    latest_obj = versions.get(latest, {})
    dist = latest_obj.get("dist", {})
    return bool(dist.get("signatures"))


@register("pypi_is_signed")
def t_pypi_is_signed(value: Any, **_) -> bool:
    if not isinstance(value, dict):
        return False
    info = value.get("info", {})
    ver = info.get("version", "")
    releases = value.get("releases", {})
    for rel_file in releases.get(ver, []):
        if isinstance(rel_file, dict) and rel_file.get("has_sig"):
            return True
    return False


@register("npm_latest_scripts")
def t_npm_latest_scripts(value: Any, **_) -> dict:
    if not isinstance(value, dict):
        return {}
    dist_tags = value.get("dist-tags", {})
    latest = dist_tags.get("latest", "")
    versions = value.get("versions", {})
    latest_obj = versions.get(latest, {})
    return latest_obj.get("scripts", {})


@register("npm_latest_version")
def t_npm_latest_version(value: Any, **_) -> str:
    if not isinstance(value, dict):
        return ""
    return value.get("dist-tags", {}).get("latest", "")


@register("pypi_latest_version")
def t_pypi_latest_version(value: Any, **_) -> str:
    if not isinstance(value, dict):
        return ""
    return value.get("info", {}).get("version", "")


# ── HuggingFace ──────────────────────────────────────────────────────────────

@register("classify_files")
def t_classify_files(value: Any, **_) -> str:
    if not isinstance(value, list):
        return "no_weights"
    # Handle both string lists and HF sibling dicts [{"rfilename": "..."}]
    filenames = []
    for f in value:
        if isinstance(f, dict):
            filenames.append(f.get("rfilename", ""))
        else:
            filenames.append(str(f))
    has_safe = any(fn.endswith(".safetensors") for fn in filenames)
    has_pickle = any(
        fn.endswith((".bin", ".pt", ".pth", ".pkl", ".pickle")) for fn in filenames
    )
    if has_safe and not has_pickle:
        return "safetensors_only"
    if has_safe and has_pickle:
        return "safetensors_and_pickle"
    if has_pickle:
        return "pickle_only"
    return "no_weights"


_STANDARD_SECTIONS = [
    "model description", "intended uses", "training", "evaluation",
    "limitations", "bias", "ethical", "environmental", "out-of-scope",
    "how to get started", "citation", "model card authors",
]


@register("count_card_sections")
def t_count_card_sections(value: Any, **_) -> str:
    if not isinstance(value, dict):
        return "none"
    card = value.get("cardData", {}) or {}
    found = 0
    if card.get("model-index") or card.get("eval_results"):
        found += 1
    if card.get("datasets"):
        found += 1
    if card.get("license"):
        found += 1
    if card.get("co2_eq_emissions"):
        found += 1
    if card.get("base_model"):
        found += 1
    if card.get("tags"):
        found += 1
    desc = str(value.get("description", "")).lower()
    for section in _STANDARD_SECTIONS:
        if section in desc:
            found += 1
    total = len(_STANDARD_SECTIONS)
    ratio = found / total if total > 0 else 0
    if ratio >= 0.8:
        return "all"
    if ratio >= 0.5:
        return "above_50"
    if found > 0:
        return "below_50"
    return "none"


@register("extract_moderation")
def t_extract_moderation(value: Any, **_) -> bool | None:
    if not isinstance(value, dict):
        return None
    return (value.get("top_provider") or {}).get("is_moderated")


@register("extract_rate_limits")
def t_extract_rate_limits(value: Any, **_) -> bool:
    if not isinstance(value, dict):
        return False
    limits = value.get("per_request_limits")
    return limits is not None and len(limits) > 0 if isinstance(limits, dict) else bool(limits)


@register("extract_gated")
def t_extract_gated(value: Any, **_) -> str:
    if value is False or value is None:
        return "false"
    return str(value)


# ── GenAI Normalization ──────────────────────────────────────────────────────

_TRAINING_MAP = {
    "api_default": "opt_out", "opt_out": "opt_out", "opt_in": "opt_in",
    "vertex_default": "opt_out", "azure_default": "opt_out",
    "bedrock_default": "opt_out", "na_opensource": "no_choice",
    "no_choice": "no_choice", "no_training": "opt_in",
}


@register("map_training_optout")
def t_map_training_optout(value: Any, **_) -> str:
    if value is None:
        return "no_choice"
    return _TRAINING_MAP.get(str(value), str(value))


_RETENTION_MAP = {
    "none": "zero", "0": "0_days", "0d": "0_days",
}


@register("retention_bucket")
def t_retention_bucket(value: Any, **_) -> str:
    if value is None:
        return "undisclosed"
    if isinstance(value, (int, float)):
        days = int(value)
        if days == 0:
            return "0_days"
        if days <= 30:
            return "under_30d"
        if days <= 90:
            return "under_90d"
        return "undisclosed"
    s = str(value)
    return _RETENTION_MAP.get(s, s)


@register("financial_bucket")
def t_financial_bucket(value: Any, **_) -> str:
    mapping = {"public": "public_or_300m_plus", "300m_plus": "public_or_300m_plus", "100m_plus": "100m_plus"}
    return mapping.get(str(value) if value else "", "under_100m")


@register("breach_bucket")
def t_breach_bucket(value: Any, **_) -> str:
    if value is True:
        return "major"
    return "clean"


# ── Agent ecosystem detection ────────────────────────────────────────────────

@register("detect_ecosystem")
def t_detect_ecosystem(value: Any, *, owner: str = "", repo: str = "", **_) -> dict[str, str]:
    if not isinstance(value, dict):
        return {"system": "PYPI", "package": repo.lower().replace("-", "_")}
    if value.get("pyproject.toml") or value.get("requirements.txt") or value.get("Pipfile") or value.get("setup.py"):
        return {"system": "PYPI", "package": repo.lower().replace("-", "_")}
    if value.get("package.json"):
        return {"system": "NPM", "package": repo}
    if value.get("go.mod"):
        return {"system": "GO", "package": f"github.com/{owner}/{repo}"}
    if value.get("Cargo.toml"):
        return {"system": "CARGO", "package": repo}
    return {"system": "PYPI", "package": repo.lower().replace("-", "_")}


# ── String matching ──────────────────────────────────────────────────────────

@register("count_tools")
def t_count_tools(value: Any, **_) -> int:
    """Count the number of tools/capabilities declared in an MCP server."""
    if not isinstance(value, list):
        return 0
    return len(value)


@register("contains")
def t_contains(value: Any, *, substring: str = "", **_) -> bool:
    if not value or not substring:
        return False
    return substring.lower() in str(value).lower()


@register("matches_any")
def t_matches_any(value: Any, *, patterns: list[str] | None = None, **_) -> bool:
    if not value or not patterns:
        return False
    text = str(value).lower()
    return any(p.lower() in text for p in patterns)


@register("contains_pattern")
def t_contains_pattern(value: Any, *, pattern: str = "", **_) -> bool:
    if not value or not pattern:
        return False
    return bool(re.search(pattern, str(value), re.IGNORECASE))


# ── Provider compliance lookup ───────────────────────────────────────────────

_MAJOR_ORGS = {
    "openai", "anthropic", "google", "meta", "meta-llama", "mistralai",
    "microsoft", "nvidia", "amazon", "apple", "ibm", "salesforce",
    "bigscience", "eleutherai", "tiiuae", "stabilityai", "stability-ai",
    "huggingface", "allenai", "databricks", "deepseek-ai", "qwen",
    "cohere", "01-ai",
}
_KNOWN_ORGS = {
    "thebloke", "teknium", "nousresearch", "openchat", "lmsys",
    "codellama", "wizardlm", "phind", "upstage", "together",
    "mosaicml", "cerebras", "togethercomputer", "bigcode",
    "internlm", "baichuan-inc", "xai-org",
}


@register("classify_author")
def t_classify_author(value: Any, **_) -> str:
    if not value:
        return "unknown"
    author = str(value).strip().lower()
    if author in _MAJOR_ORGS:
        return "major_org"
    if author in _KNOWN_ORGS:
        return "known_org"
    return "unknown"


_OSI_LICENSES = {
    "mit", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "gpl-2.0",
    "gpl-3.0", "lgpl-2.1", "lgpl-3.0", "mpl-2.0", "isc", "unlicense",
    "artistic-2.0", "0bsd", "zlib",
}
_COMMERCIAL_LICENSES = {
    "llama2", "llama3", "llama3.1", "llama-3.2", "gemma",
    "bigscience-bloom-rail-1.0", "openrail", "openrail++",
}


@register("classify_license")
def t_classify_license(value: Any, **_) -> str:
    if not value:
        return "none"
    lic = str(value).strip().lower()
    if lic in _OSI_LICENSES or lic in _COMMERCIAL_LICENSES:
        return "osi_or_commercial"
    if lic:
        return "other_with_link"
    return "none"


@register("classify_osi")
def t_classify_osi(value: Any, **_) -> str:
    if not value:
        return "none"
    spdx = str(value).strip()
    _OSI_SPDX = {
        "MIT", "Apache-2.0", "GPL-2.0-only", "GPL-3.0-only", "BSD-2-Clause",
        "BSD-3-Clause", "ISC", "MPL-2.0", "LGPL-2.1-only", "LGPL-3.0-only",
        "AGPL-3.0-only", "Unlicense", "0BSD", "GPL-2.0", "GPL-3.0",
    }
    if spdx in _OSI_SPDX or spdx == "NOASSERTION":
        return "osi_approved" if spdx != "NOASSERTION" else "none"
    if spdx:
        return spdx
    return "none"
