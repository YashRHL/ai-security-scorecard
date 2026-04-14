"""Template resolution for YAML check definitions.

Resolves {{expressions}} against a context dict of source results.

Supports:
  - Dot-path access:    {{registry.repository.url}}
  - Array indexing:     {{registry.packages[0].transport.type}}
  - Truthiness checks:  {{context.repo_url}}  (used in `when:`)
  - Simple transforms:  {{osv.vulns | length}}  (pipe to named transform)
"""

from __future__ import annotations

import re
from typing import Any

_TEMPLATE_RE = re.compile(r"\{\{(.+?)\}\}")
_ARRAY_INDEX_RE = re.compile(r"(\w+)\[(\d+)\]")


def resolve_path(data: Any, path: str) -> Any:
    """Navigate a dot-separated path with optional array indexing.

    resolve_path({"a": {"b": 1}}, "a.b") → 1
    resolve_path({"a": [{"b": 1}]}, "a[0].b") → 1
    resolve_path(None, "a.b") → None
    """
    if data is None:
        return None
    if not path or path == "_raw":
        return data

    parts = _split_path(path)
    current = data
    for part in parts:
        if current is None:
            return None
        if isinstance(part, int):
            if isinstance(current, list) and 0 <= part < len(current):
                current = current[part]
            else:
                return None
        elif isinstance(current, dict):
            current = current.get(part)
        else:
            current = getattr(current, part, None)
    return current


def _split_path(path: str) -> list[str | int]:
    """Split 'a.b[0].c' into ['a', 'b', 0, 'c']."""
    result: list[str | int] = []
    for segment in path.split("."):
        m = _ARRAY_INDEX_RE.match(segment)
        if m:
            result.append(m.group(1))
            result.append(int(m.group(2)))
        else:
            result.append(segment)
    return result


def resolve_template(template: str, context: dict[str, Any]) -> Any:
    """Resolve a template string against the context.

    If the entire string is a single {{expr}}, return the raw value (not stringified).
    If the string mixes text and templates, return a string.
    """
    if not isinstance(template, str):
        return template

    # Check if the entire string is one template expression
    stripped = template.strip()
    if stripped.startswith("{{") and stripped.endswith("}}"):
        inner = stripped[2:-2].strip()
        # Check for pipe transform: "osv.vulns | length"
        if " | " in inner:
            parts = inner.split(" | ", 1)
            path = parts[0].strip()
            rest = parts[1].strip()
            value = _resolve_expression(path, context)
            # rest could be "length > 0" (comparison) or just "length" (transform)
            return _apply_pipe(value, rest, context)
        return _resolve_expression(inner, context)

    # Mixed template — string interpolation
    def replacer(match: re.Match) -> str:
        expr = match.group(1).strip()
        val = _resolve_expression(expr, context)
        return str(val) if val is not None else ""

    return _TEMPLATE_RE.sub(replacer, template)


def _resolve_expression(expr: str, context: dict[str, Any]) -> Any:
    """Resolve a single expression like 'registry.repository.url' or 'context.ecosystem == NPM'."""
    # Handle comparison expressions
    for op in ("==", "!=", ">=", "<=", ">", "<"):
        if f" {op} " in expr:
            left, right = expr.split(f" {op} ", 1)
            left_val = _resolve_expression(left.strip(), context)
            right_val = _parse_literal(right.strip())
            return _compare(left_val, right_val, op)

    # Handle boolean operators
    if " and " in expr:
        parts = expr.split(" and ")
        return all(_resolve_expression(p.strip(), context) for p in parts)
    if " or " in expr:
        parts = expr.split(" or ")
        return any(_resolve_expression(p.strip(), context) for p in parts)

    # Simple dot-path resolution
    # First segment is the source name, rest is path within the source
    if "." in expr:
        first_dot = expr.index(".")
        source = expr[:first_dot]
        path = expr[first_dot + 1:]
        source_data = context.get(source)
        return resolve_path(source_data, path)

    # Just a source name
    return context.get(expr)


def _parse_literal(s: str) -> Any:
    """Parse a literal value from an expression."""
    s = s.strip().strip("'\"")
    if s in ("true", "True"):
        return True
    if s in ("false", "False"):
        return False
    if s in ("null", "None", "none"):
        return None
    try:
        if "." in s:
            return float(s)
        return int(s)
    except ValueError:
        return s


def _compare(left: Any, right: Any, op: str) -> bool:
    try:
        if op == "==":
            return left == right
        if op == "!=":
            return left != right
        # Numeric comparisons
        l, r = float(left), float(right)
        if op == ">=":
            return l >= r
        if op == "<=":
            return l <= r
        if op == ">":
            return l > r
        if op == "<":
            return l < r
    except (TypeError, ValueError):
        if op == "==":
            return str(left) == str(right)
        if op == "!=":
            return str(left) != str(right)
    return False


def _apply_pipe(value: Any, pipe_expr: str, context: dict[str, Any]) -> Any:
    """Apply a pipe expression: 'length', 'length > 0', etc."""
    # Check if there's a comparison after the transform
    for op in (">=", "<=", "!=", "==", ">", "<"):
        if f" {op} " in pipe_expr:
            transform_name, rhs = pipe_expr.split(f" {op} ", 1)
            from scorecard.engine.transforms import apply_transform
            transformed = apply_transform(transform_name.strip(), value)
            return _compare(transformed, _parse_literal(rhs.strip()), op)

    # Just a transform
    from scorecard.engine.transforms import apply_transform
    return apply_transform(pipe_expr.strip(), value)


def evaluate_when(when_str: str, context: dict[str, Any]) -> bool:
    """Evaluate a `when:` condition. Returns True if the source should execute."""
    if not when_str:
        return True
    result = resolve_template(when_str, context)
    return bool(result)


def evaluate_condition(condition: str, value: Any) -> bool:
    """Evaluate a scoring condition like 'value == 0' or 'value >= 7' against a value."""
    condition = condition.strip()

    if condition in ("default", "True", "true"):
        return True

    # Strip leading "value " if present
    normalized = condition
    if normalized.startswith("value "):
        normalized = normalized[6:].strip()
    elif normalized.startswith("value"):
        normalized = normalized[5:].strip()

    # Handle compound with 'and', 'or', 'in'
    if " and " in condition or " or " in condition or " in " in condition:
        try:
            return bool(eval(condition, {"__builtins__": {}}, {
                "value": value,
                "count": value if isinstance(value, (int, float)) else 0,
                "max_severity": value if isinstance(value, str) else "",
                "days_since": value if isinstance(value, (int, float)) else 9999,
            }))
        except Exception:
            return False

    # Boolean
    if normalized in ("== true", "== True"):
        return bool(value) is True
    if normalized in ("== false", "== False"):
        return bool(value) is False

    # Comparison operators
    for op in (">=", "<=", "!=", "==", ">", "<"):
        if normalized.startswith(op):
            rhs = normalized[len(op):].strip().strip("'\"")
            try:
                rhs_num = float(rhs)
                lhs_num = float(value)
            except (TypeError, ValueError):
                if op == "==":
                    return str(value) == rhs
                if op == "!=":
                    return str(value) != rhs
                return False

            if op == ">=":
                return lhs_num >= rhs_num
            if op == "<=":
                return lhs_num <= rhs_num
            if op == ">":
                return lhs_num > rhs_num
            if op == "<":
                return lhs_num < rhs_num
            if op == "!=":
                return lhs_num != rhs_num
            if op == "==":
                return lhs_num == rhs_num

    return False
