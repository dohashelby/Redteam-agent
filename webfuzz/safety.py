from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import parse_qsl, urlparse

from .request_template import HttpRequestTemplate, ParamTarget, discover_param_targets
from .scope import ScopeConfig


STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH"}
HIGH_RISK_METHODS = {"DELETE"}


@dataclass(frozen=True)
class RequestRisk:
    level: str
    reasons: list[str]
    warnings: list[str]
    state_changing: bool = False

    @property
    def is_dangerous(self) -> bool:
        return self.level == "dangerous"


def assess_request(template: HttpRequestTemplate, selected_targets: list[ParamTarget], scope: ScopeConfig) -> RequestRisk:
    reasons: list[str] = []
    warnings: list[str] = []
    method = template.method.upper()
    state_changing = method in STATE_CHANGING_METHODS
    parsed = urlparse(template.url)
    haystacks = [
        ("path", parsed.path),
        ("query", parsed.query),
        ("body", template.body),
    ]

    if method in HIGH_RISK_METHODS:
        reasons.append(f"high-risk HTTP method: {method}")
    elif state_changing:
        warnings.append(f"state-changing HTTP method: {method}")

    for keyword in scope.deny_path_keywords:
        if keyword and keyword.lower() in parsed.path.lower():
            reasons.append(f"path matches denied keyword: {keyword}")

    for label, value in haystacks:
        matched = _matching_keywords(value, scope.dangerous_keywords)
        if matched:
            reasons.append(f"{label} contains risky keyword(s): {', '.join(matched[:5])}")

    names = [target.name for target in selected_targets] or [target.name for target in discover_param_targets(template)]
    for name in names:
        matched = _matching_keywords(name, scope.dangerous_keywords)
        if matched:
            reasons.append(f"selected parameter {name!r} looks state-changing: {', '.join(matched[:5])}")

    if _has_csrf_token(template):
        warnings.append("request contains CSRF-like token; make sure the replayed request is intended")

    level = "dangerous" if reasons else "warning" if warnings else "safe"
    return RequestRisk(level=level, reasons=_dedupe(reasons), warnings=_dedupe(warnings), state_changing=state_changing)


def format_risk(risk: RequestRisk) -> list[str]:
    lines = [f"Risk level: {risk.level}"]
    for reason in risk.reasons:
        lines.append(f"- BLOCK: {reason}")
    for warning in risk.warnings:
        lines.append(f"- WARN: {warning}")
    if risk.state_changing:
        lines.append("- NOTE: fuzzing this request requires --allow-state-changing")
    return lines


def _matching_keywords(value: str, keywords: list[str]) -> list[str]:
    value_lower = value.lower()
    return [keyword for keyword in keywords if keyword and keyword.lower() in value_lower]


def _has_csrf_token(template: HttpRequestTemplate) -> bool:
    for key in template.headers:
        lower = key.lower()
        if "csrf" in lower or "xsrf" in lower:
            return True
    for name, _ in parse_qsl(template.body, keep_blank_values=True):
        if "csrf" in name.lower() or "xsrf" in name.lower():
            return True
    return "csrf" in template.body.lower() or "xsrf" in template.body.lower()


def _dedupe(values: list[str]) -> list[str]:
    seen: list[str] = []
    for value in values:
        if value not in seen:
            seen.append(value)
    return seen
