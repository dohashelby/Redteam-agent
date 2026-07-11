from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_REDACT_HEADERS = [
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
    "x-csrf-token",
    "x-xsrf-token",
]

DEFAULT_DANGEROUS_KEYWORDS = [
    "account",
    "ban",
    "buy",
    "cancel",
    "cash",
    "charge",
    "checkout",
    "coin",
    "consume",
    "coupon",
    "delete",
    "drop",
    "email",
    "gift",
    "item",
    "logout",
    "order",
    "password",
    "pay",
    "payment",
    "phone",
    "purchase",
    "redeem",
    "refund",
    "remove",
    "trade",
    "transfer",
    "unlink",
    "useitem",
    "withdraw",
]


@dataclass(frozen=True)
class ScopeConfig:
    hosts: list[str] = field(default_factory=list)
    allowed_paths: dict[str, list[str]] = field(default_factory=dict)
    deny_path_keywords: list[str] = field(default_factory=list)
    dangerous_keywords: list[str] = field(default_factory=lambda: DEFAULT_DANGEROUS_KEYWORDS.copy())
    redact_headers: list[str] = field(default_factory=lambda: DEFAULT_REDACT_HEADERS.copy())
    default_delay_seconds: float | None = None
    max_requests: int | None = None
    notes: list[str] = field(default_factory=list)


def load_scope_file(path: Path | None) -> ScopeConfig:
    if path is None:
        return ScopeConfig()

    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return ScopeConfig()

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        hosts = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
        return ScopeConfig(hosts=hosts)

    if not isinstance(data, dict):
        raise ValueError("Scope file must be a JSON object or a newline-delimited host list.")

    return ScopeConfig(
        hosts=_string_list(data.get("hosts")),
        allowed_paths=_string_list_map(data.get("allowed_paths")),
        deny_path_keywords=_string_list(data.get("deny_path_keywords")),
        dangerous_keywords=_string_list(data.get("dangerous_keywords")) or DEFAULT_DANGEROUS_KEYWORDS.copy(),
        redact_headers=_normalize_header_list(_string_list(data.get("redact_headers")) or DEFAULT_REDACT_HEADERS.copy()),
        default_delay_seconds=_optional_float(data.get("default_delay_seconds")),
        max_requests=_optional_int(data.get("max_requests")),
        notes=_string_list(data.get("notes")),
    )


def merge_scope_hosts(cli_hosts: list[str], scope: ScopeConfig) -> list[str]:
    merged: list[str] = []
    for host in [*scope.hosts, *cli_hosts]:
        normalized = host.strip().lower()
        if normalized and normalized not in merged:
            merged.append(normalized)
    return merged


def merge_redact_headers(extra_headers: list[str], scope: ScopeConfig) -> list[str]:
    merged: list[str] = []
    for header in [*scope.redact_headers, *extra_headers]:
        normalized = header.strip().lower()
        if normalized and normalized not in merged:
            merged.append(normalized)
    return merged


def host_matches_scope(hostname: str, scope: str) -> bool:
    scope = scope.strip().lower()
    hostname = hostname.strip().lower()
    if not scope:
        return False
    if scope.startswith("*."):
        suffix = scope[1:]
        return hostname.endswith(suffix) and hostname != scope[2:]
    return hostname == scope


def path_allowed_by_scope(hostname: str, path: str, allowed_paths: dict[str, list[str]]) -> bool:
    prefixes: list[str] = []
    for scoped_host, scoped_prefixes in allowed_paths.items():
        if host_matches_scope(hostname, scoped_host):
            prefixes.extend(scoped_prefixes)
    if not prefixes:
        return True
    return any(_path_matches_prefix(path, prefix) for prefix in prefixes)


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value]
    raise ValueError("Scope list fields must be strings or arrays of strings.")


def _string_list_map(value: Any) -> dict[str, list[str]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("allowed_paths must be an object mapping hostnames to path arrays.")
    result: dict[str, list[str]] = {}
    for key, paths in value.items():
        result[str(key).strip().lower()] = [_normalize_path_prefix(path) for path in _string_list(paths)]
    return result


def _normalize_path_prefix(prefix: str) -> str:
    prefix = prefix.strip()
    if prefix in {"*", "/*"}:
        return "/*"
    if not prefix.startswith("/"):
        prefix = "/" + prefix
    return prefix


def _path_matches_prefix(path: str, prefix: str) -> bool:
    if prefix in {"*", "/*"}:
        return True
    if prefix.endswith("/*"):
        base = prefix[:-1]
        return path.startswith(base)
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def _normalize_header_list(headers: list[str]) -> list[str]:
    return [header.strip().lower() for header in headers if header.strip()]


def _optional_float(value: Any) -> float | None:
    if value is None:
        return None
    return float(value)


def _optional_int(value: Any) -> int | None:
    if value is None:
        return None
    return int(value)
