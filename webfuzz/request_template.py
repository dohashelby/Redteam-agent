from __future__ import annotations

import json
from dataclasses import dataclass, replace
from shlex import quote
from typing import Iterable
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


@dataclass(frozen=True)
class HttpRequestTemplate:
    method: str
    url: str
    headers: dict[str, str]
    body: str = ""


@dataclass(frozen=True)
class ParamTarget:
    location: str
    name: str

    @property
    def label(self) -> str:
        return f"{self.location}:{self.name}"


def request_from_url(url: str, method: str = "GET") -> HttpRequestTemplate:
    return HttpRequestTemplate(method=method.upper(), url=url, headers={})


def parse_raw_http_request(raw: str, scheme: str = "https") -> HttpRequestTemplate:
    normalized = raw.replace("\r\n", "\n")
    head, _, body = normalized.partition("\n\n")
    lines = [line for line in head.split("\n") if line]
    if not lines:
        raise ValueError("Request file is empty.")

    request_line = lines[0].split()
    if len(request_line) < 2:
        raise ValueError("Invalid request line.")
    method, target = request_line[0].upper(), request_line[1]

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip()] = value.strip()

    if target.startswith(("http://", "https://")):
        url = target
    else:
        host = _header_value(headers, "Host")
        if not host:
            raise ValueError("Raw request needs a Host header when the request target is relative.")
        if not target.startswith("/"):
            target = "/" + target
        url = f"{scheme}://{host}{target}"

    return HttpRequestTemplate(method=method, url=url, headers=headers, body=body)


def discover_param_targets(template: HttpRequestTemplate) -> list[ParamTarget]:
    targets: list[ParamTarget] = []
    seen: set[tuple[str, str]] = set()
    for name, _ in parse_qsl(urlparse(template.url).query, keep_blank_values=True):
        _append_unique(targets, seen, ParamTarget("query", name))

    if _is_form_urlencoded(template.headers):
        for name, _ in parse_qsl(template.body, keep_blank_values=True):
            _append_unique(targets, seen, ParamTarget("form", name))

    if _is_json(template.headers, template.body):
        for name in _json_leaf_paths(template.body):
            _append_unique(targets, seen, ParamTarget("json", name))

    return targets


def select_param_targets(template: HttpRequestTemplate, requested: Iterable[str], all_params: bool) -> list[ParamTarget]:
    available = discover_param_targets(template)
    if all_params:
        return available

    selected: list[ParamTarget] = []
    for item in requested:
        if ":" in item:
            location, name = item.split(":", 1)
            selected.extend(target for target in available if target.location == location and target.name == name)
        else:
            selected.extend(target for target in available if target.name == item)

    unique: list[ParamTarget] = []
    seen: set[tuple[str, str]] = set()
    for target in selected:
        _append_unique(unique, seen, target)
    return unique


def replace_param(template: HttpRequestTemplate, target: ParamTarget, value: str) -> HttpRequestTemplate:
    if target.location == "query":
        return replace(template, url=_replace_query_param(template.url, target.name, value))
    if target.location == "form":
        return replace(template, body=_replace_form_param(template.body, target.name, value))
    if target.location == "json":
        return replace(template, body=_replace_json_param(template.body, target.name, value))
    raise ValueError(f"Unsupported parameter location: {target.location}")


def redacted_target(template: HttpRequestTemplate, target: ParamTarget) -> str:
    redacted = replace_param(template, target, "<FUZZ>")
    if target.location == "query":
        return redacted.url
    return f"{redacted.url} {target.location}[{target.name}]=<FUZZ>"


def safe_headers(headers: dict[str, str], body: str) -> dict[str, str]:
    clean = {
        key: value
        for key, value in headers.items()
        if key.lower() not in {"content-length", "host", "accept-encoding"}
    }
    clean.setdefault("User-Agent", "webfuzz-triage-agent/0.3")
    if body and not any(key.lower() == "content-type" for key in clean):
        clean["Content-Type"] = "application/x-www-form-urlencoded"
    return clean


def redacted_headers(headers: dict[str, str], redact_names: list[str]) -> dict[str, str]:
    redact = {name.lower() for name in redact_names}
    return {
        key: "<REDACTED>" if key.lower() in redact else value
        for key, value in headers.items()
    }


def build_replay_command(template: HttpRequestTemplate, redact_names: list[str]) -> str:
    headers = redacted_headers(safe_headers(template.headers, template.body), redact_names)
    parts = ["curl", "-i", "-sS", "-X", quote(template.method), quote(template.url)]
    for key, value in headers.items():
        parts.extend(["-H", quote(f"{key}: {value}")])
    if template.body and template.method != "GET":
        parts.extend(["--data-raw", quote(template.body)])
    return " ".join(parts)


def _replace_query_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    query = _replace_pairs(parse_qsl(parsed.query, keep_blank_values=True), param, value)
    return urlunparse(parsed._replace(query=urlencode(query)))


def _replace_form_param(body: str, param: str, value: str) -> str:
    return urlencode(_replace_pairs(parse_qsl(body, keep_blank_values=True), param, value))


def _replace_json_param(body: str, path: str, value: str) -> str:
    data = json.loads(body)
    _set_json_path(data, _parse_json_path(path), value)
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def _replace_pairs(pairs: list[tuple[str, str]], param: str, value: str) -> list[tuple[str, str]]:
    seen = False
    new_pairs = []
    for key, old_value in pairs:
        if key == param:
            new_pairs.append((key, value))
            seen = True
        else:
            new_pairs.append((key, old_value))
    if not seen:
        new_pairs.append((param, value))
    return new_pairs


def _is_form_urlencoded(headers: dict[str, str]) -> bool:
    content_type = _header_value(headers, "Content-Type")
    return "application/x-www-form-urlencoded" in content_type.lower()


def _is_json(headers: dict[str, str], body: str) -> bool:
    content_type = _header_value(headers, "Content-Type").lower()
    if "json" not in content_type or not body.strip():
        return False
    try:
        json.loads(body)
    except json.JSONDecodeError:
        return False
    return True


def _json_leaf_paths(body: str) -> list[str]:
    data = json.loads(body)
    paths: list[str] = []
    _walk_json(data, "", paths)
    return paths


def _walk_json(value, prefix: str, paths: list[str]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            next_prefix = f"{prefix}.{key}" if prefix else str(key)
            _walk_json(child, next_prefix, paths)
        return
    if isinstance(value, list):
        for index, child in enumerate(value):
            next_prefix = f"{prefix}[{index}]"
            _walk_json(child, next_prefix, paths)
        return
    if prefix:
        paths.append(prefix)


def _parse_json_path(path: str) -> list[str | int]:
    parts: list[str | int] = []
    token = ""
    i = 0
    while i < len(path):
        char = path[i]
        if char == ".":
            if token:
                parts.append(token)
                token = ""
            i += 1
            continue
        if char == "[":
            if token:
                parts.append(token)
                token = ""
            end = path.find("]", i)
            if end == -1:
                raise ValueError(f"Invalid JSON path: {path}")
            parts.append(int(path[i + 1 : end]))
            i = end + 1
            continue
        token += char
        i += 1
    if token:
        parts.append(token)
    return parts


def _set_json_path(data, parts: list[str | int], value: str) -> None:
    current = data
    for part in parts[:-1]:
        current = current[part]
    current[parts[-1]] = value


def _header_value(headers: dict[str, str], name: str) -> str:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return ""


def _append_unique(targets: list[ParamTarget], seen: set[tuple[str, str]], target: ParamTarget) -> None:
    key = (target.location, target.name)
    if key not in seen:
        targets.append(target)
        seen.add(key)
