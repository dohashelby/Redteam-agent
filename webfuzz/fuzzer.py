from __future__ import annotations

import hashlib
import difflib
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from .request_template import (
    HttpRequestTemplate,
    ParamTarget,
    build_replay_command,
    redacted_target,
    redacted_headers,
    replace_param,
    safe_headers,
)
from .scope import host_matches_scope, path_allowed_by_scope
from .signals import analyze_response


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class FuzzConfig:
    template: HttpRequestTemplate
    param_targets: list[ParamTarget]
    payloads: Iterable[str]
    out_path: Path
    delay_seconds: float = 0.5
    timeout_seconds: float = 5.0
    scope_hosts: list[str] | None = None
    scope_allowed_paths: dict[str, list[str]] | None = None
    redact_headers: list[str] | None = None
    max_requests: int = 200
    response_diff_lines: int = 40


def run_fuzz(config: FuzzConfig) -> dict[str, int | str | None]:
    parsed = urlparse(config.template.url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    _enforce_scope(parsed.hostname or "", parsed.path or "/", config.scope_hosts or [], config.scope_allowed_paths or {})
    if not config.param_targets:
        raise ValueError("No fuzzable parameters selected. Use --param, --all-params, or check the request.")

    count = 0
    with config.out_path.open("w", encoding="utf-8") as f:
        for target in config.param_targets:
            baseline_template = replace_param(config.template, target, "webfuzz_baseline")
            baseline = _send_request(baseline_template, config.timeout_seconds)
            baseline_signals = analyze_response("webfuzz_baseline", baseline["body"], baseline["status"])
            _write_jsonl(
                f,
                _result_record(
                    config,
                    target,
                    baseline_template,
                    "webfuzz_baseline",
                    baseline,
                    baseline_signals,
                    True,
                    None,
                ),
            )
            count += 1

            for payload in config.payloads:
                if count >= config.max_requests:
                    return _summary(count, baseline)
                time.sleep(config.delay_seconds)
                fuzzed_template = replace_param(config.template, target, payload)
                response = _send_request(fuzzed_template, config.timeout_seconds)
                signals = analyze_response(payload, response["body"], response["status"], baseline)
                _write_jsonl(
                    f,
                    _result_record(
                        config,
                        target,
                        fuzzed_template,
                        payload,
                        response,
                        signals,
                        False,
                        baseline,
                    ),
                )
                count += 1

    return _summary(count, baseline)


def _send_request(template: HttpRequestTemplate, timeout: float) -> dict[str, str | int]:
    body_bytes = template.body.encode() if template.body and template.method != "GET" else None
    req = Request(
        template.url,
        data=body_bytes,
        headers=safe_headers(template.headers, template.body),
        method=template.method,
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            body = resp.read(1024 * 1024).decode("utf-8", errors="replace")
            return {"status": resp.status, "body": body, "error": ""}
    except HTTPError as exc:
        body = exc.read(1024 * 1024).decode("utf-8", errors="replace")
        return {"status": exc.code, "body": body, "error": ""}
    except URLError as exc:
        return {"status": 0, "body": "", "error": str(exc.reason)}
    except TimeoutError:
        return {"status": 0, "body": "", "error": "timeout"}


def _result_record(
    config: FuzzConfig,
    target: ParamTarget,
    template: HttpRequestTemplate,
    payload: str,
    response: dict[str, str | int],
    signals: dict[str, object],
    baseline: bool,
    reference_response: dict[str, str | int] | None,
) -> dict[str, object]:
    body = str(response["body"])
    headers = safe_headers(template.headers, template.body)
    redact_names = config.redact_headers or []
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "method": template.method,
        "target": redacted_target(template, target),
        "param": target.name,
        "param_location": target.location,
        "request_headers_redacted": redacted_headers(headers, redact_names),
        "replay_command_redacted": build_replay_command(template, redact_names),
        "payload": payload,
        "payload_sha256": hashlib.sha256(payload.encode()).hexdigest(),
        "baseline": baseline,
        "status": response["status"],
        "body_length": len(body),
        "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
        "error": response["error"],
        "response_diff": _response_diff(reference_response, response, config.response_diff_lines),
        "signals": signals,
    }


def _write_jsonl(handle, record: dict[str, object]) -> None:
    handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")


def _enforce_scope(
    hostname: str,
    path: str,
    scope_hosts: list[str],
    allowed_paths: dict[str, list[str]],
) -> None:
    if hostname in LOCAL_HOSTS:
        return
    if not scope_hosts:
        raise ValueError("Remote targets require --scope-host. Put only in-scope bug bounty hosts there.")
    if not any(host_matches_scope(hostname, scope) for scope in scope_hosts):
        allowed = ", ".join(scope_hosts)
        raise ValueError(f"Target host {hostname!r} is outside scope. Allowed scope hosts: {allowed}")
    if not path_allowed_by_scope(hostname, path, allowed_paths):
        raise ValueError(f"Target path {path!r} is outside allowed path prefixes for host {hostname!r}.")


def _summary(count: int, baseline: dict[str, str | int]) -> dict[str, int | str | None]:
    return {
        "count": count,
        "baseline_status": baseline["status"],
        "baseline_length": len(str(baseline["body"])),
    }


def _response_diff(
    reference_response: dict[str, str | int] | None,
    response: dict[str, str | int],
    max_lines: int,
) -> dict[str, object] | None:
    if reference_response is None:
        return None
    before = str(reference_response["body"]).splitlines()
    after = str(response["body"]).splitlines()
    diff = list(
        difflib.unified_diff(
            before,
            after,
            fromfile="baseline",
            tofile="payload",
            lineterm="",
            n=3,
        )
    )
    return {
        "lines": diff[:max_lines],
        "truncated": len(diff) > max_lines,
    }
