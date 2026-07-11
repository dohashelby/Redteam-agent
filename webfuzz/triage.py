from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


SEVERITY_BY_FLAG = {
    "sql_error": 8,
    "command_error": 8,
    "path_error": 7,
    "server_error": 6,
    "template_error": 6,
    "runtime_error": 5,
    "raw_reflection": 5,
    "status_changed": 3,
    "large_length_delta": 2,
    "html_escaped_reflection": 1,
}

NEXT_STEPS = {
    "sql_error": "Manually verify whether user input reaches a database query and whether parameterized queries are missing.",
    "command_error": "Check whether input reaches shell execution or command construction. Reproduce in a local lab only.",
    "path_error": "Verify file path normalization and allowlist logic around the affected parameter.",
    "template_error": "Check whether the input is rendered by a server-side template engine.",
    "runtime_error": "Inspect the stack trace or application logs to find the failing code path.",
    "raw_reflection": "Check output context and escaping. Reflection alone is not XSS, but it is a useful test point.",
    "status_changed": "Compare the baseline and payload response to understand why the status changed.",
    "large_length_delta": "Diff the baseline and payload response to determine whether a new code path was reached.",
    "server_error": "Review logs and reproduce with the smallest payload that still triggers HTTP 5xx.",
}


@dataclass
class Finding:
    key: tuple[str, str, str, str, str]
    records: list[dict[str, object]]
    score: int

    @property
    def flag(self) -> str:
        return self.key[4]

    @property
    def param(self) -> str:
        return self.key[3]

    @property
    def param_location(self) -> str:
        return self.key[2]

    @property
    def target(self) -> str:
        return self.key[1]

    @property
    def method(self) -> str:
        return self.key[0]


def triage_file(input_path: Path, report_path: Path) -> dict[str, int]:
    records = [record for record in _read_jsonl(input_path) if not record.get("baseline")]
    findings = group_findings(records)
    report_path.write_text(render_report(input_path, findings), encoding="utf-8")
    return {"finding_count": len(findings)}


def group_findings(records: Iterable[dict[str, object]]) -> list[Finding]:
    groups: dict[tuple[str, str, str, str, str], list[dict[str, object]]] = defaultdict(list)
    for record in records:
        signals = record.get("signals") or {}
        flags = signals.get("flags") if isinstance(signals, dict) else []
        for flag in flags:
            key = (
                str(record.get("method", "GET")),
                str(record.get("target")),
                str(record.get("param_location", "query")),
                str(record.get("param")),
                str(flag),
            )
            groups[key].append(record)

    findings = []
    for key, grouped_records in groups.items():
        flag = key[4]
        base = SEVERITY_BY_FLAG.get(flag, 1)
        volume_bonus = min(len(grouped_records), 3)
        findings.append(Finding(key=key, records=grouped_records, score=base + volume_bonus))

    findings.sort(key=lambda item: item.score, reverse=True)
    return findings


def render_report(input_path: Path, findings: list[Finding]) -> str:
    lines = [
        "# Web Fuzz Triage Report",
        "",
        f"Input: `{input_path}`",
        "",
        "This report lists hypotheses for manual verification. It does not prove exploitability.",
        "",
        f"Finding groups: {len(findings)}",
        "",
    ]

    if not findings:
        lines.extend(["No notable signals were detected.", ""])
        return "\n".join(lines)

    for index, finding in enumerate(findings, 1):
        sample = finding.records[0]
        payloads = _unique_payloads(finding.records)
        status_values = sorted({str(record.get("status")) for record in finding.records})
        body_lengths = sorted({str(record.get("body_length")) for record in finding.records})
        lines.extend(
            [
                f"## {index}. {finding.flag} on `{finding.param_location}:{finding.param}`",
                "",
                f"- Score: {finding.score}",
                f"- Request shape: `{finding.method} {finding.target}`",
                f"- Matching payloads: {len(payloads)}",
                f"- Status values: {', '.join(status_values)}",
                f"- Body lengths: {', '.join(body_lengths[:8])}",
                f"- Example payload: `{_md_escape(str(sample.get('payload')))}`",
                f"- Next step: {NEXT_STEPS.get(finding.flag, 'Review the sample response and compare it with baseline behavior.')}",
                "",
            ]
        )
        replay = sample.get("replay_command_redacted")
        if replay:
            lines.extend(["Replay command, redacted:", "", "```bash", str(replay), "```", ""])
        diff = sample.get("response_diff")
        if isinstance(diff, dict) and diff.get("lines"):
            lines.extend(["Response diff snippet:", "", "```diff"])
            lines.extend(str(line) for line in diff.get("lines", [])[:24])
            if diff.get("truncated"):
                lines.append("... diff truncated ...")
            lines.extend(["```", ""])
    return "\n".join(lines)


def _read_jsonl(path: Path) -> Iterable[dict[str, object]]:
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def _unique_payloads(records: Iterable[dict[str, object]]) -> list[str]:
    seen = []
    for record in records:
        payload = str(record.get("payload"))
        if payload not in seen:
            seen.append(payload)
    return seen


def _md_escape(value: str) -> str:
    return value.replace("`", "\\`")
