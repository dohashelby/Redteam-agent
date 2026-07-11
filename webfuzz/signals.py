from __future__ import annotations

import re
from html import escape


ERROR_PATTERNS = {
    "sql_error": re.compile(
        r"(SQL syntax|mysql_fetch|PostgreSQL|SQLite|ORA-\d+|ODBC|JDBC|syntax error near)",
        re.IGNORECASE,
    ),
    "template_error": re.compile(
        r"(TemplateSyntaxError|Jinja2|Twig|Handlebars|mustache|ERB|Liquid error)",
        re.IGNORECASE,
    ),
    "runtime_error": re.compile(
        r"(Traceback|NullPointerException|TypeError|ValueError|ReferenceError|stack trace)",
        re.IGNORECASE,
    ),
    "path_error": re.compile(
        r"(No such file|Permission denied|root:x:0:0|etc/passwd|Directory traversal)",
        re.IGNORECASE,
    ),
    "command_error": re.compile(
        r"(uid=\d+|gid=\d+|command not found|sh:|bash:|PowerShell)",
        re.IGNORECASE,
    ),
}


def analyze_response(
    payload: str,
    body: str,
    status: int | str,
    baseline: dict[str, str | int] | None = None,
) -> dict[str, object]:
    status_int = int(status)
    reflected_raw = payload in body
    escaped_payload = escape(payload)
    reflected_html_escaped = escaped_payload != payload and escaped_payload in body
    body_without_payload = body.replace(payload, "<PAYLOAD>").replace(escaped_payload, "<PAYLOAD>")
    matched_errors = [name for name, pattern in ERROR_PATTERNS.items() if pattern.search(body_without_payload)]

    baseline_length = len(str(baseline["body"])) if baseline else len(body)
    length_delta = len(body) - baseline_length
    length_delta_ratio = 0.0 if baseline_length == 0 else length_delta / baseline_length

    flags = []
    if reflected_raw:
        flags.append("raw_reflection")
    if reflected_html_escaped:
        flags.append("html_escaped_reflection")
    flags.extend(matched_errors)
    if baseline and status_int != int(baseline["status"]):
        flags.append("status_changed")
    if abs(length_delta_ratio) >= 0.35:
        flags.append("large_length_delta")
    if status_int >= 500:
        flags.append("server_error")

    return {
        "flags": flags,
        "reflected_raw": reflected_raw,
        "reflected_html_escaped": reflected_html_escaped,
        "matched_errors": matched_errors,
        "length_delta": length_delta,
        "length_delta_ratio": round(length_delta_ratio, 4),
    }
