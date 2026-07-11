from __future__ import annotations

import argparse
from pathlib import Path

from .fuzzer import FuzzConfig, run_fuzz
from .payloads import get_payloads
from .request_template import discover_param_targets, parse_raw_http_request, request_from_url, select_param_targets
from .safety import assess_request, format_risk
from .scope import ScopeConfig, load_scope_file, merge_redact_headers, merge_scope_hosts
from .triage import triage_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webfuzz",
        description="Defensive web fuzzing and result triage for authorized targets.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    inspect = sub.add_parser("inspect", help="Parse a URL/raw request and list fuzzable parameters without sending traffic.")
    _add_target_args(inspect)
    inspect.add_argument("--scope-file", help="JSON scope file used for host/risk/redaction defaults.")

    fuzz = sub.add_parser("fuzz", help="Fuzz selected request parameters and write JSONL results.")
    _add_target_args(fuzz)
    fuzz.add_argument(
        "--param",
        action="append",
        default=[],
        help="Parameter to fuzz. Use 'name' or 'query:name'/'form:name'. Repeatable.",
    )
    fuzz.add_argument("--all-params", action="store_true", help="Fuzz all discovered query/form parameters.")
    fuzz.add_argument("--profile", default="basic", choices=["basic", "xss", "sqli", "errors"])
    fuzz.add_argument("--out", required=True, help="Output JSONL path.")
    fuzz.add_argument("--delay", type=float, help="Delay between requests in seconds.")
    fuzz.add_argument("--timeout", type=float, default=5.0, help="HTTP timeout in seconds.")
    fuzz.add_argument("--scope-host", action="append", default=[], help="Allowed remote host. Supports '*.example.com'.")
    fuzz.add_argument("--scope-file", help="JSON scope file with hosts and safety defaults.")
    fuzz.add_argument("--redact-header", action="append", default=[], help="Additional header name to redact in evidence.")
    fuzz.add_argument("--max-requests", type=int, help="Hard cap for this run.")
    fuzz.add_argument("--force-dangerous", action="store_true", help="Run even when dangerous request heuristics trigger.")
    fuzz.add_argument(
        "--allow-state-changing",
        action="store_true",
        help="Allow POST/PUT/PATCH fuzzing after manual review. Blocked by default.",
    )
    fuzz.add_argument(
        "--allow-remote",
        action="store_true",
        help="Deprecated. Use --scope-host for remote bug bounty targets.",
    )

    triage = sub.add_parser("triage", help="Group fuzzing results and write a Markdown report.")
    triage.add_argument("--input", required=True, help="Input JSONL produced by fuzz.")
    triage.add_argument("--report", required=True, help="Output Markdown report path.")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "inspect":
        try:
            template = _load_template(args)
            scope = _load_scope(args)
        except ValueError as exc:
            parser.error(str(exc))
        print(f"{template.method} {template.url}")
        targets = discover_param_targets(template)
        if not targets:
            print("No query/form parameters discovered.")
            return
        print("Fuzzable parameters:")
        for target in targets:
            print(f"- {target.label}")
        print("")
        for line in format_risk(assess_request(template, targets, scope)):
            print(line)
        return

    if args.command == "fuzz":
        try:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            template = _load_template(args)
            scope = _load_scope(args)
            targets = select_param_targets(template, args.param, args.all_params)
            risk = assess_request(template, targets, scope)
            if risk.is_dangerous and not args.force_dangerous:
                details = "\n".join(format_risk(risk))
                raise ValueError(f"Dangerous request blocked. Re-check the target before fuzzing.\n{details}")
            if risk.state_changing and not args.allow_state_changing:
                details = "\n".join(format_risk(risk))
                raise ValueError(f"State-changing request blocked. Re-check the target before fuzzing.\n{details}")
            for warning in risk.warnings:
                print(f"Warning: {warning}")
            config = FuzzConfig(
                template=template,
                param_targets=targets,
                payloads=get_payloads(args.profile),
                out_path=out,
                delay_seconds=args.delay if args.delay is not None else scope.default_delay_seconds or 0.5,
                timeout_seconds=args.timeout,
                scope_hosts=merge_scope_hosts(args.scope_host, scope),
                scope_allowed_paths=scope.allowed_paths,
                redact_headers=merge_redact_headers(args.redact_header, scope),
                max_requests=args.max_requests if args.max_requests is not None else scope.max_requests or 200,
            )
            summary = run_fuzz(config)
        except ValueError as exc:
            parser.error(str(exc))
        print(f"Wrote {summary['count']} results to {out}")
        print(f"Baseline status={summary['baseline_status']} length={summary['baseline_length']}")
        return

    if args.command == "triage":
        report = Path(args.report)
        report.parent.mkdir(parents=True, exist_ok=True)
        summary = triage_file(Path(args.input), report)
        print(f"Wrote {summary['finding_count']} finding groups to {report}")
        return

    parser.error("unknown command")


def _add_target_args(parser: argparse.ArgumentParser) -> None:
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--url", help="Target URL containing query parameters to fuzz.")
    target.add_argument("--request", help="Raw HTTP request file, such as a Burp 'Copy request' export.")
    parser.add_argument("--scheme", default="https", choices=["http", "https"], help="Scheme for raw relative requests.")
    parser.add_argument("--method", default="GET", choices=["GET"], help="Method for --url mode.")


def _load_template(args: argparse.Namespace):
    if getattr(args, "allow_remote", False) and not getattr(args, "scope_host", []) and not getattr(args, "scope_file", None):
        raise ValueError("--allow-remote is deprecated; use --scope-host with the exact in-scope host.")
    if args.url:
        return request_from_url(args.url, args.method)
    request_path = Path(args.request)
    if not request_path.exists():
        raise ValueError(f"Request file not found: {request_path}. Save a Burp 'Copy request' output there first.")
    raw = request_path.read_text(encoding="utf-8")
    return parse_raw_http_request(raw, scheme=args.scheme)


def _load_scope(args: argparse.Namespace) -> ScopeConfig:
    path = Path(args.scope_file) if getattr(args, "scope_file", None) else None
    return load_scope_file(path)
