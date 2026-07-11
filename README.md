# Web Fuzz Triage Agent

Small defensive web fuzzing + triage project.

The goal is not to "spray payloads" at random targets. The goal is to build a bounty-friendly workflow:

1. Start from an authorized, in-scope web endpoint.
2. Record every request/response signal as JSONL.
3. Group noisy results into useful findings.
4. Produce a short report with next manual verification steps.

By default, remote targets are blocked unless you pass an explicit `--scope-host`. Use it on intentionally vulnerable labs, your own services, or explicitly authorized bug bounty targets.

## Bug Bounty Workflow

For a real program such as Nexon bug bounty, do this before running any traffic:

1. Check the latest official program scope and rules.
2. Capture one normal request in Burp Suite.
3. Save Burp's raw request to a text file.
4. Run this tool with the exact in-scope host in `--scope-host`.
5. Read the triage report as hypotheses, then manually verify only the promising cases.

Example shape:

```bash
python3 -m webfuzz fuzz \
  --request requests/nexon_search.txt \
  --scheme https \
  --scope-file scopes/nexon.json \
  --param query:q \
  --profile xss \
  --scope-host "in-scope.example" \
  --delay 1.0 \
  --max-requests 30 \
  --out runs/nexon_search.jsonl
```

Do not put broad wildcard domains into `--scope-host` unless the program explicitly allows that exact wildcard scope.

Scope files are JSON:

```json
{
  "hosts": ["example.nexon.com", "*.in-scope.example"],
  "deny_path_keywords": ["delete", "purchase", "payment", "withdraw"],
  "redact_headers": ["authorization", "cookie", "x-csrf-token"],
  "default_delay_seconds": 1.0,
  "max_requests": 30
}
```

The tool blocks remote hosts that are not listed in `--scope-host` or the scope file. It also blocks obviously dangerous request shapes, such as paths containing denied keywords, unless you explicitly pass `--force-dangerous`.

The repo includes a Nexon scope starter file based on the pasted FinderGap scope:

```bash
scopes/nexon.json
```

Re-check FinderGap before live testing because program scope can change.

Nexon starter flow:

```bash
# 1. Connect FinderGap VPN first.
# 2. Save a single Burp "Copy request" output under requests/.
mkdir -p requests
$EDITOR requests/nexon_candidate.txt

# 3. Inspect only. This sends no traffic.
python3 -m webfuzz inspect \
  --request requests/nexon_candidate.txt \
  --scheme https \
  --scope-file scopes/nexon.json

# 4. If it is a safe read-only GET/API request, fuzz one parameter only.
python3 -m webfuzz fuzz \
  --request requests/nexon_candidate.txt \
  --scheme https \
  --scope-file scopes/nexon.json \
  --param query:q \
  --profile xss \
  --delay 2.0 \
  --max-requests 10 \
  --out runs/nexon_candidate.jsonl

# 5. Triage locally.
python3 -m webfuzz triage \
  --input runs/nexon_candidate.jsonl \
  --report runs/nexon_candidate_report.md
```

Avoid `--all-params` on live targets. For POST/PUT/PATCH, the tool blocks by default; use `--allow-state-changing` only after manual review and only for requests that are safe to replay.

POST, PUT, and PATCH requests are also blocked by default. Use `--allow-state-changing` only after checking that the request is safe to replay, such as a read-only API search request in a test account.

## Quick Start

Run the demo vulnerable app:

```bash
python3 examples/vulnerable_app.py
```

In another terminal:

```bash
python3 -m webfuzz fuzz \
  --url "http://127.0.0.1:18080/search?q=hello" \
  --param q \
  --profile basic \
  --out runs/demo.jsonl
```

Or fuzz from a Burp-style raw request:

```bash
python3 -m webfuzz inspect \
  --request examples/burp_request.txt \
  --scheme http

python3 -m webfuzz fuzz \
  --request examples/burp_request.txt \
  --scheme http \
  --all-params \
  --profile sqli \
  --out runs/request_demo.jsonl
```

JSON body fuzzing works the same way:

```bash
python3 -m webfuzz inspect \
  --request examples/burp_json_request.txt \
  --scheme http \
  --scope-file examples/scope.local.json

python3 -m webfuzz fuzz \
  --request examples/burp_json_request.txt \
  --scheme http \
  --scope-file examples/scope.local.json \
  --param json:q \
  --profile sqli \
  --allow-state-changing \
  --max-requests 20 \
  --out runs/json_demo.jsonl
```

Then triage the results:

```bash
python3 -m webfuzz triage \
  --input runs/demo.jsonl \
  --report runs/demo_report.md
```

## What This Detects in v0.3

- Reflected input that may indicate XSS testing points.
- SQL/database error messages.
- Template/runtime error messages.
- Command/path related error messages.
- Unusual status code or response length changes.

This is intentionally conservative. It creates leads for human review; it does not claim confirmed vulnerabilities.

## Current Features

- `--url` mode for quick local tests.
- `--request` mode for Burp "Copy request" text files.
- Scope file support with allowed hosts, deny keywords, redaction defaults, request caps, and delay defaults.
- Dangerous request detection before fuzzing.
- POST/PUT/PATCH fuzzing blocked unless `--allow-state-changing` is present.
- Query parameter fuzzing.
- `application/x-www-form-urlencoded` body parameter fuzzing.
- JSON body leaf parameter fuzzing, e.g. `json:q` or `json:filters.category`.
- `--param name`, `--param query:name`, `--param form:name`, `--param json:name`, and `--all-params`.
- Remote scope guard with `--scope-host`.
- Low default rate and hard `--max-requests` cap.
- Cookie/header redaction in evidence and replay commands.
- Response diff snippets against baseline.
- Per-finding redacted replay commands.
- JSONL evidence trail plus Markdown triage report.

## Portfolio Angle

This project demonstrates:

- Web fuzzing workflow design.
- Safe target handling and rate limiting.
- Burp-to-CLI request replay.
- Structured result collection.
- Triage logic that reduces duplicate/noisy fuzzing output.
- Clear "next step" guidance for manual verification.

Good next upgrades:

- Add LLM-assisted summaries using a local or API model.
- Add minimized proof-case generation that finds the smallest triggering payload.
- Add response body secret redaction for project-specific tokens.
- Add HAR/Burp XML import for batches of selected requests.
- Add auth-flow helpers that avoid testing account-changing requests by default.

## Safety Notes

- Only test systems you own or have permission to test.
- Keep rate limits low unless you control the environment.
- Treat the report as hypotheses, not proof.
- Avoid login brute force, destructive actions, payment flows, or account-changing requests.
- Treat `--allow-state-changing` as a manual-review checkpoint, not a routine flag.
