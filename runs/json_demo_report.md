# Web Fuzz Triage Report

Input: `runs/json_demo.jsonl`

This report lists hypotheses for manual verification. It does not prove exploitability.

Finding groups: 4

## 1. sql_error on `json:q`

- Score: 11
- Request shape: `POST http://127.0.0.1:18080/api/search json[q]=<FUZZ>`
- Matching payloads: 5
- Status values: 500
- Body lengths: 39, 40, 49, 53
- Example payload: `'`
- Next step: Manually verify whether user input reaches a database query and whether parameterized queries are missing.

Replay command, redacted:

```bash
curl -i -sS -X POST http://127.0.0.1:18080/api/search -H 'User-Agent: Mozilla/5.0' -H 'Accept: application/json' -H 'Content-Type: application/json' -H 'Cookie: <REDACTED>' -H 'X-CSRF-Token: <REDACTED>' -H 'Connection: close' --data-raw '{"q":"'"'"'","filters":{"category":"all","page":1}}'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-{"results": ["Search results for webfuzz_baseline"]}
+{"error": "SQLite syntax error near '"}
```

## 2. server_error on `json:q`

- Score: 9
- Request shape: `POST http://127.0.0.1:18080/api/search json[q]=<FUZZ>`
- Matching payloads: 5
- Status values: 500
- Body lengths: 39, 40, 49, 53
- Example payload: `'`
- Next step: Review logs and reproduce with the smallest payload that still triggers HTTP 5xx.

Replay command, redacted:

```bash
curl -i -sS -X POST http://127.0.0.1:18080/api/search -H 'User-Agent: Mozilla/5.0' -H 'Accept: application/json' -H 'Content-Type: application/json' -H 'Cookie: <REDACTED>' -H 'X-CSRF-Token: <REDACTED>' -H 'Connection: close' --data-raw '{"q":"'"'"'","filters":{"category":"all","page":1}}'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-{"results": ["Search results for webfuzz_baseline"]}
+{"error": "SQLite syntax error near '"}
```

## 3. raw_reflection on `json:q`

- Score: 8
- Request shape: `POST http://127.0.0.1:18080/api/search json[q]=<FUZZ>`
- Matching payloads: 4
- Status values: 500
- Body lengths: 39, 40, 49, 53
- Example payload: `'`
- Next step: Check output context and escaping. Reflection alone is not XSS, but it is a useful test point.

Replay command, redacted:

```bash
curl -i -sS -X POST http://127.0.0.1:18080/api/search -H 'User-Agent: Mozilla/5.0' -H 'Accept: application/json' -H 'Content-Type: application/json' -H 'Cookie: <REDACTED>' -H 'X-CSRF-Token: <REDACTED>' -H 'Connection: close' --data-raw '{"q":"'"'"'","filters":{"category":"all","page":1}}'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-{"results": ["Search results for webfuzz_baseline"]}
+{"error": "SQLite syntax error near '"}
```

## 4. status_changed on `json:q`

- Score: 6
- Request shape: `POST http://127.0.0.1:18080/api/search json[q]=<FUZZ>`
- Matching payloads: 5
- Status values: 500
- Body lengths: 39, 40, 49, 53
- Example payload: `'`
- Next step: Compare the baseline and payload response to understand why the status changed.

Replay command, redacted:

```bash
curl -i -sS -X POST http://127.0.0.1:18080/api/search -H 'User-Agent: Mozilla/5.0' -H 'Accept: application/json' -H 'Content-Type: application/json' -H 'Cookie: <REDACTED>' -H 'X-CSRF-Token: <REDACTED>' -H 'Connection: close' --data-raw '{"q":"'"'"'","filters":{"category":"all","page":1}}'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-{"results": ["Search results for webfuzz_baseline"]}
+{"error": "SQLite syntax error near '"}
```
