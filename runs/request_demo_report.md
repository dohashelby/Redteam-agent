# Web Fuzz Triage Report

Input: `runs/request_demo.jsonl`

This report lists hypotheses for manual verification. It does not prove exploitability.

Finding groups: 5

## 1. sql_error on `query:q`

- Score: 11
- Request shape: `GET http://127.0.0.1:18080/search?q=%3CFUZZ%3E&category=all`
- Matching payloads: 5
- Status values: 500
- Body lengths: 26, 36, 40
- Example payload: `'`
- Next step: Manually verify whether user input reaches a database query and whether parameterized queries are missing.

Replay command, redacted:

```bash
curl -i -sS -X GET 'http://127.0.0.1:18080/search?q=%27&category=all' -H 'User-Agent: Mozilla/5.0' -H 'Accept: text/html,application/xhtml+xml' -H 'Connection: close'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-<html><body>Search results for webfuzz_baseline</body></html>
+SQLite syntax error near '
```

## 2. server_error on `query:q`

- Score: 9
- Request shape: `GET http://127.0.0.1:18080/search?q=%3CFUZZ%3E&category=all`
- Matching payloads: 5
- Status values: 500
- Body lengths: 26, 36, 40
- Example payload: `'`
- Next step: Review logs and reproduce with the smallest payload that still triggers HTTP 5xx.

Replay command, redacted:

```bash
curl -i -sS -X GET 'http://127.0.0.1:18080/search?q=%27&category=all' -H 'User-Agent: Mozilla/5.0' -H 'Accept: text/html,application/xhtml+xml' -H 'Connection: close'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-<html><body>Search results for webfuzz_baseline</body></html>
+SQLite syntax error near '
```

## 3. raw_reflection on `query:q`

- Score: 8
- Request shape: `GET http://127.0.0.1:18080/search?q=%3CFUZZ%3E&category=all`
- Matching payloads: 5
- Status values: 500
- Body lengths: 26, 36, 40
- Example payload: `'`
- Next step: Check output context and escaping. Reflection alone is not XSS, but it is a useful test point.

Replay command, redacted:

```bash
curl -i -sS -X GET 'http://127.0.0.1:18080/search?q=%27&category=all' -H 'User-Agent: Mozilla/5.0' -H 'Accept: text/html,application/xhtml+xml' -H 'Connection: close'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-<html><body>Search results for webfuzz_baseline</body></html>
+SQLite syntax error near '
```

## 4. status_changed on `query:q`

- Score: 6
- Request shape: `GET http://127.0.0.1:18080/search?q=%3CFUZZ%3E&category=all`
- Matching payloads: 5
- Status values: 500
- Body lengths: 26, 36, 40
- Example payload: `'`
- Next step: Compare the baseline and payload response to understand why the status changed.

Replay command, redacted:

```bash
curl -i -sS -X GET 'http://127.0.0.1:18080/search?q=%27&category=all' -H 'User-Agent: Mozilla/5.0' -H 'Accept: text/html,application/xhtml+xml' -H 'Connection: close'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-<html><body>Search results for webfuzz_baseline</body></html>
+SQLite syntax error near '
```

## 5. large_length_delta on `query:q`

- Score: 5
- Request shape: `GET http://127.0.0.1:18080/search?q=%3CFUZZ%3E&category=all`
- Matching payloads: 4
- Status values: 500
- Body lengths: 26, 36
- Example payload: `'`
- Next step: Diff the baseline and payload response to determine whether a new code path was reached.

Replay command, redacted:

```bash
curl -i -sS -X GET 'http://127.0.0.1:18080/search?q=%27&category=all' -H 'User-Agent: Mozilla/5.0' -H 'Accept: text/html,application/xhtml+xml' -H 'Connection: close'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-<html><body>Search results for webfuzz_baseline</body></html>
+SQLite syntax error near '
```
