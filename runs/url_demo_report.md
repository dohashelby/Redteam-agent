# Web Fuzz Triage Report

Input: `runs/url_demo.jsonl`

This report lists hypotheses for manual verification. It does not prove exploitability.

Finding groups: 5

## 1. sql_error on `query:q`

- Score: 11
- Request shape: `GET http://127.0.0.1:18080/search?q=%3CFUZZ%3E&category=all`
- Matching payloads: 7
- Status values: 500
- Body lengths: 26, 36, 40, 48, 55
- Example payload: `"><svg/onload=alert(1)>`
- Next step: Manually verify whether user input reaches a database query and whether parameterized queries are missing.

Replay command, redacted:

```bash
curl -i -sS -X GET 'http://127.0.0.1:18080/search?q=%22%3E%3Csvg%2Fonload%3Dalert%281%29%3E&category=all' -H 'User-Agent: webfuzz-triage-agent/0.3'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-<html><body>Search results for webfuzz_baseline</body></html>
+SQLite syntax error near "><svg/onload=alert(1)>
```

## 2. server_error on `query:q`

- Score: 9
- Request shape: `GET http://127.0.0.1:18080/search?q=%3CFUZZ%3E&category=all`
- Matching payloads: 7
- Status values: 500
- Body lengths: 26, 36, 40, 48, 55
- Example payload: `"><svg/onload=alert(1)>`
- Next step: Review logs and reproduce with the smallest payload that still triggers HTTP 5xx.

Replay command, redacted:

```bash
curl -i -sS -X GET 'http://127.0.0.1:18080/search?q=%22%3E%3Csvg%2Fonload%3Dalert%281%29%3E&category=all' -H 'User-Agent: webfuzz-triage-agent/0.3'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-<html><body>Search results for webfuzz_baseline</body></html>
+SQLite syntax error near "><svg/onload=alert(1)>
```

## 3. raw_reflection on `query:q`

- Score: 8
- Request shape: `GET http://127.0.0.1:18080/search?q=%3CFUZZ%3E&category=all`
- Matching payloads: 14
- Status values: 200, 500
- Body lengths: 26, 36, 40, 48, 49, 50, 52, 53
- Example payload: `<script>alert(1)</script>`
- Next step: Check output context and escaping. Reflection alone is not XSS, but it is a useful test point.

Replay command, redacted:

```bash
curl -i -sS -X GET 'http://127.0.0.1:18080/search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E&category=all' -H 'User-Agent: webfuzz-triage-agent/0.3'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-<html><body>Search results for webfuzz_baseline</body></html>
+<html><body>Search results for <script>alert(1)</script></body></html>
```

## 4. status_changed on `query:q`

- Score: 6
- Request shape: `GET http://127.0.0.1:18080/search?q=%3CFUZZ%3E&category=all`
- Matching payloads: 7
- Status values: 500
- Body lengths: 26, 36, 40, 48, 55
- Example payload: `"><svg/onload=alert(1)>`
- Next step: Compare the baseline and payload response to understand why the status changed.

Replay command, redacted:

```bash
curl -i -sS -X GET 'http://127.0.0.1:18080/search?q=%22%3E%3Csvg%2Fonload%3Dalert%281%29%3E&category=all' -H 'User-Agent: webfuzz-triage-agent/0.3'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-<html><body>Search results for webfuzz_baseline</body></html>
+SQLite syntax error near "><svg/onload=alert(1)>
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
curl -i -sS -X GET 'http://127.0.0.1:18080/search?q=%27&category=all' -H 'User-Agent: webfuzz-triage-agent/0.3'
```

Response diff snippet:

```diff
--- baseline
+++ payload
@@ -1 +1 @@
-<html><body>Search results for webfuzz_baseline</body></html>
+SQLite syntax error near '
```
