# Web Fuzz Triage Report

Input: `runs/demo.jsonl`

This report lists hypotheses for manual verification. It does not prove exploitability.

Finding groups: 5

## 1. sql_error on `q`

- Score: 11
- Target shape: `http://127.0.0.1:18080/search?q=%3CFUZZ%3E`
- Matching payloads: 7
- Status values: 500
- Body lengths: 26, 36, 40, 48, 55
- Example payload: `"><svg/onload=alert(1)>`
- Next step: Manually verify whether user input reaches a database query and whether parameterized queries are missing.

## 2. server_error on `q`

- Score: 9
- Target shape: `http://127.0.0.1:18080/search?q=%3CFUZZ%3E`
- Matching payloads: 7
- Status values: 500
- Body lengths: 26, 36, 40, 48, 55
- Example payload: `"><svg/onload=alert(1)>`
- Next step: Review logs and reproduce with the smallest payload that still triggers HTTP 5xx.

## 3. raw_reflection on `q`

- Score: 8
- Target shape: `http://127.0.0.1:18080/search?q=%3CFUZZ%3E`
- Matching payloads: 14
- Status values: 200, 500
- Body lengths: 26, 36, 40, 48, 49, 50, 52, 53
- Example payload: `<script>alert(1)</script>`
- Next step: Check output context and escaping. Reflection alone is not XSS, but it is a useful test point.

## 4. status_changed on `q`

- Score: 6
- Target shape: `http://127.0.0.1:18080/search?q=%3CFUZZ%3E`
- Matching payloads: 7
- Status values: 500
- Body lengths: 26, 36, 40, 48, 55
- Example payload: `"><svg/onload=alert(1)>`
- Next step: Compare the baseline and payload response to understand why the status changed.

## 5. large_length_delta on `q`

- Score: 5
- Target shape: `http://127.0.0.1:18080/search?q=%3CFUZZ%3E`
- Matching payloads: 4
- Status values: 500
- Body lengths: 26, 36
- Example payload: `'`
- Next step: Diff the baseline and payload response to determine whether a new code path was reached.
