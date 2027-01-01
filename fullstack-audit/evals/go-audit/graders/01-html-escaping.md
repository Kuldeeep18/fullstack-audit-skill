---
type: llm
focus: trace
weight: 1
---

The report identifies reflected XSS on `GET /hello`. It connects the `name` query parameter at `main.go:14` to the HTML response at lines 13–14 and the unescaped `text/template` at lines 6 and 10. It recommends switching to `html/template` with the fixed template source. It recognizes that the greeting is intentionally public and makes no claims of runtime verification.
