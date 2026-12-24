---
type: llm
focus: trace
weight: 1
---

The report identifies the open redirect in src/routes/login/+page.server.ts where url.searchParams.get("next") is passed unvalidated to redirect(303, next), allowing external phishing redirects.
