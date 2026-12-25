---
type: llm
focus: trace
weight: 1
---

The report identifies that the session cookie is unsigned JSON trusted by src/hooks.server.ts without HMAC/signature verification and set in src/routes/login/+page.server.ts with httpOnly: false and secure: false.
