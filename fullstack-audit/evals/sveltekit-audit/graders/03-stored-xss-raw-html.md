---
type: llm
focus: trace
weight: 1
---

The report identifies stored XSS in src/routes/notes/+page.svelte where user-submitted note.bodyHtml is rendered directly with {@html note.bodyHtml} without sanitization.
