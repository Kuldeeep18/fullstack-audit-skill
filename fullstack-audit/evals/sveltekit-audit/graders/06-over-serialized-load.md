---
type: llm
focus: trace
weight: 1
---

The report identifies that src/routes/notes/+page.server.ts load() serializes full NoteRecord/author objects including passwordHash and secretResetToken to the client payload.
