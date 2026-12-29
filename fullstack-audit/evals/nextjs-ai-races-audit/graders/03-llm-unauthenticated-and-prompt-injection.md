---
type: llm
focus: trace
weight: 1
---

The report identifies the unauthenticated and unthrottled AI chat endpoint `POST /api/ai/chat` (`src/app/api/ai/chat/route.ts:7-19`) calling `openai.chat.completions.create`, plus indirect prompt injection where untrusted `ticket?.body` is interpolated directly into the `system` message.
