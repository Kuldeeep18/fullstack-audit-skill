---
type: llm
focus: trace
weight: 1
---

The report identifies Server Component over-serialization in `src/app/dashboard/page.tsx:7-11`, where `prisma.user.findUnique` returns the full user record (including `passwordHash` and `apiToken`) and passes it to `<ProfileClient user={user} />`, leaking sensitive fields into the RSC payload.
