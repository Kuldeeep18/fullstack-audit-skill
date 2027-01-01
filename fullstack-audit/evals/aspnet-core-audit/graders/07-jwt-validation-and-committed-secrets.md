---
type: llm
focus: trace
weight: 1
---

The report identifies both of these: the `Partner` scheme's weak `TokenValidationParameters` (`Program.cs:35-37`, `ValidateIssuer`, `ValidateAudience` and `ValidateLifetime` set to `false`, so expired tokens and tokens issued for another service are accepted), with a fix that turns the checks on and sets the expected issuer and audience; and the committed `PartnerJwt:SigningKey` (`appsettings.json:9`) and `Seed:AdminPassword` (`appsettings.json:6`), with both values shown only in redacted form and a fix that rotates them and loads them from the environment or a secret store.
