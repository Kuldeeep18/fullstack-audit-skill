# Security Policy

## Reporting a vulnerability in this skill

If you find a security problem in the skill itself (for example in
`recon.py`, `browser_check.mjs`, or the instructions in `fullstack-audit/`),
please report it privately instead of opening a public issue.

1. If this repository has private vulnerability reporting enabled, go to the
   **Security** tab and click **Report a vulnerability**.
2. Otherwise, contact the maintainer, @Kuldeeep18, through their GitHub
   profile and share the details privately.

Please include:

- What the problem is and which file or step is affected
- Steps to reproduce it
- The impact you expect, and a suggested fix if you have one

We will review reports as quickly as we can and let you know what we decide.

## Intentionally vulnerable test fixtures

The apps under `fullstack-audit/evals/*/files/` are **intentional test
fixtures**. They contain deliberately planted vulnerabilities (such as SQL
injection, IDOR, XSS, and missing access rules) so the skill can be tested
against known bugs.

- These are not real security problems, so please don't report them.
- Every key and secret in them is fake.
- Don't deploy these apps anywhere.
- Never put a real secret anywhere in this repository.

`.github/secret_scanning.yml` excludes these fixtures from GitHub secret
scanning.

## Scope

Only use this skill on code and environments you own or are authorized to
test.
