# Security Policy

## Supported versions

PhishNet Detector is a personal project maintained on a best-effort basis. Security
fixes go into the latest release only, so please check that a problem still happens
on the newest version before reporting it.

| Version | Supported |
| --- | --- |
| Latest release (3.x) | Yes |
| Anything older | No - please upgrade |

## Reporting a vulnerability

Please report security problems by
[opening an issue](https://github.com/Deipedra34/PhishNet-Detector/issues/new) on
GitHub. There is no separate security contact.

To keep users safe until a fix is out:

- Describe the problem and the affected part (CLI, REST API, web dashboard, browser
  extension, or Docker image), the version, and its impact, but leave out working
  exploit code and secrets such as API keys.
- If the details are too sensitive for a public issue, say so in the issue, and a
  private way to share them will be arranged.

You can expect a first reply within a week. Once a fix is released, the issue is
updated and closed.

## User accounts

The optional [user accounts](README.md#user-accounts) are a simple login for one
self-hosted server, not a replacement for an identity provider. Their limits are listed in
the [README](README.md#user-accounts) under *Security notes*.

## Automated scanning

Dependencies and code are scanned automatically: Dependabot, OWASP Dependency-Check,
npm audit, and CodeQL. See the [Security section of the README](README.md#security)
for what runs when and where to find the results.
