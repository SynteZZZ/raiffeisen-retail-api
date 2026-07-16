# Security policy

## Supported code

Only the latest commit on this fork's `master` branch is intended to be supported after a reviewed pull request is merged. Builds from upstream branches, unreviewed commits, third-party binaries, or modified dependency graphs are outside this security claim.

## Reporting a vulnerability

Do not open a public issue containing credentials, bank responses, account numbers, transaction data, session tickets, cookies, or push-authentication content.

Use GitHub's private vulnerability reporting feature for this repository. If it is unavailable, open a public issue containing only a request for a private contact channel and no sensitive details.

If you believe real Raiffeisen credentials or a live session were exposed:

1. stop the exporter;
2. change the Raiffeisen Online password from an official bank application;
3. on macOS, remove the two `io.github.syntezzz.raiffeisen-sync.*` Keychain items; on Linux, remove `~/.config/raiffeisen-sync/credentials/credentials.cred`;
4. contact Raiffeisen through its official contact details if an unauthorized login or transaction may have occurred.

## Security properties

- HTTPS is restricted to `rol.raiffeisenbank.rs:443`.
- Environment proxies and off-host redirects are disabled.
- Push 2FA is mandatory for each fresh process.
- Credentials are obtained from macOS Keychain or a Linux systemd user credential and are not accepted through CLI flags or environment-variable values.
- Linux setup requires systemd 256+, user- and machine-scopes the encrypted bundle, embeds a fixed purpose name, uses private atomic storage, and has no null-key or plaintext fallback.
- Output is an atomic local snapshot with private POSIX permissions.
- Parsers reject schema drift and partial invalid records.
- The current source has no payment endpoint or method.

## Trust boundary and exclusions

This repository cannot guarantee that the authenticated Raiffeisen Online session is technically read-only. It cannot protect against a compromised operating system, unlocked Keychain, compromised Linux user or systemd host/TPM key, malicious replacement binary, compromised Go toolchain/dependency, bank-side compromise, or user approval of an unexpected push.

The bank endpoints are undocumented. A successful command does not independently prove that the bank returned every transaction. Users must reconcile snapshots with official bank records.
