# Hardened Raiffeisen Serbia transaction exporter

This is a security-hardened fork of
[`savely-krasovsky/raiffeisen-retail-api`](https://github.com/savely-krasovsky/raiffeisen-retail-api),
pinned to audited upstream commit
[`1fad8f28d81bd0451935498e8ae6446f70013f8c`](https://github.com/savely-krasovsky/raiffeisen-retail-api/commit/1fad8f28d81bd0451935498e8ae6446f70013f8c).

It exports booked and pending transactions from Serbian retail accounts into one private local JSON snapshot. It is unofficial, uses Raiffeisen Online's undocumented internal endpoints, and always requires you to approve a login notification in Moja mBanka.

## Security position

This fork is designed for a short-lived, local, read-only workflow:

- credentials are read from macOS Keychain or a Linux user-scoped systemd encrypted credential, never command-line flags, environment-variable values, `.env` files, or source code;
- every run requires push 2FA and refuses a login flow that does not request it;
- the HTTP transport permits only HTTPS requests to exactly `rol.raiffeisenbank.rs` on the default TLS port;
- environment proxies and off-host redirects are disabled;
- authentication response bodies and SignalR payloads are not logged;
- untyped bank responses are parsed fail-closed with row, type, amount, date, and duplicate-ID validation;
- full account numbers, balances, raw bank transaction IDs, and credentials are not written to the snapshot;
- output is atomically replaced in a `0700` directory as a `0600` file.

The library contains no payment methods. However, Raiffeisen has not documented the resulting web session as read-only. Treat the session as carrying the authority of your normal Raiffeisen Online login and never approve an unexpected push notification.

## Requirements

- macOS with an enabled login Keychain and FileVault recommended; or
- Linux with `/usr/bin/systemd-creds` from systemd 256 or newer and full-disk encryption recommended;
- current patched Go 1.25 or newer;
- activated Raiffeisen Online and Moja mBanka push authentication.

## Build from the reviewed source

Clone your fork and check that the expected branch/commit is selected. Then build locally:

```bash
go test ./...
go vet ./...
go test -race ./...
go build -trimpath -o ./raiffeisen-sync ./cmd/raiffeisen-sync
./raiffeisen-sync version
```

The version command must print audited upstream commit `1fad8f28d81bd0451935498e8ae6446f70013f8c`.

Do not download an unreviewed binary or automatically build the latest upstream `master`.

## Store credentials safely

Run the interactive credential setup once:

```bash
./raiffeisen-sync credential-setup
```

On macOS, the command delegates two hidden prompts to Keychain. On Linux, it reads only from `/dev/tty` with echo disabled, confirms the password, and pipes one binary bundle directly to `systemd-creds`. The Linux ciphertext is user- and machine-scoped, purpose-named, and atomically stored as a private file. The default `auto` encryption mode fails if neither a TPM2 key nor a persistent systemd host key is available; this project does not permit null-key or plaintext fallbacks.

Neither value is passed through the process argument list or environment. Linux requires systemd 256 because that release introduced user-scoped credential encryption. Older distributions are deliberately unsupported rather than downgraded.

Do not paste credentials, PINs, activation codes, or push contents into a terminal command, GitHub issue, log, or AI chat.

## First sync

Start with a short range and watch the Moja mBanka notification carefully:

```bash
./raiffeisen-sync sync --from 01.07.2026 --to 16.07.2026
```

The default range is the last 14 days. A range over 12 months is rejected. The default output is one of:

```text
Linux: ~/.local/state/raiffeisen-sync/transactions.json
macOS: ~/Library/Application Support/raiffeisen-sync/transactions.json
```

The command prints only account counts, masked last-four references in errors, and the output location. It does not print balances or transactions.

Before trusting automation, compare the first snapshot against Raiffeisen Online for:

- first and last transaction dates;
- number of booked and pending rows;
- signs and amounts for income, card payments, transfers, and currency exchange;
- every currency/account you expect.

## Scheduling

After a successful manual comparison, use the template for your platform:

- macOS: adapt [`docs/launchd.example.plist`](docs/launchd.example.plist).
- Linux: inspect [`docs/systemd-user.example.service`](docs/systemd-user.example.service) and [`docs/systemd-user.example.timer`](docs/systemd-user.example.timer), then install them entirely from a terminal:

  ```bash
  install -Dm755 ./raiffeisen-sync "$HOME/.local/bin/raiffeisen-sync"
  install -d -m700 "$HOME/.local/state/raiffeisen-sync"
  install -Dm600 docs/systemd-user.example.service "$HOME/.config/systemd/user/raiffeisen-sync.service"
  install -Dm600 docs/systemd-user.example.timer "$HOME/.config/systemd/user/raiffeisen-sync.timer"
  systemctl --user daemon-reload
  systemctl --user enable --now raiffeisen-sync.timer
  systemctl --user list-timers raiffeisen-sync.timer
  ```

The Linux service asks systemd to decrypt the encrypted bundle into a private, non-swappable service credential at activation. The CLI reads that credential file; the environment contains only systemd's directory path, never the secret. The templates contain no credentials and start a short-lived sync once per day. Each scheduled run still waits up to three minutes for your explicit Moja mBanka approval.

Do not configure automatic retries that generate repeated push notifications. Never approve a push unless you expected that scheduled run.

## Output schema

`transactions.json` is a complete snapshot for the requested range. Each account contains:

- an opaque local account ID and the last four account digits;
- currency and separate booked/pending counts;
- transactions sorted by bank-local timestamp;
- opaque transaction IDs, status, amount, currency, merchant/place, and available descriptions.

Pending transaction IDs are stable fingerprints within a snapshot, not bank-issued IDs. A downstream importer must reconcile pending operations when their final booked operation appears. This fork intentionally does not push into Actual Budget or another remote service.

## Known limits

- This is not an official API integration or regulated AISP connection.
- Bank response schemas and endpoint behavior can change without notice.
- Raiffeisen does not publish pagination/completeness guarantees for these internal calls.
- Live login, systemd credential decryption, and bank schema semantics cannot be tested in public CI; CI does compile and test both Linux and macOS implementations.
- The snapshot is not an authoritative accounting record; bank statements remain authoritative.
- The bank's permission and liability position for personal automation is not confirmed. Ask Raiffeisen for written confirmation before relying on it continuously.

Any parse, validation, login, or write failure stops the run and leaves the previous complete snapshot in place.

## Security review and reporting

See [`SECURITY.md`](SECURITY.md) for the supported branch, disclosure process, and remaining trust boundary. The original pre-hardening review is maintained separately from this repository.

## License

MIT. The original copyright and license are preserved in [`LICENSE`](LICENSE).
