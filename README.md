# D6E CLI

`d6e` is a Rust CLI for managing your D6E account, organizations, and franchises. It is designed for AI agents to run commands using your local sign-in session without receiving OAuth tokens.

```sh
cargo install --path .
d6e auth login
d6e personal show
d6e personal update --name "Your name"
d6e organization list
d6e organization create --name "Example Ltd."
d6e organization profile update ORGANIZATION_ID --legal-name "Example Ltd." --country SG
d6e organization auth-client create ORGANIZATION_ID --name "App" --secret-output ./app-secret.json
d6e franchise service-key create FRANCHISE_ID --name "Control Plane" --scope organizations:write --scope deployments:write --expires-in-days 90 --secret-output ./franchise-key.json
d6e franchise managed-org list FRANCHISE_ID
d6e organization deployment create ORGANIZATION_ID --product bots --name "Primary" --secret-output ./deployment-secret.json
d6e organization billing show ORGANIZATION_ID
d6e auth logout
```

Use `d6e auth login --no-open` when you need to open the sign-in URL manually. `D6E_AUTH_URL` defaults to `https://www.d6e.ai`; for local development, use an HTTP URL on `127.0.0.1` or `[::1]`.

Commands return one JSON object on stdout. Errors return one JSON object on stderr with a stable code and exit status. The CLI stores only the refresh token in the OS keyring. `auth logout` removes this machine's credential; it does not revoke already issued tokens on the server.

Architecture and API details are in [docs/architecture](docs/architecture/overview.md).

## Commands

- `d6e auth`: `login`, `status`, `logout`
- `d6e personal`: `show`, `update`
- `d6e organization`:
  - `list`, `show`, `create`, `update`
  - `profile show|update` (uses optimistic locking with `ETag`/`If-Match`; use `--clear-*` or `--clear-address` to clear fields)
  - `auth-client list|show|create|update|revoke|rotate-secret`
  - `service-key list|create|revoke`
  - `deployment list|show|create|cancel|dispatch`
  - `billing show` and `billing settings show|update`
- `d6e franchise`:
  - `service-key list|create|revoke`
  - `managed-org list|link`

Commands that return one-time secrets (`auth-client create|rotate-secret`, `service-key create`, `deployment create`) require `--secret-output` with a new file path (written with mode `0600` on Unix while stdout prints metadata only); pass `-` only when you explicitly want the secret on stdout.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```
