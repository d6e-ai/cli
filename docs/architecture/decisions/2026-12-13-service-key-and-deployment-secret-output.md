# ADR: Reuse explicit secret output for service keys and deployment artifacts

Date: 2026-12-13
Status: Accepted

## Context

`d6e-ai/d6e.ai` exposes M2M service API key creation (`POST /api/v1/franchise/{franchiseId}/service-keys` and `POST /api/v1/organizations/{organizationId}/service-keys`) and instance deployment creation (`POST /api/v1/organizations/{organizationId}/deployments`). Both return one-time sensitive credentials that cannot be retrieved again:

- Service key creation discloses plaintext `apiKey` (`d6em_...`) once.
- Deployment creation discloses one-time `bootstrap` artifacts (`bootstrapToken`, `callbackToken`, `installCommand`, `cloudInit`, and auto-issued `botsEnrollmentToken`), optional provisioned `authClient.clientSecret`, and optional `sshSetup.ephemeralPrivateKeyPem`.

Printing these values to stdout by default would expose them to agent transcripts and terminal logs, while failing to write a file after the POST would lose one-time credentials.

## Decision

Extend `PreparedSecretOutput` (introduced in [2026-09-24-auth-client-secret-output.md](2026-09-24-auth-client-secret-output.md)) to require `--secret-output <NEW_FILE_OR_DASH>` on:

- `d6e franchise service-key create`
- `d6e organization service-key create`
- `d6e organization deployment create`

Before issuing the POST request, the CLI reserves the target file with `O_CREAT | O_EXCL` and mode `0600` on Unix (or accepts explicit `-` for stdout).

- For service key file output, the file receives `{ "id", "keyPrefix", "apiKey" }` and stdout receives `{ "serviceKey", "secretOutput" }` with no plaintext key.
- For deployment file output, the file receives `{ "deploymentId", "bootstrap", "authClient", "sshSetup" }` and stdout receives `{ "deployment", "secretOutput" }` with no bootstrap tokens, client secrets, or private keys.
- All secret response types implement `Deserialize` only (no `Debug` or `Serialize`) and store secret strings in `secrecy::SecretString`.
- Secret-bearing POST operations read raw response bytes (`Zeroizing<Vec<u8>>`) before decoding. If a `2xx` response has an unexpected JSON shape, the CLI keeps the reserved `0600` file, writes the raw payload into it for local recovery, and exits with a non-retryable `secret_decode_error` (exit code 8) without leaking the secret to stderr.
- List, show, revoke, cancel, and dispatch responses deserialize metadata types that omit all secret fields.
- Sensitive input material (`--bots-enrollment-token-file` on `deployment create` and `--ephemeral-private-key-file` on `deployment dispatch`) is read with bounded size limits from a file or `-` (stdin) rather than process arguments.
