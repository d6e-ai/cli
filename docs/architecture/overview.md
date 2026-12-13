# D6E CLI architecture

`d6e` is a Rust CLI for a signed-in person to manage their D6E profile, organizations, and franchises. It is designed for AI agents to invoke ordinary commands without receiving OAuth tokens. The CLI calls `d6e.ai` directly; it does not add a plugin host or a separate management API key.

## Boundaries

- `d6e auth` owns interactive login, local credentials, token refresh, status, and local logout.
- `d6e personal` reads the current user and changes that user's name through `/api/v1/me`. No user ID is accepted from the command line.
- `d6e organization` manages organizations the current user may access, including billing profiles, Auth Clients, M2M service keys, instance deployments, and billing summaries/settings. The server checks current membership and role on every request; CLI-side checks are only for usability.
- `d6e franchise` manages franchise-scoped M2M service keys and franchise-linked managed organizations. The server checks franchise owner/admin or platform-admin authority on every request.
- Instance/workspace and skill commands are separate phases. They do not change this authentication boundary.

## Components

1. The command parser (`src/cli.rs`) validates options and selects an operation.
2. The authentication component (`src/auth.rs`, `src/token_store.rs`) obtains an access token from a local login or refreshes it using the OS keyring.
3. The API client (`src/client.rs`) sends the access token as `Authorization: Bearer` to `d6e.ai`, parses the documented response, and preserves `X-Request-Id` for diagnostics.
4. Command handlers (`src/personal.rs`, `src/organization.rs`, `src/auth_client.rs`, `src/service_key.rs`, `src/franchise.rs`, `src/deployment.rs`, `src/billing.rs`) map API objects to a stable JSON result or structured error.
5. One-time secret output (`src/secret_output.rs`) reserves a `0600` file (or explicit `-` stdout) before mutating requests for Auth Client secrets, M2M service keys, and deployment bootstrap artifacts.

See [authentication.md](authentication.md) for the login sequence and [api-contract.md](api-contract.md) for the resource contract. The decisions are recorded in [PKCE public client](decisions/2026-09-24-pkce-public-client.md), [local credential storage](decisions/2026-09-24-local-credential-storage.md), [one-time Auth Client secret output](decisions/2026-09-24-auth-client-secret-output.md), and [service key and deployment secret output](decisions/2026-12-13-service-key-and-deployment-secret-output.md).
