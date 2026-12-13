# d6e.ai API contract

The canonical user API contract is [`d6e.ai/docs/architecture/contracts/d6e-cli-user-api.v1.json`](https://github.com/d6e-ai/d6e.ai/blob/34a277f382396ce7bc5cabf34fa50b5b5db75428/docs/architecture/contracts/d6e-cli-user-api.v1.json), inspected at `d6e-ai/d6e.ai` commit `34a277f382396ce7bc5cabf34fa50b5b5db75428`. This repository keeps a [pinned copy](contracts/d6e-cli-user-api.v1.json) for tests. Review upstream changes before replacing it.

## Authentication and errors

- Resource base path: `/api/v1`; JSON request/response bodies.
- Resource requests carry `Authorization: Bearer <access token>`. The access token has one audience, `d6e-cli`, and identifies the user through `sub`. Refresh tokens and multiple-audience tokens are rejected by these routes.
- d6e.ai resolves live membership and role for each organization and franchise request. Inaccessible or foreign organization resources return `404`.
- Errors contain string `error` and `message` fields. Preserve `X-Request-Id` when reporting a failed request. Responses are `private, no-store`.

The OAuth token endpoint `/api/v1/auth/token` is specified by d6e.ai's route code rather than the resource contract JSON. It accepts JSON or form-encoded string fields. Both authorization-code and refresh-token grants return `access_token`, `refresh_token`, `token_type=Bearer`, and `expires_in`; currently `expires_in` is 3600 seconds. A public-client request must omit `client_secret`.

## Personal profile

| Command | HTTP operation | Contract |
| --- | --- | --- |
| `d6e personal show` | `GET /api/v1/me` | Returns `user.id`, `email`, `name`, `updatedAt`. |
| `d6e personal update --name NAME` | `PATCH /api/v1/me` | Sends only `{ "name": "..." }`; server trims it and requires 1-100 characters. |

## Organization operations

`d6e organization list|show|create|update` use the corresponding organization endpoints. Name changes require owner or admin. Organization identifiers are UUIDs, validated before constructing a route path.

`d6e organization profile show|update` use profile GET/PATCH. Update first reads the current profile and sends its `ETag` as `If-Match`; omitted fields are preserved, explicit `null` clears a field, and a stale version returns `409` without an automatic retry. An absent profile has version `0`. The CLI treats a missing GET `ETag` as a protocol error. Server `428` responses are surfaced with their API code and request ID.

`d6e organization auth-client list|show|create|update|revoke|rotate-secret` uses the v1 Auth Client operations. The canonical rotation endpoint is `POST /api/v1/organizations/{organizationId}/auth-clients/{clientId}/secret` with `{}`. `revoke` sends exactly `{ "status": "inactive" }` through PATCH; physical deletion is not exposed. An Auth Client may be addressed by UUID or its generated `d6e_` client ID.

`d6e organization service-key list|create|revoke` manages organization-scoped M2M service API keys (`d6em_...`) via `/api/v1/organizations/{organizationId}/service-keys`. Creation requires `--name`, at least one `--scope` (`organizations:write`, `billing:read`, `deployments:read`, `deployments:write`), optional mutually exclusive `--expires-at` or `--expires-in-days`, and `--secret-output`. Plaintext `apiKey` is disclosed once; list and revoke never expose secret values.

`d6e organization deployment list|show|create|cancel|dispatch` manages cloud-agnostic BYOC/OEM instance deployments via `/api/v1/organizations/{organizationId}/deployments`. `create` requires `--product` (`bots`, `d6e`, `signkit`), `--name`, and `--secret-output` so one-time `bootstrap` artifacts (tokens, `installCommand`, `cloudInit`, and optional `botsEnrollmentToken`), provisioned `authClient` credentials, and `sshSetup.ephemeralPrivateKeyPem` never leak to ordinary stdout. `dispatch` reads an optional PKCS#8 PEM private key from `--ephemeral-private-key-file` (file or `-` for stdin) rather than CLI argv and expects `202 Accepted`.

`d6e organization billing show` (`GET /api/v1/organizations/{organizationId}/billing`, optional `--period YYYY-MM`) and `d6e organization billing settings show|update` (`GET`/`PATCH /api/v1/organizations/{organizationId}/billing/settings`) inspect monthly billing summaries and manage overage flags and USD micro limits (decimal strings or `null` via `--clear-*`). `billingSuspended` is read-only.

## Franchise operations

`d6e franchise service-key list|create|revoke` manages franchise-scoped M2M service API keys (`d6em_...`) via `/api/v1/franchise/{franchiseId}/service-keys` using the same one-time `--secret-output` mechanism as organization service keys.

`d6e franchise managed-org list|link` lists (`GET`) and links (`POST`) customer organizations managed by a franchise via `/api/v1/franchise/{franchiseId}/managed-organizations`.

## One-time secrets and exclusions

Auth Client `create`/`rotate-secret`, service key `create`, and deployment `create` require an explicit `--secret-output` destination prepared before the mutation. Secrets are excluded from ordinary JSON output, errors, and logs. See the [Auth Client secret output decision](decisions/2026-09-24-auth-client-secret-output.md) and the [service key and deployment secret output decision](decisions/2026-12-13-service-key-and-deployment-secret-output.md).

The contract excludes organization deletion/status changes, membership/invitation management, tax ID mutation, and Auth Client deletion. A CLI operation must not infer authority from JWT display claims or from a cached membership list.
