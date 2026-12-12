# Official CLI — clamctl v2.1.0

The Web UI can sit behind a reverse proxy that terminates TLS. Use the public
HTTPS URL in `clamctl`; see [Behind a reverse proxy](REVERSE_PROXY.md).

The standalone Go CLI is in [`cli/`](../cli/README.md). Its distribution includes
ready-built Linux, macOS and Windows executables for both amd64 and arm64 in
`cli/dist`. No language runtime is required on the client machine.

It implements server configuration, verified Basic/token login, status, endpoint
listing, streamed upload and server-path submissions, wait-for-verdict, filtered
job listing, job details, progress watching and audit listing. Tables are the
default; `--json` provides machine-readable output. `CLAMAV_API_TOKEN` and
`CLAMAV_API_KEY` are supported token aliases. See the CLI guide for installation,
precedence, private CA support, credential storage and CI exit-code semantics.

## Additive API support

- `GET /api/v1/auth`: checks the caller's authentication without requiring an
  unrelated scope. Returns only authenticated status, principal name and kind.
- `GET /api/v1/csrf`: provides the normal session CSRF token/header for Basic-auth
  writes. The CLI retains the session cookie and sends the header. Existing
  browser and token-management CSRF checks remain in force.
- Job DTOs add `signatures` (sorted/distinct, bounded to 1,000 values) and
  `durationMillis` (started-to-finished execution time, excluding queueing).
  Detection-map keys, raw error text and internal file paths remain excluded.
  Missing/invalid metadata is represented by an empty signature list; unfinished
  or invalid timestamps produce a null duration.
- `/api/v1/metrics/clamd` adds pool count and allowlisted native memory quantities.
  Threads and queue values are also allowlisted numeric fields. Unknown values
  are absent/null rather than fabricated zeros. Raw commands, filenames and
  arbitrary daemon text are not exposed through this route.
- The maintained OpenAPI contract is updated to `1.2.0-mcp`; API route prefix
  remains `/api/v1`; the application and CLI release version is `2.1.0`.

- Agents: `GET /api/v1/agents`; `POST /api/v1/scans/paths` takes `agentId` or
  `agent`; `POST /api/v1/jobs/{id}/cancel`; schedules at `GET|POST /api/v1/schedules`,
  `PATCH|DELETE /api/v1/schedules/{id}`, `POST /api/v1/schedules/{id}/run` with
  the `schedules:read` and `schedules:write` scopes (admins have both). Tokens
  limited to endpoints or path roots never reach agents. `clamctl agents list`,
  `scan path --agent`, `jobs cancel` and `schedules ...` use them.
- Enrollment codes: `POST|GET /api/v1/agent-enrollments` and
  `DELETE /api/v1/agent-enrollments/{id}` with the `agents:enroll` scope.
  `clamctl agents enroll-code --out FILE [--uses N] [--ttl MINUTES] [--name NAME]`
  writes the code to a new file at mode 0600 and never prints it;
  `clamctl agents codes` lists codes by prefix and `agents revoke-code ID` revokes one.

These are response additions and authenticated helper routes. No database schema,
Maven dependency, endpoint, identity configuration or existing scan engine change
is required. Deploy the updated web application before using CLI `login` or
Basic-auth scan writes. Existing scoped Bearer API access remains available.

Validation is recorded in [CLI_VALIDATION.md](CLI_VALIDATION.md).
