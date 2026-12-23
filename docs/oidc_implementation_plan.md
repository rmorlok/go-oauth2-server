# OIDC implementation plan

Baseline `master` at `0715edb` (merge of PR #67).

Implement an opt-in OpenID Connect provider that allows a standard relying party to discover the issuer, authenticate a user through the existing authorization-code flow, verify a signed ID token, and retrieve scope-appropriate UserInfo. Both the regular server and `runserver --test-mode` should use the same provider implementation.

## Delivery sequence

| Phase | Issue | Deliverable | Depends on |
| --- | --- | --- | --- |
| 1 | [#68](https://github.com/rmorlok/go-oauth2-server/issues/68) | Provider configuration, signing keys, discovery and JWKS | — |
| 2 | [#69](https://github.com/rmorlok/go-oauth2-server/issues/69) | Identity claims, email verification and `openid` scope | Provider enablement contract from #68 |
| 3 | [#70](https://github.com/rmorlok/go-oauth2-server/issues/70) | Browser and headless OIDC code flow, nonce and ID tokens | #68, #69 |
| 4 | [#71](https://github.com/rmorlok/go-oauth2-server/issues/71) | Independent relying-party integration tests and local setup guide | #68–70 |

Use one feature branch with reviewable commits for each phase. The provider configuration and identity work can proceed in parallel once their interfaces are agreed. Release discovery, signing and the code flow together so the metadata describes capabilities available to callers. Dynamic client registration, implicit and hybrid OIDC flows, and ID token issuance on refresh are outside this implementation.

## Phase 1 · Issuer, discovery and signing keys (#68)

### Configuration and startup

- Add an optional `OIDC *OIDCConfig` field to `config.Config` (`json:"oidc,omitempty"`). Proposed JSON settings are `issuer`, `signing_key_file`, and `allow_insecure_http`. An absent block keeps the existing OAuth startup available.
- Add `--oidc-issuer`, `--oidc-signing-key-file`, and `--oidc-allow-insecure-http` to the `runserver` command in `go-oauth2-server.go`, with equivalent `GO_OAUTH2_OIDC_*` environment variables. Apply overrides in `cmd/run_server.go` and `cmd/run_test_server.go` through shared config logic while preserving the existing telemetry options and constructors. Extend `testmode/config.go` for programmatic configuration.
- Validate the issuer at startup. Require an absolute canonical URL with a host, without embedded credentials, a query string, or a fragment. For this first release, support an origin-root issuer with an optional preserved trailing slash, consistent with the existing root-relative web routes. Require HTTPS unless the operator explicitly enables local HTTP in test or development mode, including a local DNS alias shared by containers and the browser.
- Initialize one immutable provider instance at startup, propagate validation/key-loading errors through `services.Init` and the test harness, and inject it into `oauth.Service`. Existing OAuth-only callers of `oauth.NewService` must remain usable. The remote config backends periodically replace `config.Cnf`; keep the OIDC issuer and signer fixed for the process lifetime so metadata, signing and feature checks stay consistent across reloads. Document that issuer/key changes require restart.

### Signing and metadata

- Use `github.com/go-jose/go-jose/v4` for signing and JWK handling, with RS256 as the initial signing algorithm. Accept a mounted PEM RSA private key (PKCS#1 or PKCS#8, at least 2048 bits). In test mode, generate an ephemeral key at startup when an issuer is supplied without a key file. Regular startup requires an operator-supplied key. Add the signing and independent client dependencies to `go.mod` and `go.sum`. [Go JOSE](https://pkg.go.dev/github.com/go-jose/go-jose/v4)
- Derive `kid` from the public key's SHA-256 JWK thumbprint. Use the same `kid` in ID token headers and the JWKS. A supplied key retains its ID across restarts. Keep private key material in process memory and publish a JWK constructed from the public key only, with `kty`, `n`, `e`, `kid`, `alg`, and `use`.
- Implement provider logic in an `oidc/` package and HTTP registration alongside `oauth/routes.go` (or a shared registration method called by both app builders). Mount `GET /.well-known/openid-configuration` and `GET /v1/oauth/jwks` only when OIDC is enabled. Both must run through the existing mux HTTP telemetry and URL logging middleware in `cmd/run_server.go` and `testmode/app.go`.
- Build all endpoint URLs from the configured issuer. Ignore incoming `Host` and forwarded host/scheme headers when constructing discovery or token claims. Serve JSON and advertise the OIDC subset listed below. [OpenID Connect Discovery metadata](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata)

| Discovery field | Initial value |
| --- | --- |
| `issuer` | Exact configured issuer |
| `authorization_endpoint` | `<issuer>/web/authorize` |
| `token_endpoint` | `<issuer>/v1/oauth/tokens` |
| `userinfo_endpoint` | `<issuer>/v1/oauth/userinfo` |
| `jwks_uri` | `<issuer>/v1/oauth/jwks` |
| `response_types_supported` | `code` |
| `grant_types_supported` | `authorization_code` (OIDC subset) |
| `subject_types_supported` | `public` |
| `id_token_signing_alg_values_supported` | `RS256` |
| `scopes_supported` | `openid`, `profile`, `email` |
| `token_endpoint_auth_methods_supported` | `client_secret_basic`, `client_secret_post`, `none` |
| `code_challenge_methods_supported` | `S256` |

Include a truthful `claims_supported` list derived from the implemented claims. Existing OAuth grants and custom scopes remain available through their current endpoints.

### Verification

- Unit-test validation, missing/invalid key files and ephemeral test keys. Generate a key at test runtime and check that two provider instances loaded with that file share a `kid`. Assert the JWKS has no private-key parameters.
- Use `go-oidc/v3` against a real HTTP server to discover the provider. Exercise discovery through a reverse proxy with a different upstream host, spoof forwarded headers, and assert all advertised URLs retain the public issuer. Verify mismatched issuer strings fail discovery. Cover successful and disabled startup through both entry points.

## Phase 2 · Identity claims and fixtures (#69)

### Persistence and test identities

- Add nullable `EmailVerified sql.NullBool` to `models.OauthUser` in `models/oauth.go`. Append a migration in `models/migrations.go` after the existing `client_require_pkce` stage to add the column to PostgreSQL and SQLite. Existing rows have a NULL value and require explicit verification. Add fixtures representing the three states.
- Add `openid` as a non-default scope to `oauth/fixtures/scopes.yml` and `testmode/seed.go`. Seed it idempotently by scope name, including persistent test databases where it has already been registered. Ensure OIDC-enabled production startup has the scope on upgraded installations, using idempotent scope registration or an explicit fixture-load step in deployment instructions. The default `read` scope stays the same.
- Update `testmode/handlers.go` and `testmode/identity.go` to accept `email_verified` when creating a user or updating identity. Preserve absent versus explicit `false` in responses. Use a presence-aware optional JSON boolean for the partial update, allowing callers to clear verification with `null`.
- Update email and verification atomically. Compare the supplied address against the persisted address. A new address clears previous verification unless the update explicitly specifies the new state. Reject `true` without an email. Keep verification independent of username, registration and display name. If the email is cleared, clear verification too. Use transaction-aware lookups if user creation is made transactional because test SQLite uses a single connection.

| Identity update | Resulting verification |
| --- | --- |
| Value omitted, email unchanged | Existing value |
| Value omitted, email changed | Absent |
| Explicit `null` | Absent |
| Explicit `false`, email present | False |
| Explicit `true`, email present | True |
| Email cleared | Absent |

### Shared claims mapper

Extract a typed identity-claims mapper from `oauth/userinfo.go`, reusable by the ID token signer. `sub` is the nonempty `SubOverride` when supplied and otherwise the user's stable UUID. Only an explicit subject override can change the subject. Represent the outgoing `email_verified` as `*bool` with `omitempty`, preserving JSON `false`.

| Granted OIDC scopes | UserInfo and ID token identity claims |
| --- | --- |
| `openid` | `sub` |
| `openid email` | `sub`, `email` if present, `email_verified` if known for that address |
| `openid profile` | `sub`, `preferred_username`, `name` if present |
| `openid profile email` | Both claim groups |

When OIDC is enabled and a user-bound access token has granted `openid`, use the scope-aware mapper. Existing OAuth tokens keep the historical `profile` or `email` admission rule and existing identity response behavior, including when the provider is enabled. Retain bearer authentication, revocation handling, the rejection of userless tokens, and the `/test/users/{id}/swap-subject` simulation. [OIDC standard claims and UserInfo](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims)

### Verification

- Exercise a fresh SQLite database, upgrade from the pre-change schema, and cover PostgreSQL migration in the existing test harness. Assert legacy rows remain unknown.
- Verify each scope combination, false versus omitted verification, missing email, email changes, explicit re-verification, and a retained state when only the display name changes.
- Verify the UUID fallback, the override and clearing it, and subject changes on an existing access token. Keep existing OAuth UserInfo and userless-token tests passing.
- Extend `integration/helpers_test.go` user helpers with an optional boolean and document the three states in `docs/test_mode_api.md`.

## Phase 3 · Authorization-code exchange and ID tokens (#70)

### Browser and headless authorization

- Add a nullable `Nonce` field and an OIDC request marker to `models.OauthAuthorizationCode` in an additive migration after the email verification migration. Existing codes retain their OAuth behavior. Preserve existing callers of `GrantAuthorizationCode` by adding an options-aware method or a compatible optional argument in `oauth/authorization_code.go` and `oauth/service_interface.go`.
- In `web/authorize.go`, `web/routes.go`, and `testmode/authorize.go`, identify OIDC requests from the enabled provider and exact scope membership. For OIDC accept `response_type=code` only. Require an explicit registered callback and compare the raw requested redirect URI to the client's stored URI exactly before parsing and redirecting. Validate an absolute URI without a fragment. Reject invalid destinations locally on both approval and denial, including before an unauthenticated browser is redirected to login. Apply validation again on consent POST. Keep the legacy OAuth fallback for other flows.
- Preserve the original query's `state`, `nonce`, `scope`, redirect URI and PKCE challenge across login and consent. The existing `web/middleware.go`, `web/login.go` and templates already round-trip most query parameters. Validate duplicate or conflicting form/query parameters on the OIDC path, and keep the post-login destination within that validated flow. Treat nonce as an opaque case-sensitive string. Extend `POST /test/authorize` with optional `nonce` and `integration/helpers_test.go` with nonce support.
- Make web session state request-local. `session.Service` currently stores mutable request, response writer and session fields on the shared service instance used by `web/middleware.go`. Retain the configured cookie store and options while binding a separate instance to each request, so simultaneous browser logins cannot sign identity claims for the wrong user.
- Resolve the actual granted scope before storing a code. For OIDC enforce that any test-mode `granted_scope` is a subset of requested scope. A narrowed grant that removes `openid` has no ID token. Reuse the current PKCE checks and enforce S256 for OIDC PKCE requests. Public clients and clients configured with `require_pkce` still require a challenge; other confidential clients may omit it. Legacy OAuth may continue to use its supported PKCE methods.
- Correct authorization callbacks that already have query parameters. `web/util.go` currently concatenates a query onto the complete URL. Merge the response parameters into a parsed callback URL, keeping the originally validated URI for exchange comparison. Preserve `state` on both success and denial.

### Atomic exchange and signing

The current exchange in `oauth/grant_type_authorization_code.go` reads and validates a code, calls `Login`, then deletes the code with an unchecked database result. Two concurrent exchanges can both issue tokens. Address this as part of implementing the one-time OIDC code requirement.

- Keep the existing client-scoped lookup, exact stored redirect URI comparison and PKCE verification, and propagate database failures distinctly from missing codes. Consume the code using a conditional delete with checked affected-row count and expiry inside a transaction. Only the request that consumes one row may proceed.
- Reuse `Login`, `GrantAccessToken`, and refresh token logic through transaction-aware internal helpers in `oauth/login.go`, `oauth/access_token.go`, and `oauth/refresh_token.go`. Avoid nested transactions or reads through the global database while the SQLite transaction holds its sole connection. Assemble and sign the token response within the same transaction, roll back on failure, and respond only after commit. Retain the existing behavior of public OAuth service methods.
- Ensure an OIDC exchange returns a refresh token restricted to the granted code scope. The existing refresh-token lookup uses client and user but ignores scope. Mint a fresh refresh token for the OIDC grant, or reuse one only for that exact scope, to prevent narrower consent from inheriting broader claims on refresh. Existing browser login creates session tokens before consent, so this case needs an explicit regression test.
- Add `IDToken string` with `json:"id_token,omitempty"` to `AccessTokenResponse` in `oauth/response.go`. Sign only a successful enabled-provider exchange of a user-bound OIDC authorization code whose stored granted scope contains `openid`.

| ID token claim | Source |
| --- | --- |
| `iss` | Immutable configured issuer |
| `sub` | Shared identity mapper |
| `aud` | Client's public `Key` |
| `iat`, `exp` | Current UTC time and bounded lifetime, proposed five minutes |
| `nonce` | Verbatim stored nonce when supplied |
| Optional identity claims | Shared mapper using granted scope |

Sign using the RS256 provider signer and published `kid`. Use the existing access/refresh token format, and return `Cache-Control: no-store` and `Pragma: no-cache` on token responses. Verify `id_token` is omitted for failed or denied requests, ordinary OAuth code exchanges, password/client-credentials grants and refresh grants. [OIDC code flow and token response](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth)

### Errors and sensitive values

- Map new sentinel errors in `oauth/errors.go` and `oauth/telemetry_codes.go` and retain the domain span/counter pattern. Use standards-compatible OIDC errors where the flow is identifiable and preserve the established OAuth-only HTTP status/body contract, including errors expected by existing integration tests.
- The request recorder currently redacts selected form fields but copies query parameters directly. Apply the same sensitive-field policy to query and form in `testmode/recorder.go` for `id_token`, `id_token_hint`, and generic token-bearing fields (`token`, `access_token`, etc.). Review URL-bearing headers such as `Referer`. Continue stripping cookies and retaining only the authorization scheme.
- Keep JWTs and private keys out of telemetry attributes, request inspection and log fields. Signer errors must be sanitized. ID tokens and private key bytes stay out of database writes and fixtures. Avoid adding nonce values to log fields or telemetry, and review development-mode GORM logging for the new nonce column. Keep the explicitly scripted test-mode PKCE bypass for negative-provider simulations.

### Verification

- Check signed claims and optional nonce via an independent verifier. Test mixed-case nonce preserved through browser forms and headless authorization, absent nonce, and state matched on callback. Exercise two concurrent browser sessions to check that each receives its own user's identity.
- Exercise wrong client, wrong/missing redirect URI, malformed or unregistered callback, query-string callback, denial, wrong/missing S256 verifier, strict and optional PKCE, expired code, sequential replay and concurrent replay. Exactly one of two concurrent exchanges may issue tokens. Test rollback if token creation or signing fails.
- Verify no ID token when `openid` is removed by the granted scope, provider disabled, or a different grant is used. Check scope-restricted refresh and no sensitive values in captured logs, spans, and `/test/requests`.

## Phase 4 · Independent client integration and documentation (#71)

### Real relying-party test

- Extend `integration/testenv_test.go` to build a configured OIDC server while preserving `newTestServer(t)` for existing scenarios. Reserve the public listener address with `httptest.NewUnstartedServer` (or a bound listener) before initializing the provider, so discovery can use its exact canonical issuer. Reuse `testmode.BuildTestApp`, SQLite migrations, seeding and recorder. Use test-generated keys and callback listeners.
- Add `integration/oidc_test.go` using `oidc.NewProvider`, `oauth2.Config` with the discovered endpoints, and `provider.Verifier` configured with the public client ID. Seed the exact callback via `/test/clients` and a password user via `/test/users` with stable subject, name and verified email. Use `openid profile email`, random state/nonce, S256 verifier and challenge, and a cookie-bearing HTTP client.
- Drive `/web/authorize` through the actual `GET`/`POST /web/login` form (`email`, `password`) and `GET`/`POST /web/authorize` consent form (`allow` or `deny`). Use returned form actions and preserve query parameters as a browser would. Follow redirects only to intended local endpoints and explicitly inspect the callback URL. The template loader already supports integration-package working directories. Check the rendered login and consent screens as part of this test.
- Exchange the returned code with `oauth2.Config.Exchange`, supply the verifier, retrieve `id_token` from the token response, and use the independent verifier to check signature, issuer, audience and expiry. Compare callback `state` and verified token `Nonce` explicitly. Call `provider.UserInfo` with the obtained access token and compare its subject with the ID token. Test the same flow with `/test/authorize` instead of forms. [Go OIDC client](https://pkg.go.dev/github.com/coreos/go-oidc/v3/oidc)
- Cover consent denial, a relying party presented with the wrong expected nonce or audience, verified and unverified email, missing email or verification, and the existing OAuth-only flow. Exercise an OIDC-enabled binary startup in `integration/binary_smoke_test.go`, alongside the default-disabled binary smoke test.

### Copyable local setup guide

- Document the proposed flags and equivalent JSON configuration, ephemeral versus operator-supplied keys, and the exact issuer URL used by the browser and relying party. Add a Docker startup example using `--entrypoint /usr/local/bin/go-oauth2-server` followed by `runserver --test-mode --oidc-issuer ...`. The current `docker-entrypoint.sh` otherwise invokes production migrations and waits for PostgreSQL before starting `runserver`.
- Provide a working example with a loopback-bound host port, a callback on the relying party, and curl requests to register the client and user with the exact callback, `email_verified: true`, and optional subject override. Include alternatives for the unknown and false verification states.
- Show an issuer hostname that resolves to the same local provider from the host browser and a containerized relying party, such as `oauth.local.test` mapped to loopback on the host and configured as a Docker network alias. Use the same scheme, host and port in discovery, browser URLs, token exchange and JWT verification. Document the explicit HTTP development exception and HTTPS setup using a trusted local certificate. Keep the development control plane bound to the developer's machine or behind the local private network/access policy.
- Link the guide through `README.md` and update `docs/test_mode_api.md` (starting test mode, user identity, authorization request, recorder sanitization, UserInfo and capability limits). Use the existing Docker image and test harness.

## Completion checks

- Each issue's acceptance criteria has corresponding implementation or test coverage. Review the full discovery document against the endpoints and features actually implemented.
- Run targeted provider/config, model, web, test-mode and integration tests, including migration/upgrade tests, the binary smoke test, and focused `-race` tests for concurrent code exchange. Exercise PostgreSQL and SQLite. Run `go test ./...`, `go vet ./...`, and the existing Docker Compose/CI test harness for the `oauth/` suite that expects a host named `postgres`.
- Confirm the existing OAuth-only deployment works with no OIDC settings, and existing API and integration scenarios pass. Review telemetry and recorder output with known test markers for credentials and ID tokens.
- Run the documented container startup and seed sequence with an independent client using issuer discovery and JWT signature validation. Verify its browser and headless paths and ensure the documentation matches the final CLI and payload shapes.
