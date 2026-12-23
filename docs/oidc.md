# Local OpenID Connect provider

The server supports OpenID Connect authorization-code login through the
existing `/web/authorize` browser flow and the test-mode
`POST /test/authorize` endpoint. OIDC is opt-in on both the regular server
and `runserver --test-mode`.

## Start a local provider

Build the container and start it on a private development network. The
example uses port 8080 and a canonical issuer hostname shared by the host
browser and containers.

```sh
docker build -t go-oauth2-server:local .
docker network create oidc-dev

docker run --rm --name local-oidc \
  --network oidc-dev --network-alias oauth.local.test \
  -p 127.0.0.1:8080:8080 \
  --entrypoint /usr/local/bin/go-oauth2-server \
  go-oauth2-server:local runserver --test-mode \
  --oidc-issuer http://oauth.local.test:8080 \
  --oidc-allow-insecure-http
```

The explicit entrypoint starts the binary directly. The image's usual
entrypoint bootstraps PostgreSQL and production fixtures before running
the command. Test mode uses SQLite and seeds its own fixtures.

Add `127.0.0.1 oauth.local.test` to the host's local hosts file so the
browser can reach the issuer. Containers attached to `oidc-dev` resolve
the same name through the Docker network alias. The issuer, discovery
URLs and ID token issuer must match exactly, including the scheme and
port. A relying party running on the host may instead use
`http://127.0.0.1:8080` consistently as its configured issuer if the
provider is also started with that issuer.

The explicit `--oidc-allow-insecure-http` option is for local test or
development HTTP. Keep the development control plane on a private
network with loopback-bound published ports. For HTTPS, give the browser
and relying party a trusted certificate and configure the public HTTPS
issuer, including when TLS terminates at a reverse proxy.

When no signing key is supplied, test mode generates an ephemeral RSA
signer at startup. To keep keys stable across restarts, pass
`--oidc-signing-key-file /path/to/key.pem` and mount a readable RSA private
key into the container. The corresponding JWKS contains the public key.

## Register a relying party and user

Use the actual callback URL your application serves, including any port,
path, and query string. The provider checks OIDC redirect URLs for exact
equality. For this example, the relying party serves
`http://127.0.0.1:3000/callback`. If it runs in a container, publish
that port to the host for the browser's callback.

```sh
issuer=http://oauth.local.test:8080

curl -fsS "$issuer/.well-known/openid-configuration"

curl -fsS -X POST "$issuer/test/clients" \
  -H 'Content-Type: application/json' \
  -d '{"key":"local-app","secret":"local-client-secret","redirect_uri":"http://127.0.0.1:3000/callback","token_endpoint_auth_method":"client_secret_basic","require_pkce":true}'

curl -fsS -X POST "$issuer/test/users" \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice@example.test","password":"local-password","email":"alice@example.test","email_verified":true,"display_name":"Alice","sub":"alice-local-subject"}'
```

The example credentials are for this local ephemeral provider. Use the
following settings in the relying party.

| Setting | Value |
| --- | --- |
| Issuer | `http://oauth.local.test:8080` |
| Client ID | `local-app` |
| Client secret | `local-client-secret` |
| Redirect URI | `http://127.0.0.1:3000/callback` |
| Scopes | `openid profile email` |
| Response type | `code` |
| PKCE method | `S256` |
| Client authentication | `client_secret_basic` |

Start the relying party's login flow. Sign in with `alice@example.test`
and `local-password`, then approve the consent request. The relying party
should discover the authorization URL, token endpoint, UserInfo endpoint,
and JWKS from the issuer. It should generate and verify state and nonce,
use the original PKCE verifier at exchange, and verify the ID token's
signature, issuer, audience, expiration and nonce. UserInfo's `sub`
should match the verified ID token's subject.

To exercise an unverified identity, register a different user with
`"email_verified":false`. To exercise an unknown verification state,
omit the field or set it to `null`. The optional `email_verified` claim
appears only when the user has an email, the `email` scope was granted,
and verification is explicitly known. Changing a user's email without
explicitly specifying verification clears the previous state.

Automated tests may use [`POST /test/authorize`](test_mode_api.md#post-testauthorize)
with the same callback URI, scopes, nonce, state, and PKCE challenge to
simulate approval or denial without the browser forms.

## Regular server configuration

For an etcd or Consul-backed server, use the optional `oidc` block in its
existing JSON config. The deployment must serve the public issuer URL
and mount a valid RSA PEM private key readable by the server.

```json
{
  "oidc": {
    "issuer": "https://oauth.example.com",
    "signing_key_file": "/run/secrets/oidc-signing-key.pem"
  }
}
```

The issuer is canonical and origin-root, without a query or fragment.
An optional root slash is preserved exactly in the discovery issuer and
token claims. The issuer and signing key are bound for the lifetime of the
server process. Restart to change either. The equivalent command flags
are `--oidc-issuer`, `--oidc-signing-key-file`, and (development only)
`--oidc-allow-insecure-http`. Environment variables are
`GO_OAUTH2_OIDC_ISSUER`, `GO_OAUTH2_OIDC_SIGNING_KEY_FILE`, and
`GO_OAUTH2_OIDC_ALLOW_INSECURE_HTTP`.

Run migrations before startup when upgrading an existing database.
Normal fixture loading and test-mode seeding register the non-default
`openid` scope. OIDC configuration is optional, so existing OAuth-only
installations can continue using their current startup settings.

## Supported OIDC subset

- Discovery at `/.well-known/openid-configuration` and public signing
  keys at `/v1/oauth/jwks`.
- Authorization code flow with RS256-signed ID tokens, public subjects,
  optional nonce, and S256 PKCE. Public clients require PKCE; confidential
  clients may also require it through `require_pkce`.
- Per-client token endpoint authentication methods `client_secret_basic`,
  `client_secret_post`, and `none`.
- `openid` for the subject, `profile` for name and preferred username,
  and `email` for email and optional boolean email verification. ID token
  claims reflect the actual granted scope.

Existing OAuth endpoints continue supporting their documented grants.
The OIDC subset supports the authorization-code flow. Dynamic client
registration, implicit and hybrid OIDC flows, and ID tokens on refresh
are outside this subset.

## Integration tests

The [OIDC integration tests](../integration/oidc_test.go) use a real local
HTTP server and independent `go-oidc/v3` and `golang.org/x/oauth2` clients
to exercise discovery, browser and headless authorization, signed token
verification, and UserInfo. Run them with:

```sh
go test ./integration -run 'TestOIDC|TestBinarySmoke' -v
```
