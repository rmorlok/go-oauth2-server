package integration_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RichardKnop/go-oauth2-server/config"
	"github.com/RichardKnop/go-oauth2-server/log"
	"github.com/RichardKnop/go-oauth2-server/testmode"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestOIDCAuthorizationSecurity(t *testing.T) {
	ts := newOIDCTestServer(t)
	const callback = "https://rp.example.test/callback?keep=1"
	client := registerClient(t, ts, "oidc-security", "oidc-secret", callback, clientOpts{RequirePKCE: true})
	other := registerClient(t, ts, "other-client", "other-secret", callback, clientOpts{RequirePKCE: true})
	user := registerUser(t, ts, "security@example.test", "secret-password")
	verifier, challenge := pkcePair()

	t.Run("invalid callback rejected locally", func(t *testing.T) {
		for _, redirect := range []string{
			"", "https://evil.example.test/callback?keep=1", "https://rp.example.test/callback?keep=2", "https://rp.example.test/%63allback?keep=1", callback + "#",
		} {
			query := url.Values{
				"client_id": {client.Key}, "scope": {"openid"}, "response_type": {"code"},
				"redirect_uri": {redirect}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
			}
			browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			resp := browserRequest(t, browser, http.MethodGet, ts.URL+"/web/authorize?"+query.Encode(), nil)
			resp.Body.Close()
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, "callback %q", redirect)
			require.Empty(t, resp.Header.Get("Location"))
			for _, decision := range []string{"approve", "deny"} {
				postJSON(t, ts.URL+"/test/authorize", map[string]any{
					"client_id": client.Key, "user_id": user.ID, "scope": "openid",
					"redirect_uri": redirect, "decision": decision, "code_challenge": challenge,
					"code_challenge_method": "S256",
				}, http.StatusBadRequest)
			}
		}
	})

	t.Run("unsupported response and PKCE methods", func(t *testing.T) {
		query := url.Values{
			"client_id": {client.Key}, "scope": {"openid"}, "response_type": {"token"}, "redirect_uri": {callback},
		}
		browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp := browserRequest(t, browser, http.MethodGet, ts.URL+"/web/authorize?"+query.Encode(), nil)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		require.Empty(t, resp.Header.Get("Location"))
		postJSON(t, ts.URL+"/test/authorize", map[string]any{
			"client_id": client.Key, "user_id": user.ID, "scope": "openid",
			"redirect_uri": callback, "decision": "approve", "code_challenge": verifier,
			"code_challenge_method": "plain",
		}, http.StatusBadRequest)
	})

	t.Run("exchange binds client redirect and PKCE", func(t *testing.T) {
		redirect := authorize(t, ts, "approve", authorizeParams{
			Client: client, User: user, Scope: "openid", CodeChallenge: challenge, CodeChallengeMethod: "S256",
		})
		code := extractCode(t, redirect)
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier}}
		status, token, _ := doTokenRequest(t, ts, other, form)
		require.NotEqual(t, http.StatusOK, status)
		if token != nil {
			require.Empty(t, token.IDToken)
		}
		form.Set("redirect_uri", callback+"1")
		status, token, _ = doTokenRequest(t, ts, client, form)
		require.NotEqual(t, http.StatusOK, status)
		if token != nil {
			require.Empty(t, token.IDToken)
		}
		form.Set("redirect_uri", callback)
		form.Set("code_verifier", "incorrect")
		status, token, _ = doTokenRequest(t, ts, client, form)
		require.NotEqual(t, http.StatusOK, status)
		if token != nil {
			require.Empty(t, token.IDToken)
		}
		form.Set("code_verifier", verifier)
		status, token, _ = doTokenRequest(t, ts, client, form)
		require.Equal(t, http.StatusOK, status)
		require.NotEmpty(t, token.IDToken)
	})

	t.Run("concurrent redemption admits one winner", func(t *testing.T) {
		redirect := authorize(t, ts, "approve", authorizeParams{
			Client: client, User: user, Scope: "openid", CodeChallenge: challenge, CodeChallengeMethod: "S256",
		})
		code := extractCode(t, redirect)
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier}}
		type result struct {
			status int
			tokens tokenResponse
			err    error
		}
		start := make(chan struct{})
		results := make(chan result, 2)
		for range 2 {
			go func() {
				<-start
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/v1/oauth/tokens", strings.NewReader(form.Encode()))
				if err != nil {
					results <- result{err: err}
					return
				}
				req.SetBasicAuth(client.Key, client.Secret)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					results <- result{err: err}
					return
				}
				defer resp.Body.Close()
				res := result{status: resp.StatusCode}
				res.err = json.NewDecoder(resp.Body).Decode(&res.tokens)
				results <- res
			}()
		}
		close(start)
		successes := 0
		for range 2 {
			res := <-results
			require.NoError(t, res.err)
			if res.status == http.StatusOK {
				successes++
				require.NotEmpty(t, res.tokens.IDToken)
				require.NotEmpty(t, res.tokens.AccessToken)
			} else {
				require.Empty(t, res.tokens.IDToken)
				require.Empty(t, res.tokens.AccessToken)
			}
		}
		require.Equal(t, 1, successes)
	})

	t.Run("grant scope determines token eligibility", func(t *testing.T) {
		postJSON(t, ts.URL+"/test/authorize", map[string]any{
			"client_id": client.Key, "user_id": user.ID, "scope": "openid", "granted_scope": "openid email",
			"redirect_uri": callback, "decision": "approve", "code_challenge": challenge, "code_challenge_method": "S256",
		}, http.StatusBadRequest)
		redirect := authorize(t, ts, "approve", authorizeParams{
			Client: client, User: user, Scope: "openid email", GrantedScope: "email", CodeChallenge: challenge, CodeChallengeMethod: "S256",
		})
		status, token, _ := exchangeCode(t, ts, client, extractCode(t, redirect), exchangeOpts{CodeVerifier: verifier})
		require.Equal(t, http.StatusOK, status)
		require.Empty(t, token.IDToken)
		require.Equal(t, "email", token.Scope)
		require.NotEmpty(t, token.RefreshToken)
		status, token, _ = refresh(t, ts, client, token.RefreshToken)
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, "email", token.Scope)
		require.Empty(t, token.IDToken)
		status, token, _ = passwordGrant(t, ts, client, user.Username, "secret-password", "openid")
		require.Equal(t, http.StatusOK, status)
		require.Empty(t, token.IDToken)
		status, token, _ = clientCredentialsGrant(t, ts, client, "openid")
		require.Equal(t, http.StatusOK, status)
		require.Empty(t, token.IDToken)
		status, _, _ = userinfo(t, ts, token.AccessToken)
		require.Equal(t, http.StatusForbidden, status)
	})

	t.Run("ID tokens are redacted from request inspection", func(t *testing.T) {
		redirect := authorize(t, ts, "approve", authorizeParams{
			Client: client, User: user, Scope: "openid", CodeChallenge: challenge, CodeChallengeMethod: "S256",
		})
		status, token, _ := exchangeCode(t, ts, client, extractCode(t, redirect), exchangeOpts{CodeVerifier: verifier})
		require.Equal(t, http.StatusOK, status)
		require.NotEmpty(t, token.IDToken)
		ts.Recorder.Reset()
		fields := url.Values{"id_token_hint": {token.IDToken}, "id_token": {token.IDToken}, "token": {token.IDToken}}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/v1/oauth/revoke?"+fields.Encode(), strings.NewReader(fields.Encode()))
		require.NoError(t, err)
		req.SetBasicAuth(client.Key, client.Secret)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Referer", "https://example.test/?id_token_hint="+url.QueryEscape(token.IDToken))
		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		res.Body.Close()
		entries := ts.Recorder.Snapshot(testmode.SnapshotFilter{Endpoint: "revoke"})
		require.Len(t, entries, 1)
		assertNoLeak(t, entries[0], token.IDToken)
		for _, key := range []string{"id_token", "id_token_hint", "token"} {
			require.Equal(t, []string{"<redacted>"}, entries[0].Form[key])
			require.Equal(t, []string{"<redacted>"}, entries[0].Query[key])
		}
	})
}

func TestOIDCSensitiveTelemetry(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "signer.pem")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0600))
	traces := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(traces))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	oldTP, oldMP := otel.GetTracerProvider(), otel.GetMeterProvider()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
		otel.SetTracerProvider(oldTP)
		otel.SetMeterProvider(oldMP)
	})
	oldLog := log.Default()
	appLogs := newSafeBuffer()
	log.Init(log.Options{Level: "debug", Output: appLogs})
	t.Cleanup(func() { log.Set(oldLog) })

	ts := newConfiguredTestServer(t, func(cnf *config.Config, issuer string) {
		cnf.OIDC = &config.OIDCConfig{Issuer: issuer, AllowInsecureHTTP: true, SigningKeyFile: keyFile}
		cnf.Telemetry.Enabled = true
		cnf.Telemetry.ApplyDefaults()
	})
	// Capture anything GORM would interpolate into detailed SQL logs.
	sqlLogs := newSafeBuffer()
	ts.DB.SetLogger(gormLogCapture{output: sqlLogs})
	c := registerClient(t, ts, "telemetry-oidc", "client-secret", "https://rp.example.test/callback")
	u := registerUser(t, ts, "telemetry@example.test", "test-password")
	redirect := authorize(t, ts, "approve", authorizeParams{Client: c, User: u, Scope: "openid", Nonce: "telemetry-test-nonce"})
	status, token, _ := exchangeCode(t, ts, c, extractCode(t, redirect))
	require.Equal(t, http.StatusOK, status)
	require.NotEmpty(t, token.IDToken)

	// A relying party accidentally sending an ID token as a revocation
	// token must not expose it in SQL logs, traces, or the recorder.
	form := url.Values{"token": {token.IDToken}, "id_token_hint": {token.IDToken}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/v1/oauth/revoke?"+form.Encode(), strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.SetBasicAuth(c.Key, c.Secret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	var metrics metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &metrics))
	spanData := traces.GetSpans()
	require.NotEmpty(t, spanData)
	observed := []string{
		appLogs.String(), sqlLogs.String(), fmt.Sprintf("%+v", spanData), fmt.Sprintf("%+v", metrics),
		fmt.Sprintf("%+v", ts.Recorder.Snapshot(testmode.SnapshotFilter{})),
	}
	markers := []string{token.IDToken, string(keyPEM), base64.RawURLEncoding.EncodeToString(key.D.Bytes())}
	for _, output := range observed {
		for _, marker := range markers {
			if strings.Contains(output, marker) {
				t.Fatal("OIDC signing material or an ID token leaked into observability output")
			}
		}
	}
}

type gormLogCapture struct{ output *safeBuffer }

func (c gormLogCapture) Print(values ...interface{}) {
	fmt.Fprintln(c.output, values...)
}
