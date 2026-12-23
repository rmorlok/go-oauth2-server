package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RichardKnop/go-oauth2-server/config"
	rp "github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"
)

func TestDisabledProvider(t *testing.T) {
	provider, err := NewProvider(&config.Config{})
	require.NoError(t, err)
	require.Nil(t, provider)
}

func TestInvalidProviderConfiguration(t *testing.T) {
	for _, issuer := range []string{
		"", "http://", "/relative", "smtp://example.com", "https://example.com:99999", "https://example.com:",
		"https://user:password@example.com", "https://example.com/path", "https://example.com?", "https://example.com?q=1",
		"https://example.com#", "https://example.com#fragment", "https://example.com/%2F", "HTTPS://example.com",
		"https://[not-ipv6]", "https://[127.0.0.1]", "https://2001:db8::1",
	} {
		t.Run(issuer, func(t *testing.T) {
			_, err := NewProvider(&config.Config{OIDC: &config.OIDCConfig{Issuer: issuer}, TestMode: true})
			require.Error(t, err)
		})
	}

	_, err := NewProvider(&config.Config{OIDC: &config.OIDCConfig{Issuer: "https://example.com"}})
	require.ErrorContains(t, err, "signing key file is required")
	_, err = NewProvider(&config.Config{OIDC: &config.OIDCConfig{Issuer: "http://localhost:8080"}, TestMode: true})
	require.ErrorContains(t, err, "HTTPS issuer required")
	require.NoError(t, validateIssuer(config.OIDCConfig{Issuer: "https://[2001:db8::1]:8443"}, false))
	require.NoError(t, validateIssuer(config.OIDCConfig{Issuer: "http://[::1]:8080", AllowInsecureHTTP: true}, true))
	_, err = NewProvider(&config.Config{OIDC: &config.OIDCConfig{Issuer: "http://localhost:8080", AllowInsecureHTTP: true}})
	require.ErrorContains(t, err, "HTTPS issuer required")

	_, err = NewProvider(&config.Config{
		OIDC:     &config.OIDCConfig{Issuer: "https://example.com", SigningKeyFile: filepath.Join(t.TempDir(), "missing.pem")},
		TestMode: true,
	})
	require.ErrorContains(t, err, "could not read signing key file")
	invalid := filepath.Join(t.TempDir(), "invalid.pem")
	require.NoError(t, os.WriteFile(invalid, []byte("invalid-private-key-material"), 0600))
	_, err = NewProvider(&config.Config{OIDC: &config.OIDCConfig{Issuer: "https://example.com", SigningKeyFile: invalid}})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "invalid-private-key-material")
	const accidentalPEM = "-----BEGIN PRIVATE KEY-----\naccidental-private-key-material\n-----END PRIVATE KEY-----"
	_, err = NewProvider(&config.Config{OIDC: &config.OIDCConfig{Issuer: "https://example.com", SigningKeyFile: accidentalPEM}})
	require.ErrorContains(t, err, "could not read signing key file")
	require.NotContains(t, err.Error(), "accidental-private-key-material")
}

func TestOperatorSigningKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	var kid string
	for _, pemBlock := range []*pem.Block{
		{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)},
		{Type: "PRIVATE KEY", Bytes: pkcs8},
	} {
		path := filepath.Join(t.TempDir(), "key.pem")
		require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(pemBlock), 0600))
		provider, err := NewProvider(&config.Config{OIDC: &config.OIDCConfig{Issuer: "https://example.com", SigningKeyFile: path}})
		require.NoError(t, err)
		require.Len(t, provider.jwks.Keys, 1)
		public := provider.jwks.Keys[0]
		require.True(t, public.IsPublic())
		require.Equal(t, &key.PublicKey, public.Key)
		require.NotEmpty(t, public.KeyID)
		if kid == "" {
			kid = public.KeyID
		}
		require.Equal(t, kid, public.KeyID)
	}

	undersized, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "too-small.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(undersized)}), 0600))
	_, err = NewProvider(&config.Config{OIDC: &config.OIDCConfig{Issuer: "https://example.com", SigningKeyFile: path}})
	require.ErrorContains(t, err, "at least 2048 bits")
}

func TestDiscoveryAndJWKSBehindProxy(t *testing.T) {
	proxyServer := httptest.NewUnstartedServer(nil)
	t.Cleanup(proxyServer.Close)
	issuer := "http://" + proxyServer.Listener.Addr().String() + "/"
	cfg := &config.Config{
		TestMode: true,
		OIDC:     &config.OIDCConfig{Issuer: issuer, AllowInsecureHTTP: true},
	}
	provider, err := NewProvider(cfg)
	require.NoError(t, err)
	require.Equal(t, issuer, provider.Issuer())

	// A live reload must not change the canonical issuer after initialization.
	cfg.OIDC.Issuer = "https://different.example"
	backendMux := mux.NewRouter()
	provider.RegisterRoutes(backendMux)
	backend := httptest.NewServer(backendMux)
	t.Cleanup(backend.Close)
	target, err := url.Parse(backend.URL)
	require.NoError(t, err)
	proxy := httputil.NewSingleHostReverseProxy(target)
	oldDirector := proxy.Director
	proxy.Director = func(r *http.Request) {
		oldDirector(r)
		r.Host = "backend.internal"
		r.Header.Set("X-Forwarded-Host", "incorrect.example")
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	proxyServer.Config.Handler = proxy
	proxyServer.Start()

	ctx := context.Background()
	relyingParty, err := rp.NewProvider(ctx, issuer)
	require.NoError(t, err)
	require.Equal(t, proxyServer.URL+"/web/authorize", relyingParty.Endpoint().AuthURL)
	require.Equal(t, proxyServer.URL+"/v1/oauth/tokens", relyingParty.Endpoint().TokenURL)
	var metadata struct {
		Issuer           string   `json:"issuer"`
		UserInfo         string   `json:"userinfo_endpoint"`
		JWKS             string   `json:"jwks_uri"`
		ResponseTypes    []string `json:"response_types_supported"`
		GrantTypes       []string `json:"grant_types_supported"`
		SubjectTypes     []string `json:"subject_types_supported"`
		SigningAlgs      []string `json:"id_token_signing_alg_values_supported"`
		Scopes           []string `json:"scopes_supported"`
		TokenAuthMethods []string `json:"token_endpoint_auth_methods_supported"`
		PKCEMethods      []string `json:"code_challenge_methods_supported"`
	}
	require.NoError(t, relyingParty.Claims(&metadata))
	require.Equal(t, issuer, metadata.Issuer)
	require.Equal(t, proxyServer.URL+"/v1/oauth/userinfo", metadata.UserInfo)
	require.Equal(t, proxyServer.URL+jwksPath, metadata.JWKS)
	require.Equal(t, []string{"code"}, metadata.ResponseTypes)
	require.Equal(t, []string{"authorization_code"}, metadata.GrantTypes)
	require.Equal(t, []string{"public"}, metadata.SubjectTypes)
	require.Equal(t, []string{"RS256"}, metadata.SigningAlgs)
	require.ElementsMatch(t, []string{"openid", "profile", "email"}, metadata.Scopes)
	require.ElementsMatch(t, []string{"client_secret_basic", "client_secret_post", "none"}, metadata.TokenAuthMethods)
	require.Equal(t, []string{"S256"}, metadata.PKCEMethods)
	_, err = rp.NewProvider(ctx, proxyServer.URL)
	require.ErrorContains(t, err, "did not match")

	// Fetch twice to check stable key ID and verify that only public fields
	// are present in the wire response.
	var kid string
	for range 2 {
		response, err := http.Get(metadata.JWKS)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, response.StatusCode)
		var jwks struct {
			Keys []map[string]interface{} `json:"keys"`
		}
		err = json.NewDecoder(response.Body).Decode(&jwks)
		response.Body.Close()
		require.NoError(t, err)
		require.Len(t, jwks.Keys, 1)
		key := jwks.Keys[0]
		require.Equal(t, "RSA", key["kty"])
		require.Equal(t, "RS256", key["alg"])
		require.Equal(t, "sig", key["use"])
		require.NotEmpty(t, key["n"])
		require.NotEmpty(t, key["e"])
		for _, field := range []string{"d", "p", "q", "dp", "dq", "qi", "oth"} {
			require.NotContains(t, key, field)
		}
		if kid == "" {
			require.IsType(t, "", key["kid"])
			kid = key["kid"].(string)
			require.NotEmpty(t, kid)
		}
		require.Equal(t, kid, key["kid"])
	}
	value, err := provider.SignIDToken(jwt.Claims{
		Subject: "test-subject", Audience: jwt.Audience{"test-client"},
		IssuedAt: jwt.NewNumericDate(time.Now()), Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	})
	require.NoError(t, err)
	signed, err := jwt.ParseSigned(value, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)
	require.Equal(t, kid, signed.Headers[0].KeyID)
	verified, err := relyingParty.Verifier(&rp.Config{ClientID: "test-client"}).Verify(ctx, value)
	require.NoError(t, err)
	require.Equal(t, "test-subject", verified.Subject)
	require.Equal(t, issuer, verified.Issuer)
}
