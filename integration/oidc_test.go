package integration_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/RichardKnop/go-oauth2-server/config"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
	"golang.org/x/oauth2"
)

// TestOIDCDiscoveryThroughReverseProxy ensures discovery works using the
// public issuer even if the proxy reaches the backend by another address.
func TestOIDCDiscoveryThroughReverseProxy(t *testing.T) {
	proxy := httptest.NewUnstartedServer(nil)
	t.Cleanup(proxy.Close)
	issuer := "http://" + proxy.Listener.Addr().String()
	backend := newConfiguredTestServer(t, func(cnf *config.Config, _ string) {
		cnf.OIDC = &config.OIDCConfig{Issuer: issuer, AllowInsecureHTTP: true}
	})
	upstream, err := url.Parse(backend.URL)
	require.NoError(t, err)
	reverseProxy := httputil.NewSingleHostReverseProxy(upstream)
	direct := reverseProxy.Director
	reverseProxy.Director = func(r *http.Request) {
		direct(r)
		r.Host = upstream.Host
		r.Header.Set("X-Forwarded-Host", "wrong.example")
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	proxy.Config.Handler = reverseProxy
	proxy.Start()
	t.Cleanup(proxy.Close)

	provider, err := oidc.NewProvider(t.Context(), issuer)
	require.NoError(t, err)
	require.Equal(t, issuer+"/web/authorize", provider.Endpoint().AuthURL)
	require.Equal(t, issuer+"/v1/oauth/tokens", provider.Endpoint().TokenURL)
	var metadata struct {
		Issuer   string `json:"issuer"`
		UserInfo string `json:"userinfo_endpoint"`
		JWKS     string `json:"jwks_uri"`
	}
	require.NoError(t, provider.Claims(&metadata))
	require.Equal(t, issuer, metadata.Issuer)
	require.Equal(t, issuer+"/v1/oauth/userinfo", metadata.UserInfo)
	require.Equal(t, issuer+"/v1/oauth/jwks", metadata.JWKS)
	// The upstream URL serves the same metadata but cannot impersonate the
	// canonical issuer to a relying party expecting its own address.
	_, err = oidc.NewProvider(t.Context(), backend.URL)
	require.Error(t, err)
}

func TestOIDCRelyingParty(t *testing.T) {
	ts := newOIDCTestServer(t)
	callback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" || r.URL.Query().Get("from") != "oidc" {
			http.Error(w, "unexpected callback", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(callback.Close)
	client := registerClient(t, ts, "oidc-client", "oidc-test-secret", callback.URL+"/callback?from=oidc", clientOpts{RequirePKCE: true})
	provider, err := oidc.NewProvider(t.Context(), ts.URL)
	require.NoError(t, err)
	rp := oauth2.Config{
		ClientID:     client.Key,
		ClientSecret: client.Secret,
		RedirectURL:  client.RedirectURI,
		Endpoint:     provider.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}

	verified := true
	unverified := false
	const password = "test-user-password"
	const subject = "stable-oidc-subject"
	user := registerUser(t, ts, "oidc-user@example.com", password, userOpts{
		Email: "verified@example.com", EmailVerified: &verified, DisplayName: "OIDC User", Sub: subject,
	})

	t.Run("browser approval", func(t *testing.T) {
		state := oauth2.GenerateVerifier()
		nonce := "Case-Sensitive+Nonce/" + oauth2.GenerateVerifier()
		verifier := oauth2.GenerateVerifier()
		redirect := authorizeInBrowser(t, &rp, user.Username, password, state, nonce, verifier, true)
		require.Equal(t, state, redirect.Query().Get("state"))
		require.Equal(t, "oidc", redirect.Query().Get("from"))
		code := redirect.Query().Get("code")
		require.NotEmpty(t, code)
		tokens, err := rp.Exchange(t.Context(), code, oauth2.VerifierOption(verifier))
		require.NoError(t, err)
		idToken := verifyOIDCIdentity(t, provider, &rp, tokens, ts.URL, nonce, oidcTestClaims{
			Subject: subject, Email: "verified@example.com", EmailVerified: &verified,
			Name: "OIDC User", PreferredUsername: user.Username,
		})

		// Audience is part of the signature-verified claims. The relying
		// party must also compare the returned nonce against its own value.
		raw := tokens.Extra("id_token").(string)
		_, err = provider.Verifier(&oidc.Config{ClientID: "different-audience"}).Verify(t.Context(), raw)
		require.Error(t, err)
		require.Error(t, checkNonce(idToken, nonce+"-wrong"))
		_, err = rp.Exchange(t.Context(), code, oauth2.VerifierOption(verifier))
		require.Error(t, err, "the code must be single-use")
	})

	t.Run("browser denial", func(t *testing.T) {
		state := oauth2.GenerateVerifier()
		redirect := authorizeInBrowser(t, &rp, user.Username, password, state, oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), false)
		require.Equal(t, state, redirect.Query().Get("state"))
		require.Equal(t, "oidc", redirect.Query().Get("from"))
		require.Equal(t, "access_denied", redirect.Query().Get("error"))
		require.Empty(t, redirect.Query().Get("code"))
	})

	t.Run("concurrent browser sessions", func(t *testing.T) {
		for _, username := range []string{"session-a@example.com", "session-b@example.com"} {
			t.Run(username, func(t *testing.T) {
				t.Parallel()
				u := registerUser(t, ts, username, password, userOpts{Email: username, EmailVerified: &verified})
				state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
				redirect := authorizeInBrowser(t, &rp, username, password, state, nonce, verifier, true)
				require.Equal(t, state, redirect.Query().Get("state"))
				tokens, err := rp.Exchange(t.Context(), redirect.Query().Get("code"), oauth2.VerifierOption(verifier))
				require.NoError(t, err)
				verifyOIDCIdentity(t, provider, &rp, tokens, ts.URL, nonce, oidcTestClaims{
					Subject: u.ID, Email: username, EmailVerified: &verified, PreferredUsername: username,
				})
			})
		}
	})

	for _, tc := range []struct {
		name     string
		email    string
		verified *bool
		scopes   string
		nonce    string
	}{
		{name: "headless verified email", email: "verified@example.com", verified: &verified, scopes: "openid profile email", nonce: "HeadlessNonce-AaZz"},
		{name: "headless unverified email", email: "unverified@example.com", verified: &unverified, scopes: "openid profile email", nonce: "HeadlessNonce-Bb"},
		{name: "headless unknown verification", email: "unknown@example.com", scopes: "openid email"},
		{name: "headless missing email", scopes: "openid email"},
		{name: "headless subject only", email: "hidden@example.com", verified: &verified, scopes: "openid"},
		{name: "headless profile only", email: "hidden@example.com", verified: &verified, scopes: "openid profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			username := strings.ReplaceAll(tc.name, " ", "-") + "@example.com"
			u := registerUser(t, ts, username, password, userOpts{
				Email: tc.email, EmailVerified: tc.verified, DisplayName: "Headless User",
			})
			challengeVerifier, challenge := pkcePair()
			state := oauth2.GenerateVerifier()
			redirectURL := authorize(t, ts, "approve", authorizeParams{
				Client: client, User: u, State: state, Nonce: tc.nonce, Scope: tc.scopes,
				CodeChallenge: challenge, CodeChallengeMethod: "S256",
			})
			redirect, err := url.Parse(redirectURL)
			require.NoError(t, err)
			require.Equal(t, state, redirect.Query().Get("state"))
			tokens, err := rp.Exchange(t.Context(), extractCode(t, redirectURL), oauth2.VerifierOption(challengeVerifier))
			require.NoError(t, err)
			claims := oidcTestClaims{Subject: u.ID}
			if strings.Contains(tc.scopes, "email") {
				claims.Email, claims.EmailVerified = tc.email, tc.verified
			}
			if strings.Contains(tc.scopes, "profile") {
				claims.PreferredUsername, claims.Name = username, "Headless User"
			}
			verifyOIDCIdentity(t, provider, &rp, tokens, ts.URL, tc.nonce, claims)
		})
	}

	t.Run("ordinary OAuth with provider enabled", func(t *testing.T) {
		verifier, challenge := pkcePair()
		redirect := authorize(t, ts, "approve", authorizeParams{
			Client: client, User: user, Scope: "profile", CodeChallenge: challenge, CodeChallengeMethod: "S256",
		})
		status, tokens, _ := exchangeCode(t, ts, client, extractCode(t, redirect), exchangeOpts{CodeVerifier: verifier})
		require.Equal(t, http.StatusOK, status)
		require.Empty(t, tokens.IDToken)
		require.NotEmpty(t, tokens.AccessToken)
	})

	t.Run("OAuth only when provider disabled", func(t *testing.T) {
		legacy := newTestServer(t)
		_, err := oidc.NewProvider(t.Context(), legacy.URL)
		require.Error(t, err)
		c := registerClient(t, legacy, "oauth-client", "oauth-secret", callback.URL+"/callback?from=oidc")
		u := registerUser(t, legacy, "legacy@example.com", password)
		redirect := authorize(t, legacy, "approve", authorizeParams{Client: c, User: u, Scope: "read"})
		status, tokens, _ := exchangeCode(t, legacy, c, extractCode(t, redirect))
		require.Equal(t, http.StatusOK, status)
		require.Empty(t, tokens.IDToken)
		require.NotEmpty(t, tokens.AccessToken)
	})
}

type oidcTestClaims struct {
	Subject           string `json:"sub"`
	Email             string `json:"email,omitempty"`
	EmailVerified     *bool  `json:"email_verified,omitempty"`
	Name              string `json:"name,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
}

func verifyOIDCIdentity(t *testing.T, provider *oidc.Provider, rp *oauth2.Config, tokens *oauth2.Token, issuer, nonce string, expected oidcTestClaims) *oidc.IDToken {
	t.Helper()
	raw, ok := tokens.Extra("id_token").(string)
	require.True(t, ok, "token response must contain an ID token")
	require.NotEmpty(t, raw)
	verified, err := provider.Verifier(&oidc.Config{ClientID: rp.ClientID}).Verify(t.Context(), raw)
	require.NoError(t, err)
	require.Equal(t, issuer, verified.Issuer)
	require.Equal(t, []string{rp.ClientID}, verified.Audience)
	require.WithinDuration(t, time.Now(), verified.IssuedAt, time.Minute)
	require.True(t, verified.Expiry.After(time.Now()))
	require.LessOrEqual(t, verified.Expiry.Sub(verified.IssuedAt), 5*time.Minute)
	require.NoError(t, checkNonce(verified, nonce))
	var claims oidcTestClaims
	require.NoError(t, verified.Claims(&claims))
	require.Equal(t, expected, claims)
	var rawClaims map[string]interface{}
	require.NoError(t, verified.Claims(&rawClaims))
	if nonce == "" {
		require.NotContains(t, rawClaims, "nonce")
	}
	if expected.EmailVerified == nil {
		require.NotContains(t, rawClaims, "email_verified")
	} else {
		require.Equal(t, *expected.EmailVerified, rawClaims["email_verified"])
	}

	user, err := provider.UserInfo(t.Context(), oauth2.StaticTokenSource(tokens))
	require.NoError(t, err)
	require.Equal(t, verified.Subject, user.Subject)
	var identity oidcTestClaims
	require.NoError(t, user.Claims(&identity))
	require.Equal(t, expected, identity)
	var rawIdentity map[string]interface{}
	require.NoError(t, user.Claims(&rawIdentity))
	if expected.EmailVerified == nil {
		require.NotContains(t, rawIdentity, "email_verified")
	} else {
		require.Equal(t, *expected.EmailVerified, rawIdentity["email_verified"])
	}
	return verified
}

func checkNonce(idToken *oidc.IDToken, expected string) error {
	if idToken.Nonce != expected {
		return fmt.Errorf("ID token nonce mismatch")
	}
	return nil
}

// authorizeInBrowser follows the real authorization and login redirects,
// submits the rendered forms with a cookie jar, and reaches the callback.
func authorizeInBrowser(t *testing.T, rp *oauth2.Config, username, password, state, nonce, verifier string, approve bool) *url.URL {
	t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	authURL := rp.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	response := browserRequest(t, client, http.MethodGet, authURL, nil)
	loginURL := browserRedirect(t, response)
	require.Equal(t, "/web/login", loginURL.Path)
	require.Equal(t, nonce, loginURL.Query().Get("nonce"))
	response = browserRequest(t, client, http.MethodGet, loginURL.String(), nil)
	loginAction := browserForm(t, response, "email", "password")
	response = browserRequest(t, client, http.MethodPost, loginAction, url.Values{
		"email": {username}, "password": {password},
	})
	consentURL := browserRedirect(t, response)
	require.Equal(t, "/web/authorize", consentURL.Path)
	require.Equal(t, nonce, consentURL.Query().Get("nonce"))
	response = browserRequest(t, client, http.MethodGet, consentURL.String(), nil)
	consentAction := browserForm(t, response, "allow", "deny")
	decision := "deny"
	if approve {
		decision = "allow"
	}
	response = browserRequest(t, client, http.MethodPost, consentAction, url.Values{decision: {decision}})
	redirect := browserRedirect(t, response)
	registered, err := url.Parse(rp.RedirectURL)
	require.NoError(t, err)
	require.Equal(t, registered.Scheme, redirect.Scheme)
	require.Equal(t, registered.Host, redirect.Host)
	require.Equal(t, registered.Path, redirect.Path)
	response = browserRequest(t, client, http.MethodGet, redirect.String(), nil)
	defer response.Body.Close()
	require.Equal(t, http.StatusNoContent, response.StatusCode)
	return redirect
}

func browserRequest(t *testing.T, client *http.Client, method, target string, form url.Values) *http.Response {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	response, err := client.Do(request)
	require.NoError(t, err)
	return response
}

func browserRedirect(t *testing.T, response *http.Response) *url.URL {
	t.Helper()
	defer response.Body.Close()
	_, err := io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, response.StatusCode)
	location, err := response.Location()
	require.NoError(t, err)
	return location
}

// browserForm extracts the action from the actual HTML form containing the
// expected fields. An empty action targets the current URL, including query.
func browserForm(t *testing.T, response *http.Response, fields ...string) string {
	t.Helper()
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	doc, err := html.Parse(response.Body)
	require.NoError(t, err)
	var action string
	var matched bool
	var visit func(*html.Node)
	visit = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "form" {
			names := map[string]bool{}
			var scan func(*html.Node)
			scan = func(child *html.Node) {
				if child.Type == html.ElementNode && (child.Data == "input" || child.Data == "button") {
					for _, attr := range child.Attr {
						if attr.Key == "name" {
							names[attr.Val] = true
						}
					}
				}
				for next := child.FirstChild; next != nil; next = next.NextSibling {
					scan(next)
				}
			}
			scan(n)
			allFields := true
			for _, field := range fields {
				allFields = allFields && names[field]
			}
			if allFields {
				matched = true
				for _, attr := range n.Attr {
					if attr.Key == "action" {
						action = attr.Val
					}
				}
				return
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(doc)
	require.True(t, matched, "expected rendered form with fields %v", fields)
	target, err := response.Request.URL.Parse(action)
	require.NoError(t, err)
	require.Equal(t, response.Request.URL.Host, target.Host)
	return target.String()
}
