package oidc

import (
	"net/http"
	"strings"

	"github.com/RichardKnop/go-oauth2-server/util/response"
	"github.com/RichardKnop/go-oauth2-server/util/routes"
	"github.com/gorilla/mux"
)

const (
	discoveryPath = "/.well-known/openid-configuration"
	jwksPath      = "/v1/oauth/jwks"
)

// RegisterRoutes mounts discovery and the public JWKS in the application's
// existing mux, under its request logging and HTTP telemetry middleware.
func (p *Provider) RegisterRoutes(router *mux.Router) {
	routes.AddRoutes([]routes.Route{
		{Name: "oidc_discovery", Method: http.MethodGet, Pattern: discoveryPath, HandlerFunc: p.discovery},
		{Name: "oidc_jwks", Method: http.MethodGet, Pattern: jwksPath, HandlerFunc: p.publicKeys},
	}, router)
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	base := strings.TrimSuffix(p.issuer, "/")
	response.WriteJSON(w, map[string]interface{}{
		"issuer":                                p.issuer,
		"authorization_endpoint":                base + "/web/authorize",
		"token_endpoint":                        base + "/v1/oauth/tokens",
		"userinfo_endpoint":                     base + "/v1/oauth/userinfo",
		"jwks_uri":                              base + jwksPath,
		"response_types_supported":              []string{"code"},
		"response_modes_supported":              []string{"query"},
		"grant_types_supported":                 []string{"authorization_code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{string(signingAlgorithm)},
		"scopes_supported":                      []string{"openid", "profile", "email"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":      []string{"S256"},
		"claims_supported":                      []string{"iss", "sub", "aud", "iat", "exp", "nonce", "name", "preferred_username", "email", "email_verified"},
	}, http.StatusOK)
}

func (p *Provider) publicKeys(w http.ResponseWriter, _ *http.Request) {
	response.WriteJSON(w, p.jwks, http.StatusOK)
}
