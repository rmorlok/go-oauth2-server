package oauth

import (
	"github.com/RichardKnop/go-oauth2-server/util/routes"
	"github.com/gorilla/mux"
)

const (
	tokensResource     = "tokens"
	tokensPath         = "/" + tokensResource
	introspectResource = "introspect"
	introspectPath     = "/" + introspectResource
	revokeResource     = "revoke"
	revokePath         = "/" + revokeResource
	userinfoResource   = "userinfo"
	userinfoPath       = "/" + userinfoResource
)

// RegisterRoutes registers route handlers for the oauth service
func (s *Service) RegisterRoutes(router *mux.Router, prefix string) {
	subRouter := router.PathPrefix(prefix).Subrouter()
	routes.AddRoutes(s.GetRoutes(), subRouter)
	if s.OIDCEnabled() {
		s.oidc.RegisterRoutes(router)
	}
}

// GetRoutes returns []routes.Route slice for the oauth service
func (s *Service) GetRoutes() []routes.Route {
	return []routes.Route{
		{
			Name:        "oauth_tokens",
			Method:      "POST",
			Pattern:     tokensPath,
			HandlerFunc: s.tokensHandler,
		},
		{
			Name:        "oauth_introspect",
			Method:      "POST",
			Pattern:     introspectPath,
			HandlerFunc: s.introspectHandler,
		},
		{
			Name:        "oauth_revoke",
			Method:      "POST",
			Pattern:     revokePath,
			HandlerFunc: s.revokeHandler,
		},
		{
			Name:        "oauth_userinfo_get",
			Method:      "GET",
			Pattern:     userinfoPath,
			HandlerFunc: s.userinfoHandler,
		},
		{
			Name:        "oauth_userinfo_post",
			Method:      "POST",
			Pattern:     userinfoPath,
			HandlerFunc: s.userinfoHandler,
		},
	}
}
