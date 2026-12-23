package oauth

import (
	"errors"
	"net/http"

	"github.com/RichardKnop/go-oauth2-server/models"
	"github.com/RichardKnop/go-oauth2-server/util/response"
)

// userinfoRequiredScopes are the scopes the legacy OAuth UserInfo
// endpoint accepts. OIDC access tokens instead require openid.
const userinfoRequiredScopes = "profile email"

// UserinfoResponse is the JSON returned by /v1/oauth/userinfo. Empty
// fields are omitted so callers can distinguish "not set" from "empty
// string".
type UserinfoResponse = IdentityClaims

// userinfoHandler handles GET and POST /v1/oauth/userinfo. The endpoint
// authenticates the bearer token and requires a user with the appropriate
// identity scopes.
func (s *Service) userinfoHandler(w http.ResponseWriter, r *http.Request) {
	ctx, span := s.telem.StartUserinfo(r.Context())
	defer span.End()

	token, errDesc := ExtractBearerToken(r)
	if errDesc != "" {
		err := errors.New(errDesc)
		s.telem.FinishWithError(span, err, "invalid_token")
		s.telem.RecordUserinfo(ctx, err, "invalid_token")
		WriteBearerError(w, http.StatusUnauthorized, "invalid_token", errDesc, "", "")
		return
	}

	accessToken, err := s.Authenticate(token)
	if err != nil {
		s.telem.FinishWithError(span, err, "invalid_token")
		s.telem.RecordUserinfo(ctx, err, "invalid_token")
		WriteBearerError(w, http.StatusUnauthorized, "invalid_token", err.Error(), "", "")
		return
	}

	oidcToken := s.OIDCEnabled() && HasAllScopes(accessToken.Scope, "openid")
	if !oidcToken && !HasAnyScope(accessToken.Scope, userinfoRequiredScopes) {
		err := errors.New("insufficient_scope")
		s.telem.FinishWithError(span, err, "insufficient_scope")
		s.telem.RecordUserinfo(ctx, err, "insufficient_scope")
		WriteBearerError(w, http.StatusForbidden, "insufficient_scope",
			"token does not include profile or email scope", "", userinfoRequiredScopes)
		return
	}

	if !accessToken.UserID.Valid {
		err := errors.New("insufficient_scope")
		s.telem.FinishWithError(span, err, "insufficient_scope")
		s.telem.RecordUserinfo(ctx, err, "insufficient_scope")
		WriteBearerError(w, http.StatusForbidden, "insufficient_scope",
			"token is not associated with a user", "", "")
		return
	}

	user := new(models.OauthUser)
	if s.db.Where("id = ?", accessToken.UserID.String).First(user).RecordNotFound() {
		err := errors.New("invalid_token")
		s.telem.FinishWithError(span, err, "invalid_token")
		s.telem.RecordUserinfo(ctx, err, "invalid_token")
		WriteBearerError(w, http.StatusUnauthorized, "invalid_token", "user not found", "", "")
		return
	}

	claimScope := accessToken.Scope
	if !oidcToken {
		// Historically either identity scope has allowed all stored profile
		// and email fields. Preserve the OAuth-only response contract.
		claimScope = userinfoRequiredScopes
	}
	resp := IdentityClaimsForUser(user, claimScope)
	if !oidcToken {
		resp.EmailVerified = nil
	}
	s.telem.RecordUserinfo(ctx, nil, "")
	response.WriteJSON(w, resp, http.StatusOK)
}
