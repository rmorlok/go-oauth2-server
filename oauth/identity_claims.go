package oauth

import "github.com/RichardKnop/go-oauth2-server/models"

// IdentityClaims is the common identity claim set for OIDC ID tokens and
// UserInfo responses. A nil EmailVerified represents an unknown status.
type IdentityClaims struct {
	Sub               string `json:"sub"`
	Email             string `json:"email,omitempty"`
	EmailVerified     *bool  `json:"email_verified,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Name              string `json:"name,omitempty"`
}

// IdentityClaimsForUser maps the user's stable subject and the optional
// claims permitted by the granted scopes.
func IdentityClaimsForUser(user *models.OauthUser, scope string) IdentityClaims {
	claims := IdentityClaims{Sub: user.ID}
	if user.SubOverride.Valid && user.SubOverride.String != "" {
		claims.Sub = user.SubOverride.String
	}
	if HasAllScopes(scope, "profile") {
		claims.PreferredUsername = user.Username
		if user.DisplayName.Valid {
			claims.Name = user.DisplayName.String
		}
	}
	if HasAllScopes(scope, "email") && user.Email.Valid && user.Email.String != "" {
		claims.Email = user.Email.String
		if user.EmailVerified.Valid {
			verified := user.EmailVerified.Bool
			claims.EmailVerified = &verified
		}
	}
	return claims
}
