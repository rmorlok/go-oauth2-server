package oauth

import (
	"database/sql"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/RichardKnop/go-oauth2-server/models"
	"github.com/RichardKnop/go-oauth2-server/util"
)

var (
	// ErrAuthorizationCodeNotFound ...
	ErrAuthorizationCodeNotFound = errors.New("Authorization code not found")
	// ErrAuthorizationCodeExpired ...
	ErrAuthorizationCodeExpired     = errors.New("Authorization code expired")
	ErrAuthorizationCodeUserMissing = errors.New("Authorization code has no user")
)

// AuthorizationCodeOptions carries the additional authorization request
// context used for OIDC. RequestedOIDC remains true if consent narrows the
// granted scope to remove openid.
type AuthorizationCodeOptions struct {
	RequestedOIDC bool
	Nonce         *string
}

// ValidateOIDCRedirectURI requires an explicitly supplied URI that exactly
// matches the client's registered callback. Compare the original strings
// before parsing so URL normalization cannot turn a mismatch into a match.
func ValidateOIDCRedirectURI(client *models.OauthClient, redirectURI string) (*url.URL, error) {
	if client == nil || redirectURI == "" || !client.RedirectURI.Valid || client.RedirectURI.String != redirectURI {
		return nil, ErrInvalidRedirectURI
	}
	parsed, err := url.Parse(redirectURI)
	if err != nil || !parsed.IsAbs() || parsed.Hostname() == "" || parsed.User != nil || strings.Contains(redirectURI, "#") ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") || strings.HasSuffix(parsed.Host, ":") {
		return nil, ErrInvalidRedirectURI
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return nil, ErrInvalidRedirectURI
		}
	}
	if _, err := url.ParseQuery(parsed.RawQuery); err != nil {
		return nil, ErrInvalidRedirectURI
	}
	return parsed, nil
}

// GrantAuthorizationCode grants a new authorization code. codeChallenge
// and codeChallengeMethod implement RFC 7636 PKCE; both empty means the
// request did not opt into PKCE.
//
// Clients with RequirePKCE=true (which `none` clients always are) MUST
// supply a code_challenge — the call fails with ErrClientRequiresPKCE
// if absent.
func (s *Service) GrantAuthorizationCode(client *models.OauthClient, user *models.OauthUser, expiresIn int, redirectURI, scope, codeChallenge, codeChallengeMethod string) (*models.OauthAuthorizationCode, error) {
	return s.GrantAuthorizationCodeWithOptions(client, user, expiresIn, redirectURI, scope, codeChallenge, codeChallengeMethod, AuthorizationCodeOptions{})
}

// GrantAuthorizationCodeWithOptions has the same OAuth behavior as
// GrantAuthorizationCode and binds the optional nonce to an OIDC code.
func (s *Service) GrantAuthorizationCodeWithOptions(client *models.OauthClient, user *models.OauthUser, expiresIn int, redirectURI, scope, codeChallenge, codeChallengeMethod string, options AuthorizationCodeOptions) (*models.OauthAuthorizationCode, error) {
	isOIDC := s.OIDCEnabled() && (options.RequestedOIDC || HasAllScopes(scope, "openid"))
	if isOIDC {
		if _, err := ValidateOIDCRedirectURI(client, redirectURI); err != nil {
			return nil, err
		}
		if codeChallenge != "" && codeChallengeMethod != PKCEMethodS256 {
			return nil, ErrPKCEMethodUnsupported
		}
	}
	if user == nil {
		return nil, ErrAuthorizationCodeUserMissing
	}
	if client.RequirePKCE && codeChallenge == "" {
		return nil, ErrClientRequiresPKCE
	}

	resolvedMethod, err := validateChallengeAtAuthorize(codeChallenge, codeChallengeMethod)
	if err != nil {
		return nil, err
	}

	authorizationCode := models.NewOauthAuthorizationCode(client, user, expiresIn, redirectURI, scope)
	authorizationCode.OIDC = isOIDC
	if isOIDC && options.Nonce != nil {
		authorizationCode.Nonce = sql.NullString{String: *options.Nonce, Valid: true}
	}
	if codeChallenge != "" {
		authorizationCode.CodeChallenge = util.StringOrNull(codeChallenge)
		authorizationCode.CodeChallengeMethod = util.StringOrNull(resolvedMethod)
	}
	if err := s.db.Create(authorizationCode).Error; err != nil {
		return nil, err
	}
	authorizationCode.Client = client
	authorizationCode.User = user

	return authorizationCode, nil
}

// getValidAuthorizationCode returns a valid non expired authorization code
func (s *Service) getValidAuthorizationCode(code, redirectURI string, client *models.OauthClient) (*models.OauthAuthorizationCode, error) {
	// Fetch the auth code from the database
	authorizationCode := new(models.OauthAuthorizationCode)
	result := models.OauthAuthorizationCodePreload(s.db).Where("client_id = ?", client.ID).
		Where("code = ?", code).First(authorizationCode)

	// Not found
	if result.RecordNotFound() {
		return nil, ErrAuthorizationCodeNotFound
	}
	if result.Error != nil {
		return nil, result.Error
	}

	// Redirect URI must match if it was used to obtain the authorization code
	if redirectURI != authorizationCode.RedirectURI.String {
		return nil, ErrInvalidRedirectURI
	}

	// Check the authorization code hasn't expired
	if time.Now().After(authorizationCode.ExpiresAt) {
		return nil, ErrAuthorizationCodeExpired
	}

	return authorizationCode, nil
}
