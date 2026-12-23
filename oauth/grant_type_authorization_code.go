package oauth

import (
	"errors"
	"net/http"
	"time"

	"github.com/RichardKnop/go-oauth2-server/models"
	"github.com/RichardKnop/go-oauth2-server/oauth/tokentypes"
)

var (
	// ErrInvalidRedirectURI ...
	ErrInvalidRedirectURI = errors.New("Invalid redirect URI")
	ErrIDTokenSigning     = errors.New("Unable to issue ID token")
)

// ID tokens are short-lived assertions about the authentication performed
// for the authorization code, independent of access/refresh token lifetime.
const idTokenLifetime = 5 * time.Minute

type idTokenClaims struct {
	IdentityClaims
	Issuer    string  `json:"iss"`
	Audience  string  `json:"aud"`
	IssuedAt  int64   `json:"iat"`
	ExpiresAt int64   `json:"exp"`
	Nonce     *string `json:"nonce,omitempty"`
}

func (s *Service) authorizationCodeGrant(r *http.Request, client *models.OauthClient) (resp *AccessTokenResponse, err error) {
	ctx, span := s.telem.StartGrant(r.Context(), "authorization_code")
	defer span.End()
	s.telem.SetClient(span, client.Key)
	start := time.Now()
	defer func() {
		s.telem.RecordGrantDuration(ctx, "authorization_code", start, err)
		if err != nil {
			s.telem.FinishWithError(span, err, oauthErrorCode(err))
		} else if resp != nil {
			s.telem.SetScope(span, resp.Scope)
		}
	}()
	// Fetch the authorization code
	authorizationCode, err := s.getValidAuthorizationCode(
		r.Form.Get("code"),
		r.Form.Get("redirect_uri"),
		client,
	)
	if err != nil {
		return nil, err
	}

	// PKCE verification (RFC 7636). The skip path is reserved for the
	// test-mode script middleware's skip_pkce_check action.
	if !skipPKCE(r.Context()) {
		if err := verifyPKCE(authorizationCode, r.Form.Get("code_verifier"), client); err != nil {
			return nil, err
		}
	}

	if authorizationCode.User == nil {
		return nil, ErrAuthorizationCodeUserMissing
	}
	if !s.IsRoleAllowed(authorizationCode.User.RoleID.String) {
		return nil, ErrInvalidUsernameOrPassword
	}

	// Atomically consume the code and create its token set. The conditional
	// delete is the first write inside the transaction and can succeed only
	// once, including if two valid requests fetched the same code above.
	tx := s.db.Begin()
	if tx.Error != nil {
		return nil, tx.Error
	}
	defer tx.Rollback()
	result := tx.Unscoped().Where("id = ? AND client_id = ? AND expires_at > ? AND deleted_at IS NULL", authorizationCode.ID, client.ID, time.Now().UTC()).Delete(new(models.OauthAuthorizationCode))
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, ErrAuthorizationCodeNotFound
	}

	accessToken, err := grantAccessTokenTx(tx, client, authorizationCode.User, s.cnf.Oauth.AccessTokenLifetime, authorizationCode.Scope)
	if err != nil {
		return nil, err
	}

	var refreshToken *models.OauthRefreshToken
	if s.OIDCEnabled() {
		// A refresh token previously issued to this user and client may
		// carry different scopes, including unconsented identity claims.
		// Bind this token to the scope granted to the redeemed code.
		refreshToken, err = createRefreshToken(tx, client, authorizationCode.User, s.cnf.Oauth.RefreshTokenLifetime, authorizationCode.Scope)
	} else {
		refreshToken, err = getOrCreateRefreshToken(tx, client, authorizationCode.User, s.cnf.Oauth.RefreshTokenLifetime, authorizationCode.Scope, false)
	}
	if err != nil {
		return nil, err
	}

	// Create response
	accessTokenResponse, err := NewAccessTokenResponse(
		accessToken,
		refreshToken,
		s.cnf.Oauth.AccessTokenLifetime,
		tokentypes.Bearer,
	)
	if err != nil {
		return nil, err
	}
	if s.OIDCEnabled() && authorizationCode.OIDC && HasAllScopes(authorizationCode.Scope, "openid") {
		now := time.Now().UTC()
		claims := idTokenClaims{
			IdentityClaims: IdentityClaimsForUser(authorizationCode.User, authorizationCode.Scope),
			Issuer:         s.oidc.Issuer(),
			Audience:       client.Key,
			IssuedAt:       now.Unix(),
			ExpiresAt:      now.Add(idTokenLifetime).Unix(),
		}
		if authorizationCode.Nonce.Valid {
			claims.Nonce = &authorizationCode.Nonce.String
		}
		idToken, signErr := s.oidc.SignIDToken(claims)
		if signErr != nil {
			return nil, ErrIDTokenSigning
		}
		accessTokenResponse.IDToken = idToken
	}
	if err := tx.Commit().Error; err != nil {
		return nil, err
	}

	return accessTokenResponse, nil
}
