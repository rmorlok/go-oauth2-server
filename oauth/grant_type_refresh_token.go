package oauth

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/RichardKnop/go-oauth2-server/models"
	"github.com/RichardKnop/go-oauth2-server/oauth/tokentypes"
)

func (s *Service) refreshTokenGrant(r *http.Request, client *models.OauthClient) (resp *AccessTokenResponse, err error) {
	ctx, span := s.telem.StartGrant(r.Context(), "refresh_token")
	defer span.End()
	s.telem.SetClient(span, client.Key)
	start := time.Now()
	defer func() {
		s.telem.RecordGrantDuration(ctx, "refresh_token", start, err)
		if err != nil {
			s.telem.FinishWithError(span, err, oauthErrorCode(err))
		} else if resp != nil {
			s.telem.SetScope(span, resp.Scope)
		}
	}()

	if syntheticResp, ok := s.syntheticRefreshTokenGrant(r); ok {
		return syntheticResp, nil
	}

	// Fetch the refresh token
	theRefreshToken, err := s.GetValidRefreshToken(r.Form.Get("refresh_token"), client)
	if err != nil {
		return nil, err
	}

	// Get the scope
	scope, err := s.getRefreshTokenScope(theRefreshToken, r.Form.Get("scope"))
	if err != nil {
		return nil, err
	}

	var (
		accessToken  *models.OauthAccessToken
		refreshToken *models.OauthRefreshToken
	)
	if s.cnf.Oauth.RefreshTokenRotation {
		accessToken, refreshToken, err = s.rotateRefreshToken(theRefreshToken, scope)
	} else if s.OIDCEnabled() {
		// Keep the validated token's own authorization rather than finding
		// another refresh token issued to the same user and client.
		if theRefreshToken.User != nil && !s.IsRoleAllowed(theRefreshToken.User.RoleID.String) {
			return nil, ErrInvalidUsernameOrPassword
		}
		accessToken, err = s.GrantAccessToken(theRefreshToken.Client, theRefreshToken.User, s.cnf.Oauth.AccessTokenLifetime, scope)
		refreshToken = theRefreshToken
	} else {
		// Legacy non-rotation path: reuses the existing refresh token.
		accessToken, refreshToken, err = s.Login(
			theRefreshToken.Client,
			theRefreshToken.User,
			scope,
		)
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

	return accessTokenResponse, nil
}

func (s *Service) syntheticRefreshTokenGrant(r *http.Request) (*AccessTokenResponse, bool) {
	if !s.cnf.TestMode || s.cnf.Oauth.SyntheticRefreshTokenPrefix == "" {
		return nil, false
	}

	refreshToken := r.Form.Get("refresh_token")
	if !strings.HasPrefix(refreshToken, s.cnf.Oauth.SyntheticRefreshTokenPrefix) {
		return nil, false
	}

	scope := strings.TrimSpace(r.Form.Get("scope"))
	if scope == "" {
		scope = s.cnf.Oauth.SyntheticRefreshScope
	}
	if scope == "" {
		scope = s.GetDefaultScope()
	}

	tokenSubject := strings.TrimPrefix(refreshToken, s.cnf.Oauth.SyntheticRefreshTokenPrefix)
	if tokenSubject == "" {
		tokenSubject = "synthetic"
	}

	return &AccessTokenResponse{
		AccessToken:  "at_" + tokenSubject + "_" + strconv.FormatInt(time.Now().UTC().UnixNano(), 36),
		ExpiresIn:    s.cnf.Oauth.AccessTokenLifetime,
		TokenType:    tokentypes.Bearer,
		Scope:        scope,
		RefreshToken: refreshToken,
	}, true
}
