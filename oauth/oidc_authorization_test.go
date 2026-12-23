package oauth

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/RichardKnop/go-oauth2-server/config"
	"github.com/RichardKnop/go-oauth2-server/database"
	"github.com/RichardKnop/go-oauth2-server/models"
	"github.com/RichardKnop/go-oauth2-server/oauth/roles"
	"github.com/RichardKnop/go-oauth2-server/oidc"
	"github.com/RichardKnop/go-oauth2-server/util/migrations"
	"github.com/stretchr/testify/require"
)

func TestOIDCRedirectURI(t *testing.T) {
	const registered = "https://example.com/callback?source=app"
	client := &models.OauthClient{RedirectURI: sql.NullString{String: registered, Valid: true}}
	parsed, err := ValidateOIDCRedirectURI(client, registered)
	require.NoError(t, err)
	require.Equal(t, registered, parsed.String())

	for _, redirect := range []string{"", "https://EXAMPLE.com/callback?source=app", "https://example.com/callback/?source=app", "https://example.com/callback?source=other"} {
		_, err := ValidateOIDCRedirectURI(client, redirect)
		require.ErrorIs(t, err, ErrInvalidRedirectURI)
	}
	for _, redirect := range []string{"/callback", "https://example.com/callback#", "https://example.com/callback#fragment", "https://example.com:99999/callback", "https://user@example.com/callback", "https://example.com/callback?source=%ZZ"} {
		client.RedirectURI.String = redirect
		_, err := ValidateOIDCRedirectURI(client, redirect)
		require.ErrorIs(t, err, ErrInvalidRedirectURI)
	}
}

func TestOIDCAuthorizationCodeTransaction(t *testing.T) {
	cnf := &config.Config{
		Database: config.DatabaseConfig{Type: "sqlite3", DatabaseName: ":memory:"},
		Oauth:    config.OauthConfig{AuthCodeLifetime: 600, AccessTokenLifetime: 3600, RefreshTokenLifetime: 3600},
		OIDC:     &config.OIDCConfig{Issuer: "https://issuer.example.com"},
		TestMode: true,
	}
	db, err := database.NewDatabase(cnf)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	require.NoError(t, migrations.Bootstrap(db))
	require.NoError(t, models.MigrateAll(db))
	provider, err := oidc.NewProvider(cnf)
	require.NoError(t, err)
	service := NewService(cnf, db, provider)
	client, err := service.CreateClient("rp", "secret", "https://rp.example.com/callback", AuthMethodSecretBasic, false)
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.OauthRole{ID: roles.User, Name: "User"}).Error)
	user, err := service.CreateUser(roles.User, "test@example.com", "test-password")
	require.NoError(t, err)

	mint := func() *models.OauthAuthorizationCode {
		t.Helper()
		nonce := "Nonce-With-Case"
		code, err := service.GrantAuthorizationCodeWithOptions(client, user, 300, client.RedirectURI.String, "openid", "", "", AuthorizationCodeOptions{Nonce: &nonce})
		require.NoError(t, err)
		return code
	}
	exchange := func(code *models.OauthAuthorizationCode) (*AccessTokenResponse, error) {
		form := url.Values{"code": {code.Code}, "redirect_uri": {client.RedirectURI.String}}
		r := httptest.NewRequest(http.MethodPost, "/v1/oauth/tokens", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		return service.authorizationCodeGrant(r, client)
	}
	count := func(model interface{}) int {
		t.Helper()
		var total int
		require.NoError(t, db.Unscoped().Model(model).Count(&total).Error)
		return total
	}

	// An error creating the refresh token occurs after code deletion and
	// access token creation. Neither write may survive the failed exchange.
	code := mint()
	require.NoError(t, db.Exec(`CREATE TRIGGER reject_refresh BEFORE INSERT ON oauth_refresh_tokens
		BEGIN SELECT RAISE(ABORT, 'injected refresh token failure'); END`).Error)
	response, err := exchange(code)
	require.Error(t, err)
	require.Nil(t, response)
	require.Equal(t, 1, count(new(models.OauthAuthorizationCode)))
	require.Equal(t, 0, count(new(models.OauthAccessToken)))
	require.Equal(t, 0, count(new(models.OauthRefreshToken)))
	require.NoError(t, db.Exec(`DROP TRIGGER reject_refresh`).Error)
	response, err = exchange(code)
	require.NoError(t, err)
	require.NotEmpty(t, response.IDToken)
	require.Equal(t, 0, count(new(models.OauthAuthorizationCode)))

	// Concurrent valid exchanges cannot both consume a code or persist a
	// second token set, even if they read the same code before deletion.
	code = mint()
	const attempts = 8
	errs := make(chan error, attempts)
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := 0; i < attempts; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			_, err := exchange(code)
			errs <- err
		}()
	}
	close(start)
	group.Wait()
	close(errs)
	successes := 0
	for err := range errs {
		if err == nil {
			successes++
		} else {
			require.ErrorIs(t, err, ErrAuthorizationCodeNotFound)
		}
	}
	require.Equal(t, 1, successes)
	require.Equal(t, 0, count(new(models.OauthAuthorizationCode)))
	require.Equal(t, 2, count(new(models.OauthAccessToken)))
	require.Equal(t, 2, count(new(models.OauthRefreshToken)))
}
