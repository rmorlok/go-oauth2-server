package session

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/RichardKnop/go-oauth2-server/config"
	"github.com/gorilla/sessions"
	"github.com/stretchr/testify/require"
)

func TestOIDCSessionCookie(t *testing.T) {
	for _, tc := range []struct {
		issuer string
		secure bool
	}{
		{issuer: "http://localhost:8080"},
		{issuer: "https://issuer.example.com", secure: true},
	} {
		t.Run(tc.issuer, func(t *testing.T) {
			cnf := &config.Config{
				OIDC:    &config.OIDCConfig{Issuer: tc.issuer, AllowInsecureHTTP: !tc.secure},
				Session: config.SessionConfig{Path: "/", MaxAge: 300},
			}
			service := NewService(cnf, sessions.NewCookieStore([]byte("test-key")))
			// The backend receives HTTP in both cases. The configured issuer,
			// including when behind a TLS-terminating proxy, decides security.
			firstResponse := httptest.NewRecorder()
			first := service.ForRequest(httptest.NewRequest(http.MethodGet, "http://backend/web/login", nil), firstResponse)
			secondResponse := httptest.NewRecorder()
			second := service.ForRequest(httptest.NewRequest(http.MethodGet, "http://backend/web/login", nil), secondResponse)
			require.NoError(t, first.StartSession())
			require.NoError(t, second.StartSession())
			require.NoError(t, first.SetUserSession(&UserSession{Username: "first@example.com"}))
			require.NoError(t, second.SetUserSession(&UserSession{Username: "second@example.com"}))
			firstUser, err := first.GetUserSession()
			require.NoError(t, err)
			require.Equal(t, "first@example.com", firstUser.Username)
			secondUser, err := second.GetUserSession()
			require.NoError(t, err)
			require.Equal(t, "second@example.com", secondUser.Username)
			for _, recorder := range []*httptest.ResponseRecorder{firstResponse, secondResponse} {
				cookies := recorder.Result().Cookies()
				require.Len(t, cookies, 1)
				require.Equal(t, tc.secure, cookies[0].Secure)
				require.True(t, cookies[0].HttpOnly)
				require.Equal(t, http.SameSiteLaxMode, cookies[0].SameSite)
				require.Equal(t, 300, cookies[0].MaxAge)
			}
		})
	}
}
