package oauth_test

import (
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/RichardKnop/go-oauth2-server/models"
	"github.com/RichardKnop/go-oauth2-server/oauth"
	"github.com/RichardKnop/go-oauth2-server/util"
	"github.com/stretchr/testify/require"
)

func TestIdentityClaimsForUser(t *testing.T) {
	user := &models.OauthUser{
		MyGormModel:   models.MyGormModel{ID: "user-id"},
		Username:      "alice",
		Email:         util.StringOrNull("alice@example.invalid"),
		DisplayName:   util.StringOrNull("Alice"),
		EmailVerified: sql.NullBool{Valid: true, Bool: false},
	}
	tests := []struct {
		name     string
		scope    string
		expected string
	}{
		{"subject only", "openid", `{"sub":"user-id"}`},
		{"profile", "openid profile", `{"sub":"user-id","preferred_username":"alice","name":"Alice"}`},
		{"email", "openid email", `{"sub":"user-id","email":"alice@example.invalid","email_verified":false}`},
		{"both", "email openid profile", `{"sub":"user-id","email":"alice@example.invalid","email_verified":false,"preferred_username":"alice","name":"Alice"}`},
		{"exact scope names", "openid email.read profile.read", `{"sub":"user-id"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, err := json.Marshal(oauth.IdentityClaimsForUser(user, tt.scope))
			require.NoError(t, err)
			require.JSONEq(t, tt.expected, string(body))
		})
	}

	user.EmailVerified = sql.NullBool{}
	body, err := json.Marshal(oauth.IdentityClaimsForUser(user, "openid email"))
	require.NoError(t, err)
	require.JSONEq(t, `{"sub":"user-id","email":"alice@example.invalid"}`, string(body))

	user.EmailVerified = sql.NullBool{Valid: true, Bool: true}
	body, err = json.Marshal(oauth.IdentityClaimsForUser(user, "openid email"))
	require.NoError(t, err)
	require.JSONEq(t, `{"sub":"user-id","email":"alice@example.invalid","email_verified":true}`, string(body))

	user.Email = sql.NullString{}
	user.DisplayName = util.StringOrNull("A new name")
	body, err = json.Marshal(oauth.IdentityClaimsForUser(user, "openid email"))
	require.NoError(t, err)
	require.JSONEq(t, `{"sub":"user-id"}`, string(body))

	user.SubOverride = util.StringOrNull("replacement-sub")
	require.Equal(t, "replacement-sub", oauth.IdentityClaimsForUser(user, "openid").Sub)
	user.SubOverride = sql.NullString{Valid: true}
	require.Equal(t, "user-id", oauth.IdentityClaimsForUser(user, "openid").Sub)
}
