package testmode_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/RichardKnop/go-oauth2-server/database"
	"github.com/RichardKnop/go-oauth2-server/models"
	"github.com/RichardKnop/go-oauth2-server/testmode"
	"github.com/RichardKnop/go-oauth2-server/util/migrations"
	"github.com/stretchr/testify/require"
)

func TestSeedOpenIDScope(t *testing.T) {
	db, err := database.NewDatabase(testmode.NewConfig(":memory:"))
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	require.NoError(t, migrations.Bootstrap(db))
	require.NoError(t, models.MigrateAll(db))

	// A previous test may already have registered openid with another ID.
	require.NoError(t, db.Create(&models.OauthScope{
		MyGormModel: models.MyGormModel{ID: "existing-openid"}, Scope: "openid",
	}).Error)
	for i := 0; i < 2; i++ {
		require.NoError(t, testmode.Seed(db))
		var scope models.OauthScope
		require.NoError(t, db.Where("scope = ?", "openid").First(&scope).Error)
		require.Equal(t, "existing-openid", scope.ID)
		require.False(t, scope.IsDefault)
	}
}

func TestEmailVerificationIdentityFixtures(t *testing.T) {
	app := newTestApp(t, true)
	url := app.server.URL + "/test/users"

	create := func(username string, status any, includeStatus bool) map[string]any {
		body := map[string]any{"username": username, "email": username}
		if includeStatus {
			body["email_verified"] = status
		}
		var result map[string]any
		require.NoError(t, json.Unmarshal(mustPostJSON(t, url, body), &result))
		return result
	}
	assertStatus := func(record map[string]any, expected *bool) {
		t.Helper()
		status, present := record["email_verified"]
		if expected == nil {
			require.False(t, present, "email_verified must be absent")
		} else {
			require.True(t, present, "email_verified must be present")
			require.Equal(t, *expected, status)
		}
	}
	verified, unverified := true, false
	assertStatus(create("unknown@example.invalid", nil, false), nil)
	assertStatus(create("null@example.invalid", nil, true), nil)
	assertStatus(create("unverified@example.invalid", false, true), &unverified)
	user := create("verified@example.invalid", true, true)
	assertStatus(user, &verified)
	identityURL := url + "/" + user["id"].(string) + "/identity"
	update := func(body map[string]any) map[string]any {
		t.Helper()
		var result map[string]any
		require.NoError(t, json.Unmarshal(mustPostJSON(t, identityURL, body), &result))
		return result
	}

	assertStatus(update(map[string]any{"display_name": "Test name"}), &verified)
	assertStatus(update(map[string]any{"email": "verified@example.invalid"}), &verified)
	assertStatus(update(map[string]any{"email": "changed@example.invalid"}), nil)
	assertStatus(update(map[string]any{"email_verified": false}), &unverified)
	assertStatus(update(map[string]any{"email": "new@example.invalid", "email_verified": true}), &verified)
	assertStatus(update(map[string]any{"email_verified": nil}), nil)
	assertStatus(update(map[string]any{"email_verified": true}), &verified)
	cleared := update(map[string]any{"email": ""})
	assertStatus(cleared, nil)
	require.NotContains(t, cleared, "email")

	for _, invalid := range []string{`{"email_verified":true}`, `{"email_verified":"true"}`} {
		resp, err := http.Post(identityURL, "application/json", strings.NewReader(invalid))
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	}
	assertStatus(update(map[string]any{}), nil)
}
