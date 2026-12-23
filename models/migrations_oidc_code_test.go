package models

import (
	"testing"

	"github.com/jinzhu/gorm"
	"github.com/stretchr/testify/require"
)

func TestOIDCAuthorizationCodeMigration(t *testing.T) {
	testMigrationDatabases(t, checkOIDCAuthorizationCodeMigration)
}

func checkOIDCAuthorizationCodeMigration(t *testing.T, db *gorm.DB) {
	// Recreate the previous schema and verify existing codes are still
	// ordinary OAuth codes with no nonce after migration.
	require.NoError(t, db.CreateTable(new(OauthAuthorizationCode)).Error)
	require.NoError(t, db.Exec(`ALTER TABLE oauth_authorization_codes DROP COLUMN oidc`).Error)
	require.NoError(t, db.Exec(`ALTER TABLE oauth_authorization_codes DROP COLUMN nonce`).Error)
	require.NoError(t, db.Exec(`INSERT INTO oauth_authorization_codes (id, client_id, user_id, code, scope, expires_at)
		VALUES ('existing', 'client', 'user', 'existing-code', 'read', '2099-01-01 00:00:00')`).Error)
	require.NoError(t, migrate0009(db, "oidc_authorization_code"))
	var code OauthAuthorizationCode
	require.NoError(t, db.First(&code).Error)
	require.Equal(t, "existing-code", code.Code)
	require.False(t, code.OIDC)
	require.False(t, code.Nonce.Valid)
	require.NoError(t, migrate0009(db, "oidc_authorization_code"))
}
