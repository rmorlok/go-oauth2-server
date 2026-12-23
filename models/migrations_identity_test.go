package models

import (
	"database/sql"
	"testing"

	"github.com/RichardKnop/go-oauth2-server/config"
	"github.com/RichardKnop/go-oauth2-server/database"
	"github.com/stretchr/testify/require"
)

func TestEmailVerificationMigration(t *testing.T) {
	cnf := &config.Config{Database: config.DatabaseConfig{Type: "sqlite3", DatabaseName: ":memory:"}}
	db, err := database.NewDatabase(cnf)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	// Recreate the schema as it existed before the verification migration.
	require.NoError(t, db.CreateTable(new(OauthUser)).Error)
	require.NoError(t, db.Exec(`ALTER TABLE oauth_users DROP COLUMN email_verified`).Error)
	require.NoError(t, db.Exec(`INSERT INTO oauth_users (id, role_id, username, email)
		VALUES ('old-user', 'user', 'old@example.invalid', 'old@example.invalid')`).Error)

	require.NoError(t, migrate0008(db, "user_email_verified"))
	var user OauthUser
	require.NoError(t, db.Where("id = ?", "old-user").First(&user).Error)
	require.Equal(t, "old@example.invalid", user.Email.String)
	require.False(t, user.EmailVerified.Valid)

	for _, status := range []sql.NullBool{
		{Valid: true, Bool: true},
		{Valid: true, Bool: false},
		{},
	} {
		require.NoError(t, db.Model(&user).UpdateColumn("email_verified", status).Error)
		var persisted OauthUser
		require.NoError(t, db.Where("id = ?", "old-user").First(&persisted).Error)
		require.Equal(t, status, persisted.EmailVerified)
	}

	// The migration is also safe when the column already exists.
	require.NoError(t, migrate0008(db, "user_email_verified"))
}
