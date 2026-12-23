package models

import (
	"database/sql"
	"net"
	"testing"
	"time"

	"github.com/RichardKnop/go-oauth2-server/config"
	"github.com/RichardKnop/go-oauth2-server/database"
	"github.com/jinzhu/gorm"
	"github.com/stretchr/testify/require"
)

func TestEmailVerificationMigration(t *testing.T) {
	testMigrationDatabases(t, checkEmailVerificationMigration)
}

func checkEmailVerificationMigration(t *testing.T, db *gorm.DB) {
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

func testMigrationDatabases(t *testing.T, check func(*testing.T, *gorm.DB)) {
	t.Helper()
	t.Run("SQLite", func(t *testing.T) {
		cnf := &config.Config{Database: config.DatabaseConfig{Type: "sqlite3", DatabaseName: ":memory:"}}
		db, err := database.NewDatabase(cnf)
		require.NoError(t, err)
		t.Cleanup(func() { db.Close() })
		check(t, db)
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		// The repository's Docker/CI harness provides this service. Local
		// package tests can still run their SQLite case without PostgreSQL.
		conn, err := net.DialTimeout("tcp", "postgres:5432", time.Second)
		if err != nil {
			t.Skip("PostgreSQL test service unavailable")
		}
		conn.Close()
		cnf := &config.Config{Database: config.DatabaseConfig{
			Type: "postgres", Host: "postgres", Port: 5432, User: "go_oauth2_server", DatabaseName: "go_oauth2_server",
		}}
		db, err := database.NewDatabase(cnf)
		require.NoError(t, err)
		t.Cleanup(func() { db.Close() })
		// Isolate the old schema and all its DDL in a transaction, preserving
		// any other data and tables in the harness's PostgreSQL database.
		tx := db.Begin()
		require.NoError(t, tx.Error)
		t.Cleanup(func() { tx.Rollback() })
		require.NoError(t, tx.Exec("CREATE SCHEMA oidc_migration_test").Error)
		require.NoError(t, tx.Exec("SET LOCAL search_path TO oidc_migration_test").Error)
		check(t, tx)
	})
}
