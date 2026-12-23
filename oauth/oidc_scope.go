package oauth

import (
	"time"

	"github.com/RichardKnop/uuid"
	"github.com/jinzhu/gorm"
)

// EnsureOIDCScope makes the opt-in openid scope available even in an
// existing database that was seeded before OIDC support was added.
func EnsureOIDCScope(db *gorm.DB) error {
	now := time.Now().UTC()
	return db.Exec(`INSERT INTO oauth_scopes (id, scope, is_default, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT (scope) DO UPDATE SET is_default = FALSE, deleted_at = NULL`,
		uuid.New(), "openid", false, now, now).Error
}
