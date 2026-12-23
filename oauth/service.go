package oauth

import (
	"github.com/RichardKnop/go-oauth2-server/config"
	"github.com/RichardKnop/go-oauth2-server/oauth/roles"
	"github.com/RichardKnop/go-oauth2-server/oidc"
	"github.com/RichardKnop/go-oauth2-server/telemetry/oauthtelem"
	"github.com/jinzhu/gorm"
)

// Service struct keeps objects to avoid passing them around
type Service struct {
	cnf          *config.Config
	db           *gorm.DB
	allowedRoles []string
	telem        *oauthtelem.Recorder
	oidc         *oidc.Provider
}

// NewService returns a new Service instance
func NewService(cnf *config.Config, db *gorm.DB, providers ...*oidc.Provider) *Service {
	s := &Service{
		cnf:          cnf,
		db:           db,
		allowedRoles: []string{roles.Superuser, roles.User},
		telem:        oauthtelem.New(cnf.Telemetry),
	}
	if len(providers) > 0 {
		s.oidc = providers[0]
	}
	return s
}

// OIDCEnabled reports whether this service has a configured OIDC provider.
func (s *Service) OIDCEnabled() bool { return s.oidc != nil }

// GetConfig returns config.Config instance
func (s *Service) GetConfig() *config.Config {
	return s.cnf
}

// RestrictToRoles restricts this service to only specified roles
func (s *Service) RestrictToRoles(allowedRoles ...string) {
	s.allowedRoles = allowedRoles
}

// IsRoleAllowed returns true if the role is allowed to use this service
func (s *Service) IsRoleAllowed(role string) bool {
	for _, allowedRole := range s.allowedRoles {
		if role == allowedRole {
			return true
		}
	}
	return false
}

// Close stops any running services
func (s *Service) Close() {}
