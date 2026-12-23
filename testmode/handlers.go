package testmode

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/RichardKnop/go-oauth2-server/models"
	"github.com/RichardKnop/go-oauth2-server/oauth/roles"
	"github.com/RichardKnop/go-oauth2-server/util"
	"github.com/RichardKnop/go-oauth2-server/util/response"
	"github.com/RichardKnop/uuid"
)

type createClientRequest struct {
	Key         string `json:"key"`
	Secret      string `json:"secret"`
	RedirectURI string `json:"redirect_uri"`

	// Scope is a space-delimited list of scope names. Each token is
	// upserted into oauth_scopes (idempotent on the unique scope
	// column, is_default=false) so the client may immediately request
	// it at /test/authorize. Already-seeded scopes are no-ops.
	Scope string `json:"scope,omitempty"`

	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`
	RequirePKCE             bool   `json:"require_pkce,omitempty"`
}

type clientResponse struct {
	ID                      string `json:"id"`
	Key                     string `json:"key"`
	RedirectURI             string `json:"redirect_uri,omitempty"`
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`
	RequirePKCE             bool   `json:"require_pkce,omitempty"`
}

// registerScopes upserts each space-delimited token from `raw` into
// oauth_scopes (idempotent on the unique scope column). Empty input
// is a no-op. New rows are created with is_default=false; the default
// flag belongs to the seed.
//
// Implementation note: explicit find-then-create rather than gorm v1's
// FirstOrCreate because FirstOrCreate keys off the destination's
// primary key when set, and we'd be passing a freshly-generated UUID
// every call — that misses the already-stored row and the subsequent
// Create trips the unique constraint on `scope`.
func (s *Service) registerScopes(raw string) error {
	for _, tok := range strings.Fields(raw) {
		var existing models.OauthScope
		if !s.db.Where("scope = ?", tok).First(&existing).RecordNotFound() {
			continue
		}
		sc := models.OauthScope{
			MyGormModel: models.MyGormModel{
				ID:        uuid.New(),
				CreatedAt: time.Now().UTC(),
			},
			Scope:     tok,
			IsDefault: false,
		}
		if err := s.db.Create(&sc).Error; err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) createClient(w http.ResponseWriter, r *http.Request) {
	var req createClientRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Key == "" {
		response.Error(w, "key is required", http.StatusBadRequest)
		return
	}
	if err := s.registerScopes(req.Scope); err != nil {
		response.Error(w, "registering scope: "+err.Error(), http.StatusInternalServerError)
		return
	}

	client, err := s.oauthService.CreateClient(req.Key, req.Secret, req.RedirectURI, req.TokenEndpointAuthMethod, req.RequirePKCE)
	if err != nil {
		response.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	response.WriteJSON(w, clientResponse{
		ID:                      client.ID,
		Key:                     client.Key,
		RedirectURI:             client.RedirectURI.String,
		TokenEndpointAuthMethod: client.TokenEndpointAuthMethod,
		RequirePKCE:             client.RequirePKCE,
	}, http.StatusCreated)
}

type createUserRequest struct {
	Username      string       `json:"username"`
	Password      string       `json:"password"`
	Role          string       `json:"role"`
	Email         string       `json:"email,omitempty"`
	EmailVerified optionalBool `json:"email_verified,omitempty"`
	DisplayName   string       `json:"display_name,omitempty"`
	Sub           string       `json:"sub,omitempty"`
}

type userResponse struct {
	identityResponse
	Role string `json:"role"`
}

func (s *Service) createUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Username == "" {
		response.Error(w, "username is required", http.StatusBadRequest)
		return
	}
	if req.EmailVerified.Value.Valid && req.EmailVerified.Value.Bool && req.Email == "" {
		response.Error(w, "email_verified requires an email address", http.StatusBadRequest)
		return
	}
	role := req.Role
	if role == "" {
		role = roles.User
	}

	tx := s.db.Begin()
	if tx.Error != nil {
		response.Error(w, tx.Error.Error(), http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()

	user, err := s.oauthService.CreateUserTx(tx, role, req.Username, req.Password)
	if err != nil {
		response.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Apply identity attributes if any were supplied at creation time.
	updates := map[string]interface{}{}
	if req.Email != "" {
		updates["email"] = util.StringOrNull(req.Email)
	}
	if req.EmailVerified.Present {
		updates["email_verified"] = req.EmailVerified.Value
	}
	if req.DisplayName != "" {
		updates["display_name"] = util.StringOrNull(req.DisplayName)
	}
	if req.Sub != "" {
		updates["sub_override"] = util.StringOrNull(req.Sub)
	}
	if len(updates) > 0 {
		if err := tx.Model(user).Updates(updates).Error; err != nil {
			response.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := tx.Where("id = ?", user.ID).First(user).Error; err != nil {
			response.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if err := tx.Commit().Error; err != nil {
		response.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	response.WriteJSON(w, userResponse{identityResponse: marshalIdentity(user), Role: user.RoleID.String}, http.StatusCreated)
}

func (s *Service) health(w http.ResponseWriter, r *http.Request) {
	response.WriteJSON(w, map[string]string{
		"status": "ok",
		"mode":   "test",
	}, http.StatusOK)
}
