package testmode

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/RichardKnop/go-oauth2-server/models"
	"github.com/RichardKnop/go-oauth2-server/util"
	"github.com/RichardKnop/go-oauth2-server/util/response"
	"github.com/gorilla/mux"
	"github.com/jinzhu/gorm"
)

// optionalBool distinguishes an omitted field from explicit null and
// either JSON boolean in partial identity updates.
type optionalBool struct {
	Present bool
	Value   sql.NullBool
}

func (b *optionalBool) UnmarshalJSON(data []byte) error {
	var value *bool
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	b.Present = true
	b.Value = sql.NullBool{}
	if value != nil {
		b.Value = sql.NullBool{Bool: *value, Valid: true}
	}
	return nil
}

type identityRequest struct {
	Sub           *string      `json:"sub,omitempty"`
	Email         *string      `json:"email,omitempty"`
	EmailVerified optionalBool `json:"email_verified,omitempty"`
	DisplayName   *string      `json:"display_name,omitempty"`
}

type identityResponse struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	Email         string `json:"email,omitempty"`
	EmailVerified *bool  `json:"email_verified,omitempty"`
	DisplayName   string `json:"display_name,omitempty"`
	Sub           string `json:"sub,omitempty"`
}

// updateIdentity implements POST /test/users/{id}/identity. Only fields
// present in the request body are updated; missing fields are left alone.
// Pass an explicit empty string to clear a text field, or null to clear
// email verification.
func (s *Service) updateIdentity(w http.ResponseWriter, r *http.Request) {
	userID := mux.Vars(r)["id"]
	if userID == "" {
		response.Error(w, "user id required", http.StatusBadRequest)
		return
	}

	var req identityRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}

	tx := s.db.Begin()
	if tx.Error != nil {
		response.Error(w, tx.Error.Error(), http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()

	user := new(models.OauthUser)
	query := tx.Where("id = ?", userID)
	if tx.Dialect().GetName() == "postgres" {
		query = query.Set("gorm:query_option", "FOR UPDATE")
	}
	if err := query.First(user).Error; err != nil {
		if gorm.IsRecordNotFoundError(err) {
			response.Error(w, "user not found", http.StatusNotFound)
		} else {
			response.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}

	updates := map[string]interface{}{}
	email := user.Email
	if req.Email != nil {
		email = util.StringOrNull(*req.Email)
		updates["email"] = email
		if email != user.Email {
			updates["email_verified"] = sql.NullBool{}
		}
	}
	if req.EmailVerified.Present {
		verified := req.EmailVerified.Value
		if verified.Valid && verified.Bool && (!email.Valid || email.String == "") {
			response.Error(w, "email_verified requires an email address", http.StatusBadRequest)
			return
		}
		updates["email_verified"] = verified
	}
	if req.DisplayName != nil {
		updates["display_name"] = util.StringOrNull(*req.DisplayName)
	}
	if req.Sub != nil {
		updates["sub_override"] = util.StringOrNull(*req.Sub)
	}
	if len(updates) > 0 {
		if err := tx.Model(user).Updates(updates).Error; err != nil {
			response.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	// Re-read so the response reflects what was actually persisted.
	if err := tx.Where("id = ?", userID).First(user).Error; err != nil {
		response.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := tx.Commit().Error; err != nil {
		response.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	response.WriteJSON(w, marshalIdentity(user), http.StatusOK)
}

type swapSubjectRequest struct {
	NewSub string `json:"new_sub"`
}

// swapSubject implements POST /test/users/{id}/swap-subject. Stronger
// variant of identity update that only touches sub_override. Empty string
// clears the override (userinfo falls back to the user's UUID).
func (s *Service) swapSubject(w http.ResponseWriter, r *http.Request) {
	userID := mux.Vars(r)["id"]
	if userID == "" {
		response.Error(w, "user id required", http.StatusBadRequest)
		return
	}

	var req swapSubjectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}

	user := new(models.OauthUser)
	if s.db.Where("id = ?", userID).First(user).RecordNotFound() {
		response.Error(w, "user not found", http.StatusNotFound)
		return
	}

	if err := s.db.Model(user).Update("sub_override", util.StringOrNull(req.NewSub)).Error; err != nil {
		response.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	s.db.Where("id = ?", userID).First(user)
	response.WriteJSON(w, marshalIdentity(user), http.StatusOK)
}

func marshalIdentity(user *models.OauthUser) identityResponse {
	resp := identityResponse{
		ID:       user.ID,
		Username: user.Username,
	}
	if user.Email.Valid {
		resp.Email = user.Email.String
	}
	if user.EmailVerified.Valid {
		verified := user.EmailVerified.Bool
		resp.EmailVerified = &verified
	}
	if user.DisplayName.Valid {
		resp.DisplayName = user.DisplayName.String
	}
	if user.SubOverride.Valid {
		resp.Sub = user.SubOverride.String
	}
	return resp
}
