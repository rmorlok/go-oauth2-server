package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/RichardKnop/go-oauth2-server/models"
	"github.com/RichardKnop/go-oauth2-server/oauth"
	"github.com/RichardKnop/go-oauth2-server/session"
)

// ErrIncorrectResponseType a form value for response_type was not set to token or code
var ErrIncorrectResponseType = errors.New("Response type not one of token or code")

func (s *Service) authorizeForm(w http.ResponseWriter, r *http.Request) {
	sessionService, client, _, responseType, _, err := s.authorizeCommon(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Render the template
	errMsg, _ := sessionService.GetFlashMessage()
	query := r.URL.Query()
	query.Set("login_redirect_uri", r.URL.Path)
	clientInitial := "A"
	for _, character := range client.Key {
		clientInitial = strings.ToUpper(string(character))
		break
	}
	renderPage(w, r, "authorize.html", map[string]interface{}{
		"error":         errMsg,
		"clientID":      client.Key,
		"clientInitial": clientInitial,
		"queryString":   getQueryString(query),
		"scopes":        strings.Fields(r.Form.Get("scope")),
		"showLogout":    true,
		"token":         responseType == "token",
	})
}

func (s *Service) authorize(w http.ResponseWriter, r *http.Request) {
	_, client, user, responseType, redirectURI, err := s.authorizeCommon(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Get the state parameter
	state := r.Form.Get("state")

	// Has the resource owner or authorization server denied the request?
	authorized := len(r.Form.Get("allow")) > 0
	if s.oauthService.OIDCEnabled() && oauth.HasAllScopes(r.Form.Get("scope"), "openid") {
		// Authorization query parameters belong to the relying party, while
		// the user's decision must come from the posted consent form.
		authorized = r.PostForm.Get("allow") != "" && r.PostForm.Get("deny") == ""
	}
	if !authorized {
		errorRedirect(w, r, redirectURI, "access_denied", state, responseType)
		return
	}

	// Check the requested scope
	scope, err := s.oauthService.GetScope(r.Form.Get("scope"))
	if err != nil {
		errorRedirect(w, r, redirectURI, "invalid_scope", state, responseType)
		return
	}

	query := redirectURI.Query()

	// When response_type == "code", we will grant an authorization code
	if responseType == "code" {
		// PKCE parameters from the original /web/authorize request (RFC 7636).
		codeChallenge := r.Form.Get("code_challenge")
		codeChallengeMethod := r.Form.Get("code_challenge_method")
		var nonce *string
		if r.Form.Has("nonce") {
			value := r.Form.Get("nonce")
			nonce = &value
		}
		storedRedirectURI := redirectURI.String()
		if s.oauthService.OIDCEnabled() && oauth.HasAllScopes(scope, "openid") {
			storedRedirectURI = r.Form.Get("redirect_uri")
		}

		// Create a new authorization code
		authorizationCode, err := s.oauthService.GrantAuthorizationCodeWithOptions(
			client,                       // client
			user,                         // user
			s.cnf.Oauth.AuthCodeLifetime, // expires in
			storedRedirectURI,            // redirect URI
			scope,                        // scope
			codeChallenge,                // code_challenge (RFC 7636)
			codeChallengeMethod,          // code_challenge_method
			oauth.AuthorizationCodeOptions{Nonce: nonce},
		)
		if err != nil {
			errorCode := "server_error"
			if s.oauthService.OIDCEnabled() && oauth.HasAllScopes(scope, "openid") {
				switch err {
				case oauth.ErrPKCEInvalidRequest, oauth.ErrPKCEMethodUnsupported, oauth.ErrClientRequiresPKCE:
					errorCode = "invalid_request"
				}
			}
			errorRedirect(w, r, redirectURI, errorCode, state, responseType)
			return
		}

		// Set query string params for the redirection URL
		query.Set("code", authorizationCode.Code)
		// Add state param if present (recommended)
		if state != "" {
			query.Set("state", state)
		}
		// And we're done here, redirect
		redirectToCallback(redirectURI, query, w, r)
		return
	}

	// When response_type == "token", we will directly grant an access token
	if responseType == "token" {
		// Get access token lifetime from user input
		lifetime, err := strconv.Atoi(r.Form.Get("lifetime"))
		if err != nil {
			errorRedirect(w, r, redirectURI, "server_error", state, responseType)
			return
		}

		// Grant an access token
		accessToken, err := s.oauthService.GrantAccessToken(
			client,   // client
			user,     // user
			lifetime, // expires in
			scope,    // scope
		)
		if err != nil {
			errorRedirect(w, r, redirectURI, "server_error", state, responseType)
			return
		}

		// Set query string params for the redirection URL
		query.Set("access_token", accessToken.Token)
		query.Set("expires_in", fmt.Sprintf("%d", s.cnf.Oauth.AccessTokenLifetime))
		query.Set("token_type", "Bearer")
		query.Set("scope", scope)
		// Add state param if present (recommended)
		if state != "" {
			query.Set("state", state)
		}
		// And we're done here, redirect
		redirectWithFragment(redirectURI.String(), query, w, r)
	}
}

func (s *Service) authorizeCommon(r *http.Request) (session.ServiceInterface, *models.OauthClient, *models.OauthUser, string, *url.URL, error) {
	// Get the session service from the request context
	sessionService, err := getSessionService(r)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}

	// Get the client from the request context
	client, err := getClient(r)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}

	// Get the user session
	userSession, err := sessionService.GetUserSession()
	if err != nil {
		return nil, nil, nil, "", nil, err
	}

	// Fetch the user
	user, err := s.oauthService.FindUserByUsername(
		userSession.Username,
	)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}

	// Check the response_type is either "code" or "token"
	responseType := r.Form.Get("response_type")
	if responseType != "code" && responseType != "token" {
		return nil, nil, nil, "", nil, ErrIncorrectResponseType
	}

	// Fallback to the client redirect URI if not in query string
	redirectURI := r.Form.Get("redirect_uri")
	if s.oauthService.OIDCEnabled() && oauth.HasAllScopes(r.Form.Get("scope"), "openid") {
		if responseType != "code" {
			return nil, nil, nil, "", nil, ErrIncorrectResponseType
		}
		parsedRedirectURI, err := oauth.ValidateOIDCRedirectURI(client, redirectURI)
		if err != nil {
			return nil, nil, nil, "", nil, err
		}
		return sessionService, client, user, responseType, parsedRedirectURI, nil
	}
	if redirectURI == "" {
		redirectURI = client.RedirectURI.String
	}

	// // Parse the redirect URL
	parsedRedirectURI, err := url.ParseRequestURI(redirectURI)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}

	return sessionService, client, user, responseType, parsedRedirectURI, nil
}
