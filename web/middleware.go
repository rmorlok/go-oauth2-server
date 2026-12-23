package web

import (
	"net/http"

	"github.com/RichardKnop/go-oauth2-server/oauth"
	"github.com/RichardKnop/go-oauth2-server/session"
	"github.com/gorilla/context"
)

// oidcAuthorizeMiddleware validates the OIDC callback even before login,
// so an invalid authorization request cannot redirect to an unregistered
// destination after a user approves or denies consent.
type oidcAuthorizeMiddleware struct {
	service ServiceInterface
}

func (m *oidcAuthorizeMiddleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	oauthService := m.service.GetOauthService()
	var requestedOIDC bool
	if oauthService.OIDCEnabled() {
		for _, scope := range r.Form["scope"] {
			if oauth.HasAllScopes(scope, "openid") {
				requestedOIDC = true
				break
			}
		}
	}
	if !requestedOIDC {
		next(w, r)
		return
	}

	// The consent form posts the decision while retaining authorization
	// parameters in the URL. Refuse conflicting or repeated parameters.
	for _, parameter := range []string{"client_id", "response_type", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method"} {
		if len(r.Form[parameter]) > 1 {
			http.Error(w, "duplicate authorization parameter", http.StatusBadRequest)
			return
		}
	}
	client, err := oauthService.FindClientByClientID(r.Form.Get("client_id"))
	if err != nil {
		http.Error(w, "invalid client", http.StatusBadRequest)
		return
	}
	if _, err := oauth.ValidateOIDCRedirectURI(client, r.Form.Get("redirect_uri")); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if r.Form.Get("response_type") != "code" {
		http.Error(w, "OIDC requires response_type=code", http.StatusBadRequest)
		return
	}
	next(w, r)
}

// parseFormMiddleware parses the form so r.Form becomes available
type parseFormMiddleware struct{}

// ServeHTTP as per the negroni.Handler interface
func (m *parseFormMiddleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	next(w, r)
}

// guestMiddleware just initialises session
type guestMiddleware struct {
	service ServiceInterface
}

// newGuestMiddleware creates a new guestMiddleware instance
func newGuestMiddleware(service ServiceInterface) *guestMiddleware {
	return &guestMiddleware{service: service}
}

// ServeHTTP as per the negroni.Handler interface
func (m *guestMiddleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	// Initialise the session service
	sessionService := m.service.GetSessionService().ForRequest(r, w)

	// Attempt to start the session
	if err := sessionService.StartSession(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	context.Set(r, sessionServiceKey, sessionService)

	next(w, r)
}

// loggedInMiddleware initialises session and makes sure the user is logged in
type loggedInMiddleware struct {
	service ServiceInterface
}

// newLoggedInMiddleware creates a new loggedInMiddleware instance
func newLoggedInMiddleware(service ServiceInterface) *loggedInMiddleware {
	return &loggedInMiddleware{service: service}
}

// ServeHTTP as per the negroni.Handler interface
func (m *loggedInMiddleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	// Initialise the session service
	sessionService := m.service.GetSessionService().ForRequest(r, w)

	// Attempt to start the session
	if err := sessionService.StartSession(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	context.Set(r, sessionServiceKey, sessionService)

	// Try to get a user session
	userSession, err := sessionService.GetUserSession()
	if err != nil {
		m.redirectToLogin(w, r)
		return
	}

	// Authenticate
	if err := m.authenticate(userSession); err != nil {
		m.redirectToLogin(w, r)
		return
	}

	// Update the user session
	sessionService.SetUserSession(userSession)

	next(w, r)
}

func (m *loggedInMiddleware) redirectToLogin(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if m.service.GetOauthService().OIDCEnabled() && oauth.HasAllScopes(r.Form.Get("scope"), "openid") {
		// A POST authorization request may carry its parameters in the
		// body. Preserve the validated request through login without
		// carrying any consent decision into the next page.
		for _, parameter := range []string{"client_id", "response_type", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method"} {
			if r.Form.Has(parameter) {
				query.Set(parameter, r.Form.Get(parameter))
			}
		}
		query.Del("allow")
		query.Del("deny")
	}
	query.Set("login_redirect_uri", r.URL.Path)
	redirectWithQueryString("/web/login", query, w, r)
}

func (m *loggedInMiddleware) authenticate(userSession *session.UserSession) error {
	// Try to authenticate with the stored access token
	_, err := m.service.GetOauthService().Authenticate(userSession.AccessToken)
	if err == nil {
		// Access token valid, return
		return nil
	}
	// Access token might be expired, let's try refreshing...

	// Fetch the client
	client, err := m.service.GetOauthService().FindClientByClientID(
		userSession.ClientID, // client ID
	)
	if err != nil {
		return err
	}

	// Validate the refresh token
	theRefreshToken, err := m.service.GetOauthService().GetValidRefreshToken(
		userSession.RefreshToken, // refresh token
		client,                   // client
	)
	if err != nil {
		return err
	}

	// Log in the user
	accessToken, refreshToken, err := m.service.GetOauthService().Login(
		theRefreshToken.Client,
		theRefreshToken.User,
		theRefreshToken.Scope,
	)
	if err != nil {
		return err
	}

	userSession.AccessToken = accessToken.Token
	userSession.RefreshToken = refreshToken.Token

	return nil
}

// clientMiddleware takes client_id param from the query string and
// makes a database lookup for a client with the same client ID
type clientMiddleware struct {
	service ServiceInterface
}

// newClientMiddleware creates a new clientMiddleware instance
func newClientMiddleware(service ServiceInterface) *clientMiddleware {
	return &clientMiddleware{service: service}
}

// ServeHTTP as per the negroni.Handler interface
func (m *clientMiddleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	// Fetch the client
	client, err := m.service.GetOauthService().FindClientByClientID(
		r.Form.Get("client_id"), // client ID
	)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	context.Set(r, clientKey, client)

	next(w, r)
}
