package oauth

import (
	"net/http"
)

var (
	errStatusCodeMap = map[error]int{
		ErrAuthorizationCodeNotFound:     http.StatusNotFound,
		ErrAuthorizationCodeExpired:      http.StatusBadRequest,
		ErrAuthorizationCodeUserMissing:  http.StatusBadRequest,
		ErrInvalidRedirectURI:            http.StatusBadRequest,
		ErrInvalidScope:                  http.StatusBadRequest,
		ErrInvalidUsernameOrPassword:     http.StatusBadRequest,
		ErrRefreshTokenNotFound:          http.StatusNotFound,
		ErrRefreshTokenExpired:           http.StatusBadRequest,
		ErrRefreshTokenRevoked:           http.StatusBadRequest,
		ErrRequestedScopeCannotBeGreater: http.StatusBadRequest,
		ErrTokenMissing:                  http.StatusNotFound,
		ErrTokenHintInvalid:              http.StatusBadRequest,
		ErrAccessTokenNotFound:           http.StatusNotFound,
		ErrAccessTokenRevoked:            http.StatusUnauthorized,
		ErrPKCEInvalidRequest:            http.StatusBadRequest,
		ErrPKCEMethodUnsupported:         http.StatusBadRequest,
		ErrPKCEVerifierMissing:           http.StatusBadRequest,
		ErrPKCEVerifierMismatch:          http.StatusBadRequest,
		ErrPKCEVerifierUnexpected:        http.StatusBadRequest,
		ErrClientRequiresPKCE:            http.StatusBadRequest,
		ErrRefreshTokenNotFound:          http.StatusNotFound,
		ErrTokenMissing:                  http.StatusBadRequest,
		ErrTokenHintInvalid:              http.StatusBadRequest,
		ErrInvalidUsernameOrPassword:     http.StatusUnauthorized,
	}
)

func getErrStatusCode(err error) int {
	code, ok := errStatusCodeMap[err]
	if ok {
		return code
	}

	return http.StatusInternalServerError
}
