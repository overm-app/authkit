package authkit

import (
	"uuid"

	"github.com/golang-jwt/jwt/v4"
)

type JWTClaims struct {
	jwt.RegisteredClaims
	Email string `json:"email"`
	Name  string `json:"name"`
	SessionID uuid.UUID `json:"sessionID"`
}

const (
	AccessCookie = "overm_access_token"
	CSRFCookie   = "overm_csrf_token"
	CSRFHeader   = "X-CSRF-Token"
)
