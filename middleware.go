package authkit

import (
	"strings"
	"uuid"

	"github.com/gin-gonic/gin"
)

type TokenValidator interface {
	ValidateToken(token string) (*JWTClaims, error)
}

func Auth(v TokenValidator, onError func(*gin.Context, error)) gin.HandlerFunc {
	fail := func(c *gin.Context, err error) {
		onError(c, err)
		c.Abort()
	}

	return func(c *gin.Context) {
		token, viaCookie, err := extractToken(c)
		if err != nil {
			fail(c, err)
			return
		}

		claims, err := v.ValidateToken(token)
		if err != nil {
			fail(c, err)
			return
		}

		if error := validateCSRF(c, viaCookie); error != nil {
			fail(c, error)
			return
		}

		if claims.SessionID == uuid.Nil() {
			fail(c, &Error{Code: ErrUnauthorized, Message: "Missing authorization parameters"})
			return
		}
		userID, err := uuid.Parse(claims.Subject)
		if err != nil {
			fail(c, &Error{Code: ErrUnauthorized, Message: "Invalid or missing user ID in token claims", Err: err})
			return
		}

		c.Set(UserIDKey, userID)
		c.Set(EmailKey, claims.Email)
		c.Set(NameKey, claims.Name)
		c.Set(SessionIDKey, claims.SessionID)
		c.Next()
	}
}

func UserID(c *gin.Context) (uuid.UUID, bool) {
    id, ok := c.Get(UserIDKey)
    u, isUUID := id.(uuid.UUID)
    return u, ok && isUUID
}

func SessionID(c *gin.Context) (uuid.UUID, bool) {
    id, ok := c.Get(SessionIDKey)
    u, isUUID := id.(uuid.UUID)
    return u, ok && isUUID
}

func extractToken(c *gin.Context) (token string, viaCookie bool, err error) {
	if c.GetHeader(ClientTypeHeader) == "web" {
		cookie, err := c.Cookie(AccessCookie)
		if err != nil {
			return "", true, &Error{Code: ErrUnauthorized, Message: "Missing session cookie", Err: err}
		}
		return cookie, true, nil
	}

	token, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
	if !ok || token == "" {
		return "", false, &Error{Code: ErrUnauthorized, Message: "Missing or malformed Authorization header"}
	}

	return token, false, nil
}
