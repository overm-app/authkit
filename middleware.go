package authkit

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	AccessCookie = "overm_access_token"
	CSRFCookie   = "overm_csrf_token"
	CSRFHeader   = "X-CSRF-Token"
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

		if viaCookie && isUnsafe(c.Request.Method) && !csrfValid(c) {
			fail(c, &Error{Code: ErrCSRFInvalid, Message: "Missing or invalid CSRF"})
			return
		}

		c.Set("user_id", claims.Subject)
		c.Set("user_email", claims.Email)
		c.Set("user_name", claims.Name)
		c.Next()
	}
}

func extractToken(c *gin.Context) (token string, viaCookie bool, err error) {
	if c.GetHeader("X-Client-Type") == "web" {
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

func isUnsafe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

func csrfValid(c *gin.Context) bool {
	cookie, err := c.Cookie(CSRFCookie)
	header := c.GetHeader(CSRFHeader)
	return err == nil && cookie != "" && header != "" && subtle.ConstantTimeCompare([]byte(cookie), []byte(header)) == 1
}
