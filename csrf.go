package authkit

import (
	"crypto/subtle"
	"net/http"

	"github.com/gin-gonic/gin"
)

func CSRF(onError func(*gin.Context, error)) gin.HandlerFunc {
	fail := func(c *gin.Context, err error) {
		onError(c, err)
		c.Abort()
	}

	return func(c *gin.Context) {
		viaCookie := c.GetHeader("X-Client-Type") == "web"

		if err := validateCSRF(c, viaCookie); err != nil {
			fail(c, err)
			return
		}
	}
}

func validateCSRF(c *gin.Context, viaCookie bool) *Error {
	if viaCookie && isUnsafe(c.Request.Method) && !csrfValid(c) {
		return &Error{Code: ErrCSRFInvalid, Message: "Missing or invalid CSRF"}
	}
	return nil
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
