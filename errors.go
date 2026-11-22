package authkit

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	ErrUnauthorized = "UNAUTHORIZED"
	ErrTokenExpired = "TOKEN_EXPIRED"
	ErrCSRFInvalid  = "CSRF_INVALID"
	ErrInvalidToken = "INVALID_TOKEN"
)

type Error struct {
	Code    string
	Message string
	Err     error
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }
func (e *Error) Unwrap() error { return e.Err }

func JSONErrorHandler(c *gin.Context, err error) {
	_ = c.Error(err)
	var ae *Error
	if !errors.As(err, &ae) {
		ae = &Error{Code: ErrUnauthorized, Message: "Unauthorized", Err: err}
	}
	status := http.StatusUnauthorized
	if ae.Code == ErrCSRFInvalid {
		status = http.StatusForbidden
	}
	c.AbortWithStatusJSON(status, gin.H{"code": ae.Code, "message": ae.Message})
}
