package authkit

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
