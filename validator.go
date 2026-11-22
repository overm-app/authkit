package authkit

import (
	"errors"

	"github.com/golang-jwt/jwt/v4"
)

type Validator struct {
	secret []byte
}

func NewValidator(secret []byte) (*Validator, error) {
	if len(secret) < 32 {
		return nil, errors.New("authkit: secret must be at least 32 bytes")
	}
	return &Validator{secret: secret}, nil
}

func (v *Validator) ValidateToken(tokenString string) (*JWTClaims, error) {
	parsed, err := jwt.ParseWithClaims(tokenString, &JWTClaims{},
		func(*jwt.Token) (any, error) { return v.secret, nil },
		jwt.WithValidMethods([]string{"HS256"}),
	)
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, &Error{Code: ErrTokenExpired, Message: "Tooken has expired", Err: err}
		}
		return nil, &Error{Code: ErrUnauthorized, Message: "Invalid token", Err: err}
	}
	claims, ok := parsed.Claims.(*JWTClaims)
	if !ok || !parsed.Valid {
		return nil, &Error{Code: ErrUnauthorized, Message: "Invalid token claims"}
	}
	return claims, nil
}
