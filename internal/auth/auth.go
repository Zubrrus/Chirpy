package auth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// JWT

type TokenType string

const (
	TokenTypeAccess TokenType = "chirpy-access"
)

func MakeRefreshToken() (string, error) {
	byteArray := make([]byte, 32)
	_, err := rand.Read(byteArray)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(byteArray), nil
}

func MakeJWT(userID uuid.UUID, tokenSecret string, expiresIn time.Duration) (string, error) {
	token := jwt.NewWithClaims(
		jwt.SigningMethodHS256,
		jwt.RegisteredClaims{
			Issuer:    string(TokenTypeAccess),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(expiresIn)),
			Subject:   userID.String(),
		})
	return token.SignedString([]byte(tokenSecret))
}

func ValidateJWT(tokenString, tokenSecret string) (uuid.UUID, error) {
	var uid uuid.UUID

	claims := &jwt.RegisteredClaims{}

	token, err := jwt.ParseWithClaims(
		tokenString,
		claims,
		func(token *jwt.Token) (interface{}, error) {
			return []byte(tokenSecret), nil
		})
	if err != nil {
		return uid, err
	}

	if !token.Valid {
		return uid, jwt.ErrSignatureInvalid
	}

	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		return uid, err
	}

	return userID, nil
}

// Get token / api key from http header

func GetBearerToken(headers http.Header) (string, error) {
	token := headers.Get("Authorization")
	if len(token) == 0 {
		return "", errors.New("no auth header included in request")
	}
	token, found := strings.CutPrefix(token, "Bearer ")
	if !found {
		return "", errors.New("malformed authorization header")
	}

	return token, nil
}

func GetAPIKey(headers http.Header) (string, error) {
	key := headers.Get("Authorization")
	if len(key) == 0 {
		return "", errors.New("no auth header included in request")
	}
	key, found := strings.CutPrefix(key, "ApiKey ")
	if !found {
		return "", errors.New("malformed authorization header")
	}

	return key, nil
}

// Hash password

func HashPassword(password string) (string, error) {
	if len(password) == 0 {
		return "", errors.New("empty password")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func CheckPasswordHash(password, hash string) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
}
