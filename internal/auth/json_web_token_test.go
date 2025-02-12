package auth

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestJWS(t *testing.T) {
	tokenSecret1 := "secret1"
	tokenSecret2 := "secret2"
	userID1 := uuid.New()
	userID2 := uuid.New()
	expiresIn1 := 5 * time.Minute
	expiresIn2 := 1 * time.Second
	token1, _ := MakeJWT(userID1, tokenSecret1, expiresIn1)
	token2, _ := MakeJWT(userID2, tokenSecret2, expiresIn2)

	tests := []struct {
		userID      uuid.UUID
		token       string
		tokenSecret string
		wantErr     bool
	}{
		{
			userID:      userID1,
			token:       token1,
			tokenSecret: tokenSecret1,
			wantErr:     false,
		},
		{
			userID:      userID2,
			token:       token2,
			tokenSecret: tokenSecret1,
			wantErr:     true,
		},
		{
			userID:      userID1,
			token:       token1,
			tokenSecret: tokenSecret2,
			wantErr:     true,
		},
		{
			userID:      userID2,
			token:       token2,
			tokenSecret: tokenSecret2,
			wantErr:     false,
		},
	}

	for i, tt := range tests {
		t.Run(fmt.Sprint("test ", i+1), func(t *testing.T) {
			_, err := ValidateJWT(tt.token, tt.tokenSecret)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateJWT() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}

	time.Sleep(2 * time.Second)
	_, err := ValidateJWT(token2, tokenSecret2)

	if err == nil {
		t.Errorf("token should have been expired")
	}
}
