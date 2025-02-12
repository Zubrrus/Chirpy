package auth

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestGetBearerToken(t *testing.T) {
	tokenSecret := "vahwiVo787/O4zEokCaqb7kP82vV1ELoVdIqT9e9kn00TocSwAqrNZmR+wYph9clMJxe2m6I2gWoiU4yqqJ+Mg=="
	userID := uuid.New()
	expiresIn := 5 * time.Minute
	token_req, _ := MakeJWT(userID, tokenSecret, expiresIn)

	req, err := http.NewRequest("GET", "https://example.com", nil)
	if err != nil {
		fmt.Println("Error creating request:", err)
		return
	}

	req.Header.Set("Authorization", "Bearer "+token_req)

	token_resp, _ := GetBearerToken(req.Header)

	if token_resp != token_req {
		t.Error("Tokens mismatched")
	}
}
