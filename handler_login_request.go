package main

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/Zubrrus/Chirpy/internal/auth"
	"github.com/Zubrrus/Chirpy/internal/database"
	"github.com/google/uuid"
)

const tokenExpiresDefault = 1 * time.Hour
const refreshTokenExpiresDefault = 1440 * time.Hour

type UserWithToken struct {
	User
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token"`
}

type loginParameters struct {
	Password string `json:"password"`
	Email    string `json:"email"`
}

func (cfg *apiConfig) handlerLoginRequest(w http.ResponseWriter, r *http.Request) {
	decoder := json.NewDecoder(r.Body)
	params := loginParameters{}
	err := decoder.Decode(&params)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Couldn't decode parameters", err)
		return
	}

	user, err := cfg.db.GetUserByEmail(r.Context(), params.Email)
	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "Incorrect email or password", err)
		return
	}

	err = auth.CheckPasswordHash(params.Password, user.HashedPassword)
	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "Incorrect email or password", err)
		return
	}

	accessToken, err := auth.MakeJWT(
		user.ID,
		cfg.jwtSecret,
		tokenExpiresDefault,
	)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Couldn't create access JWT", err)
		return
	}

	refreshToken, err := auth.MakeRefreshToken()
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Couldn't create refresh token", err)
		return
	}

	_, err = cfg.db.CreateRefreshToken(
		r.Context(),
		packCreateRefreshTokenParams(
			refreshToken,
			user.ID,
			time.Now().UTC().Add(refreshTokenExpiresDefault),
		),
	)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Couldn't save refresh token", err)
		return
	}

	respondWithJSON(w, http.StatusOK, packUserWithToken(user, accessToken, refreshToken))
}

func packUserWithToken(user database.User, token, refreshToken string) UserWithToken {
	return UserWithToken{
		User:         packUser(user),
		Token:        token,
		RefreshToken: refreshToken,
	}
}

func packCreateRefreshTokenParams(
	refreshToken string,
	userID uuid.UUID,
	expiresAt time.Time,
) database.CreateRefreshTokenParams {
	return database.CreateRefreshTokenParams{
		Token:     refreshToken,
		UserID:    userID,
		ExpiresAt: expiresAt,
	}
}
