package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestVerifyToken(t *testing.T) {
	privData, err := os.ReadFile("../../test/sample_key")
	if err != nil {
		t.Fatal(err)
	}
	priv, err := jwt.ParseRSAPrivateKeyFromPEM(privData)
	if err != nil {
		t.Fatal(err)
	}
	pubData, err := os.ReadFile("../../test/sample_key.pub")
	if err != nil {
		t.Fatal(err)
	}

	claims := jwt.MapClaims{"foo": "bar"}
	rsToken, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}
	// An HS256 token whose HMAC secret is the bytes of the public key file.
	hsToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(pubData)
	if err != nil {
		t.Fatal(err)
	}

	var tests = []struct {
		name    string
		token   string
		alg     string
		wantErr bool
	}{
		{"RS256 token with -alg RS256", rsToken, "RS256", false},
		{"RS256 token without -alg", rsToken, "", true},
		{"HS256 token signed with public key without -alg", hsToken, "", true},
		{"HS256 token signed with public key with -alg RS256", hsToken, "RS256", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tokPath := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(tokPath, []byte(tt.token), 0o600); err != nil {
				t.Fatal(err)
			}

			oldAlg, oldKey, oldVerify := *flagAlg, *flagKey, *flagVerify
			t.Cleanup(func() {
				*flagAlg, *flagKey, *flagVerify = oldAlg, oldKey, oldVerify
			})
			*flagAlg = tt.alg
			*flagKey = "../../test/sample_key.pub"
			*flagVerify = tokPath

			err := verifyToken()
			if (err != nil) != tt.wantErr {
				t.Errorf("verifyToken() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
