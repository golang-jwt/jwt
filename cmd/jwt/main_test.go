package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestVerifyToken(t *testing.T) {
	pubKey, err := os.ReadFile("../../test/sample_key.pub")
	if err != nil {
		t.Fatal(err)
	}
	privKey, err := os.ReadFile("../../test/sample_key")
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := jwt.ParseRSAPrivateKeyFromPEM(privKey)
	if err != nil {
		t.Fatal(err)
	}

	claims := jwt.MapClaims{"foo": "bar"}
	// HS256 token whose HMAC secret is the public RSA key file
	forged, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(pubKey)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(rsaKey)
	if err != nil {
		t.Fatal(err)
	}

	var verifyTestData = []struct {
		name  string
		token string
		alg   string
		valid bool
	}{
		{"RS256 token, -alg RS256", signed, "RS256", true},
		{"RS256 token, no -alg", signed, "", false},
		{"HS256 token signed with public key, no -alg", forged, "", false},
		{"HS256 token signed with public key, -alg RS256", forged, "RS256", false},
	}

	for _, data := range verifyTestData {
		t.Run(data.name, func(t *testing.T) {
			tokenFile := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(tokenFile, []byte(data.token), 0o600); err != nil {
				t.Fatal(err)
			}

			*flagAlg = data.alg
			*flagKey = "../../test/sample_key.pub"
			*flagVerify = tokenFile
			t.Cleanup(func() { *flagAlg, *flagKey, *flagVerify = "", "", "" })

			err := verifyToken()
			if data.valid && err != nil {
				t.Errorf("expected token to verify, got error: %v", err)
			}
			if !data.valid && err == nil {
				t.Errorf("expected verification to fail")
			}
		})
	}
}
