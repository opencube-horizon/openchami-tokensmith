// SPDX-FileCopyrightText: 2026 OpenCHAMI Contributors
//
// SPDX-License-Identifier: MIT

package authn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openchami/tokensmith/pkg/authz"
)

const externalIssuer = "https://idp.example.test/oauth2/openid/openchami"

// externalToken returns an ES256 token shaped like Kanidm's: a short hex kid
// and no TokenSmith session claims.
func externalToken(t *testing.T, priv *ecdsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = "15b6f3faf1f4"
	s, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return s
}

func externalClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss":   externalIssuer,
		"aud":   "openchami",
		"sub":   "user-uuid",
		"iat":   time.Unix(100, 0).Unix(),
		"exp":   time.Unix(400, 0).Unix(),
		"roles": []string{"admin"},
	}
}

func ecJWKSServer(t *testing.T, pub *ecdsa.PublicKey) *httptest.Server {
	t.Helper()
	b, err := json.Marshal(map[string]any{"keys": []any{map[string]any{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "15b6f3faf1f4",
		"x": base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(make([]byte, 32))),
		"y": base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(make([]byte, 32))),
	}}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(b) }))
	t.Cleanup(srv.Close)
	return srv
}

func serveExternal(t *testing.T, opt Options, token string) (int, authz.Principal) {
	t.Helper()
	var got jwt.MapClaims
	opt.Mapper = func(_ context.Context, _ *jwt.Token, claims jwt.MapClaims) (authz.Principal, error) {
		got = claims
		sub, _ := claims["sub"].(string)
		return authz.Principal{ID: sub}, nil
	}
	opt.now = func() time.Time { return time.Unix(200, 0) }
	mw, err := Middleware(opt)
	if err != nil {
		t.Fatalf("middleware init: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rr, req)
	p := authz.Principal{}
	if got != nil {
		if roles, ok := got["roles"].([]any); ok {
			for _, r := range roles {
				p.Roles = append(p.Roles, r.(string))
			}
		}
	}
	return rr.Code, p
}

func TestAuthN_ExternalIssuer(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srv := ecJWKSServer(t, &priv.PublicKey)
	base := func(external []string) Options {
		return Options{
			Issuers:         []string{externalIssuer, "https://tokensmith.example.test"},
			Audiences:       []string{"openchami", "hsm"},
			JWKSURLs:        []string{srv.URL},
			HTTPClient:      srv.Client(),
			ExternalIssuers: external,
		}
	}
	noSub := externalClaims()
	delete(noSub, "sub")
	wrongAud := externalClaims()
	wrongAud["aud"] = "other"

	for name, tc := range map[string]struct {
		external []string
		claims   jwt.MapClaims
		want     int
	}{
		"accepted with roles":          {[]string{externalIssuer}, externalClaims(), http.StatusOK},
		"not listed as external":       {nil, externalClaims(), http.StatusUnauthorized},
		"external without sub":         {[]string{externalIssuer}, noSub, http.StatusUnauthorized},
		"external with wrong audience": {[]string{externalIssuer}, wrongAud, http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			code, p := serveExternal(t, base(tc.external), externalToken(t, priv, tc.claims))
			if code != tc.want {
				t.Fatalf("status %d, want %d", code, tc.want)
			}
			if tc.want == http.StatusOK && (len(p.Roles) != 1 || p.Roles[0] != "admin") {
				t.Errorf("mapper claims roles = %v, want [admin]", p.Roles)
			}
		})
	}
}

func TestAuthN_ExternalIssuerMustBeAnIssuer(t *testing.T) {
	_, err := Middleware(Options{
		Issuers:         []string{"https://tokensmith.example.test"},
		Audiences:       []string{"hsm"},
		StaticKeys:      nil,
		JWKSURLs:        []string{"http://unused.example.test"},
		ExternalIssuers: []string{externalIssuer},
	})
	if err == nil {
		t.Fatal("expected an error for an external issuer missing from Issuers")
	}
}
