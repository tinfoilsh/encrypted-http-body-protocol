package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
)

// The require_hybrid scenario answers 200 only to an MLKEM768-X25519
// encapsulation; an X25519 client gets 400 (both responses are encrypted).
func TestRequireHybridScenario(t *testing.T) {
	server, err := identity.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := server.MarshalConfig()
	if err != nil {
		t.Fatal(err)
	}
	x25519Client, err := identity.FromPublicKeyBytes(cfg[3:35]) // first config's key; clients no longer select X25519 from a config
	if err != nil {
		t.Fatal(err)
	}
	hybridClient, err := identity.UnmarshalPublicConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := scenario(server)
	for name, tc := range map[string]struct {
		client *identity.Identity
		want   int
		body   string
	}{
		"x25519": {x25519Client, http.StatusBadRequest, "MLKEM768-X25519 required"},
		"hybrid": {hybridClient, http.StatusOK, "hello"},
	} {
		req := httptest.NewRequest("POST", "/s/require_hybrid", strings.NewReader("hello"))
		ctx, err := tc.client.EncryptRequestWithContext(req)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d", name, rec.Code, tc.want)
		}
		// Both answers are sealed to the request. Decrypting them proves the
		// scenario answered: a decryption failure is a plaintext 400.
		resp := rec.Result()
		if err := ctx.DecryptResponse(resp); err != nil {
			t.Fatalf("%s: decrypt response: %v", name, err)
		}
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("%s: read response: %v", name, err)
		}
		if string(got) != tc.body {
			t.Errorf("%s: body %q, want %q", name, got, tc.body)
		}
	}
}
