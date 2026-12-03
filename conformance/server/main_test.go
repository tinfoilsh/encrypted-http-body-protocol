package main

import (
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
	x25519Client, err := identity.UnmarshalPublicConfig(cfg[:41]) // first config only: 1+2+32+2+4 bytes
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
	}{
		"x25519": {x25519Client, http.StatusBadRequest},
		"hybrid": {hybridClient, http.StatusOK},
	} {
		req := httptest.NewRequest("POST", "/s/require_hybrid", strings.NewReader("hello"))
		if _, err := tc.client.EncryptRequestWithContext(req); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d", name, rec.Code, tc.want)
		}
	}
}
