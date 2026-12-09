package identity

import (
	"crypto/ecdh"
	"crypto/hpke"
	"net/http/httptest"
	"strings"
	"testing"
)

// Per-request cost of each KEM: client encapsulation plus server decapsulation.
func BenchmarkRequestSetup(b *testing.B) {
	for name, kem := range map[string]hpke.KEM{"x25519": hpke.DHKEM(ecdh.X25519()), "mlkem768-x25519": hpke.MLKEM768X25519()} {
		server, err := NewIdentityForKEM(kem)
		if err != nil {
			b.Fatal(err)
		}
		client, err := FromPublicKeyBytes(server.MarshalPublicKey())
		if err != nil {
			b.Fatal(err)
		}
		b.Run(name+"/encrypt", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				req := httptest.NewRequest("POST", "/", strings.NewReader("hello"))
				b.StartTimer()
				if _, err := client.EncryptRequestWithContext(req); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(name+"/encrypt+decrypt", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				req := httptest.NewRequest("POST", "/", strings.NewReader("hello"))
				b.StartTimer()
				if _, err := client.EncryptRequestWithContext(req); err != nil {
					b.Fatal(err)
				}
				if _, err := server.DecryptRequestWithContext(req); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Cost of parsing a single-KEM key config (includes public key validation).
func BenchmarkParseConfig(b *testing.B) {
	for name, kem := range map[string]hpke.KEM{"x25519": hpke.DHKEM(ecdh.X25519()), "mlkem768-x25519": hpke.MLKEM768X25519()} {
		server, err := NewIdentityForKEM(kem)
		if err != nil {
			b.Fatal(err)
		}
		cfg, _ := server.MarshalConfig()
		b.Run(name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := UnmarshalPublicConfig(cfg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
