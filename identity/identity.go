package identity

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"

	"github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
	"golang.org/x/crypto/cryptobyte"
)

type Identity struct {
	pk   hpke.PublicKey
	sk   hpke.PrivateKey
	kem  hpke.KEM
	kdf  hpke.KDF
	aead hpke.AEAD

	// legacy is an X25519 key advertised before this one so that clients
	// that predate MLKEM768-X25519 keep working (SPEC 3.1, 7.3). Server side only.
	legacy *Identity
}

// Supported KEM identifiers (SPEC 3.2).
const (
	KEMMLKEM768X25519 uint16 = 0x647a
	KEMX25519         uint16 = 0x0020
)

// supportedKEMs lists the KEMs a client may use, most preferred first (SPEC 3.2).
var supportedKEMs = []uint16{KEMMLKEM768X25519, KEMX25519}

// kemSizes returns Npk and Nenc for a supported KEM (SPEC 3.2).
func kemSizes(kemID uint16) (npk, nenc int, ok bool) {
	switch kemID {
	case KEMMLKEM768X25519:
		return 1216, 1120, true
	case KEMX25519:
		return 32, 32, true
	}
	return 0, 0, false
}

// validRequestEncLength reports whether n is the Nenc of a supported KEM.
func validRequestEncLength(n int) bool {
	for _, k := range supportedKEMs {
		if _, nenc, _ := kemSizes(k); nenc == n {
			return true
		}
	}
	return false
}

// forRequestEnc returns the identity whose KEM produces an n-byte
// encapsulated key, or nil (SPEC 5.2).
func (i *Identity) forRequestEnc(n int) *Identity {
	for _, id := range []*Identity{i, i.legacy} {
		if id == nil {
			continue
		}
		if _, nenc, _ := kemSizes(id.kem.ID()); nenc == n {
			return id
		}
	}
	return nil
}

func (i *Identity) KEM() hpke.KEM {
	return i.kem
}

func (i *Identity) KDF() hpke.KDF {
	return i.kdf
}

func (i *Identity) AEAD() hpke.AEAD {
	return i.aead
}

// IdentityStore is a serializable representation of an Identity
type IdentityStore struct {
	PublicKey []byte
	SecretKey []byte

	// HPKE suite parameters (stored as RFC 9180 identifiers)
	KEM  uint16
	KDF  uint16
	AEAD uint16

	// Legacy is the X25519 identity advertised first for older clients.
	Legacy *IdentityStore `json:",omitempty"`
}

// NewIdentity generates an MLKEM768-X25519 key pair plus an X25519 one that
// is advertised first for clients that predate the hybrid KEM (SPEC 7.3).
func NewIdentity() (*Identity, error) {
	i, err := NewIdentityForKEM(hpke.MLKEM768X25519())
	if err != nil {
		return nil, err
	}
	i.legacy, err = NewIdentityForKEM(hpke.DHKEM(ecdh.X25519()))
	if err != nil {
		return nil, err
	}
	return i, nil
}

// NewIdentityForKEM generates a key pair for one KEM with the HKDF-SHA256 /
// AES-256-GCM suite.
func NewIdentityForKEM(kem hpke.KEM) (*Identity, error) {
	if _, _, ok := kemSizes(kem.ID()); !ok {
		return nil, protocol.Errorf(protocol.UnsupportedSuite, "unsupported KEM: 0x%04x", kem.ID())
	}
	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()

	sk, err := kem.GenerateKey()
	if err != nil {
		return nil, err
	}

	return &Identity{
		pk:   sk.PublicKey(),
		sk:   sk,
		kem:  kem,
		kdf:  kdf,
		aead: aead,
	}, nil
}

// FromPublicKeyBytes builds a public-key-only identity from a raw HPKE public
// key. The KEM is MLKEM768-X25519 for a 1216-byte key and DHKEM(X25519)
// otherwise; KDF and AEAD are HKDF-SHA256 / AES-256-GCM. The resulting
// identity can encrypt requests but never decrypt.
func FromPublicKeyBytes(publicKey []byte) (*Identity, error) {
	kem := hpke.DHKEM(ecdh.X25519())
	if npk, _, _ := kemSizes(KEMMLKEM768X25519); len(publicKey) == npk {
		kem = hpke.MLKEM768X25519()
	}

	pk, err := kem.NewPublicKey(publicKey)
	if err != nil {
		return nil, protocol.Errorf(protocol.InvalidKeyConfig, "invalid public key: %w", err)
	}

	return &Identity{
		pk:   pk,
		sk:   nil,
		kem:  kem,
		kdf:  hpke.HKDFSHA256(),
		aead: hpke.AES256GCM(),
	}, nil
}

// FromPublicKeyHex builds a public-key-only identity from a hex-encoded HPKE
// public key. See FromPublicKeyBytes.
func FromPublicKeyHex(publicKeyHex string) (*Identity, error) {
	raw, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return nil, protocol.Errorf(protocol.InvalidKeyConfig, "invalid public key hex: %w", err)
	}
	return FromPublicKeyBytes(raw)
}

// FromFile loads an identity from a file or creates a new one if it doesn't exist
func FromFile(filename string) (*Identity, error) {
	var i *Identity
	if _, err := os.Stat(filename); os.IsNotExist(err) {
		i, err = NewIdentity()
		if err != nil {
			return nil, err
		}
		identityBytes, err := i.Export()
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filename, identityBytes, 0644); err != nil {
			return nil, err
		}
	} else {
		identityBytes, err := os.ReadFile(filename)
		if err != nil {
			return nil, err
		}
		i, err = Import(identityBytes)
		if err != nil {
			return nil, err
		}
	}
	return i, nil
}

// PublicKey returns the public key of an identity
func (i *Identity) PublicKey() hpke.PublicKey {
	return i.pk
}

// PrivateKey returns the private key of an identity
func (i *Identity) PrivateKey() hpke.PrivateKey {
	return i.sk
}

// MarshalPublicKey returns a binary representation of the public key
func (i *Identity) MarshalPublicKey() []byte {
	return i.pk.Bytes()
}

// MarshalPublicKeyHex returns a hex string representation of the public key
func (i *Identity) MarshalPublicKeyHex() string {
	return hex.EncodeToString(i.MarshalPublicKey())
}

// MarshalConfig returns the identity's key_configs in the RFC 9458
// application/ohttp-keys layout, concatenated without length prefixes
// (SPEC 3.1). The legacy X25519 config comes first because older clients
// only read the first one.
func (i *Identity) MarshalConfig() ([]byte, error) {
	b := cryptobyte.NewBuilder(nil)
	for _, id := range []*Identity{i.legacy, i} {
		if id == nil {
			continue
		}
		b.AddUint8(0) // Key ID
		b.AddUint16(id.kem.ID())
		b.AddBytes(id.pk.Bytes())
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(id.kdf.ID())
			b.AddUint16(id.aead.ID())
		})
	}
	return b.Bytes()
}

// ConfigHandler is an HTTP handler that returns the identity's configuration
func (i *Identity) ConfigHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", protocol.KeysMediaType)
	configs, err := i.MarshalConfig()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write(configs)
}

// UnmarshalPublicConfig parses the concatenated key_configs of a keys
// response and returns a public-key-only identity for the first
// MLKEM768-X25519 config (SPEC 3.2). Parsing stops at a config whose KEM is
// not supported, since its public key length is unknown; every config before
// that point is validated, but X25519 configs are never selected. Without a
// hybrid config the result is UNSUPPORTED_SUITE.
func UnmarshalPublicConfig(data []byte) (*Identity, error) {
	s := cryptobyte.String(data)
	var hybrid *Identity
	for {
		id, _, err := parseConfig(&s)
		if err != nil {
			return nil, err
		}
		if id == nil { // unknown KEM: its Npk is unknown, nothing after it can be read
			break
		}
		if hybrid == nil && id.kem.ID() == KEMMLKEM768X25519 {
			hybrid = id
		}
		if s.Empty() {
			break
		}
	}
	// X25519 configs are validated above but never selected: a client that
	// implements the hybrid must not be downgraded by a stripped config (SPEC 3.2).
	if hybrid == nil {
		return nil, protocol.Errorf(protocol.UnsupportedSuite, "no MLKEM768-X25519 key config")
	}
	return hybrid, nil
}

// parseConfig reads one key_config. It returns a nil identity and the KEM id
// when the KEM is not supported.
//
// Per https://github.com/chris-wood/ohttp-go/blob/main/ohttp.go
func parseConfig(s *cryptobyte.String) (*Identity, uint16, error) {
	var id uint8
	var kemID uint16
	if !s.ReadUint8(&id) ||
		!s.ReadUint16(&kemID) {
		return nil, 0, protocol.Errorf(protocol.InvalidKeyConfig, "invalid config")
	}

	pkSize, _, ok := kemSizes(kemID)
	if !ok {
		return nil, kemID, nil
	}
	kem, err := hpke.NewKEM(kemID)
	if err != nil {
		return nil, kemID, protocol.Errorf(protocol.UnsupportedSuite, "invalid KEM: %w", err)
	}

	publicKeyBytes := make([]byte, pkSize)
	if !s.ReadBytes(&publicKeyBytes, pkSize) {
		return nil, kemID, protocol.Errorf(protocol.InvalidKeyConfig, "invalid config")
	}

	var cipherSuites cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&cipherSuites) {
		return nil, kemID, protocol.Errorf(protocol.InvalidKeyConfig, "invalid config")
	}

	type cipherSuite struct {
		kdf  hpke.KDF
		aead hpke.AEAD
	}
	var suites []cipherSuite
	for !cipherSuites.Empty() {
		var kdfID uint16
		var aeadID uint16
		if !cipherSuites.ReadUint16(&kdfID) ||
			!cipherSuites.ReadUint16(&aeadID) {
			return nil, kemID, protocol.Errorf(protocol.InvalidKeyConfig, "invalid config")
		}

		kdf, err := hpke.NewKDF(kdfID)
		if err != nil {
			return nil, kemID, protocol.Errorf(protocol.UnsupportedSuite, "invalid KDF: %w", err)
		}
		aead, err := hpke.NewAEAD(aeadID)
		if err != nil {
			return nil, kemID, protocol.Errorf(protocol.UnsupportedSuite, "invalid AEAD: %w", err)
		}

		suites = append(suites, cipherSuite{kdf: kdf, aead: aead})
	}

	pk, err := kem.NewPublicKey(publicKeyBytes)
	if err != nil {
		return nil, kemID, protocol.Errorf(protocol.InvalidKeyConfig, "unmarshal public key: %w", err)
	}

	if len(suites) == 0 {
		return nil, kemID, protocol.Errorf(protocol.InvalidKeyConfig, "no cipher suites found in config")
	}
	// SPEC 3.2 defines exactly one suite; a list of several is not a
	// negotiation we support.
	if len(suites) != 1 {
		return nil, kemID, protocol.Errorf(protocol.UnsupportedSuite, "expected exactly one cipher suite, got %d", len(suites))
	}
	if suites[0].kdf.ID() != 0x0001 || suites[0].aead.ID() != 0x0002 {
		return nil, kemID, protocol.Errorf(protocol.UnsupportedSuite, "unsupported cipher suite: KDF=0x%04x, AEAD=0x%04x",
			suites[0].kdf.ID(), suites[0].aead.ID())
	}

	return &Identity{
		kem:  kem,
		kdf:  suites[0].kdf,
		aead: suites[0].aead,
		pk:   pk,
		sk:   nil, // public key only
	}, kemID, nil
}

// Export returns a JSON representation of the identity
func (i *Identity) Export() ([]byte, error) {
	store, err := i.store()
	if err != nil {
		return nil, err
	}
	return json.Marshal(store)
}

func (i *Identity) store() (*IdentityStore, error) {
	skBytes, err := i.sk.Bytes()
	if err != nil {
		return nil, err
	}
	store := &IdentityStore{
		PublicKey: i.pk.Bytes(),
		SecretKey: skBytes,
		KEM:       i.kem.ID(),
		KDF:       i.kdf.ID(),
		AEAD:      i.aead.ID(),
	}
	if i.legacy != nil {
		if store.Legacy, err = i.legacy.store(); err != nil {
			return nil, err
		}
	}
	return store, nil
}

// Import restores an identity from a JSON representation
func Import(identityJSONBytes []byte) (*Identity, error) {
	var identityStore *IdentityStore
	if err := json.Unmarshal(identityJSONBytes, &identityStore); err != nil {
		return nil, err
	}
	return fromStore(identityStore)
}

func fromStore(identityStore *IdentityStore) (*Identity, error) {
	if identityStore == nil {
		return nil, protocol.Errorf(protocol.InvalidKeyConfig, "invalid identity HPKE configuration")
	}
	if identityStore.KEM == 0 || identityStore.KDF == 0 || identityStore.AEAD == 0 {
		return nil, protocol.Errorf(protocol.InvalidKeyConfig, "invalid identity HPKE configuration")
	}

	kem, err := hpke.NewKEM(identityStore.KEM)
	if err != nil {
		return nil, protocol.Errorf(protocol.UnsupportedSuite, "invalid KEM: %w", err)
	}
	kdf, err := hpke.NewKDF(identityStore.KDF)
	if err != nil {
		return nil, protocol.Errorf(protocol.UnsupportedSuite, "invalid KDF: %w", err)
	}
	aead, err := hpke.NewAEAD(identityStore.AEAD)
	if err != nil {
		return nil, protocol.Errorf(protocol.UnsupportedSuite, "invalid AEAD: %w", err)
	}

	var i Identity
	i.kem = kem
	i.kdf = kdf
	i.aead = aead

	i.pk, err = kem.NewPublicKey(identityStore.PublicKey)
	if err != nil {
		return nil, err
	}
	i.sk, err = kem.NewPrivateKey(identityStore.SecretKey)
	if err != nil {
		return nil, err
	}
	if identityStore.Legacy != nil {
		if i.legacy, err = fromStore(identityStore.Legacy); err != nil {
			return nil, err
		}
	}

	return &i, nil
}
