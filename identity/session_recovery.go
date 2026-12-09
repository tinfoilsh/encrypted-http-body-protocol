package identity

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
)

// SessionRecoveryToken contains the pre-computed bytes needed to decrypt a
// response without holding a live HPKE context. It can be serialized (e.g. to
// JSON) and used later or in a different process.
type SessionRecoveryToken struct {
	ExportedSecret []byte `json:"exportedSecret"`
	RequestEnc     []byte `json:"requestEnc"`
}

// MarshalJSON encodes both fields as lowercase hex strings for cross-language
// interoperability (see SPEC.md Section 6.1.1).
func (t *SessionRecoveryToken) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ExportedSecret string `json:"exportedSecret"`
		RequestEnc     string `json:"requestEnc"`
	}{
		ExportedSecret: hex.EncodeToString(t.ExportedSecret),
		RequestEnc:     hex.EncodeToString(t.RequestEnc),
	})
}

// UnmarshalJSON decodes both fields from lowercase hex strings.
func (t *SessionRecoveryToken) UnmarshalJSON(data []byte) error {
	var raw struct {
		ExportedSecret string `json:"exportedSecret"`
		RequestEnc     string `json:"requestEnc"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return protocol.Errorf(protocol.InvalidToken, "invalid token: %w", err)
	}

	var err error
	t.ExportedSecret, err = hex.DecodeString(raw.ExportedSecret)
	if err != nil {
		return protocol.Errorf(protocol.InvalidToken, "invalid exportedSecret hex: %w", err)
	}
	t.RequestEnc, err = hex.DecodeString(raw.RequestEnc)
	if err != nil {
		return protocol.Errorf(protocol.InvalidToken, "invalid requestEnc hex: %w", err)
	}
	// Missing fields, null, and {} all decode to empty slices; SPEC 6.1
	// fixes both lengths, so reject them here rather than at key
	// derivation (matches Python, Rust, and Swift).
	if len(t.ExportedSecret) != ExportLength {
		return protocol.Errorf(protocol.InvalidToken, "exportedSecret must be %d bytes, got %d", ExportLength, len(t.ExportedSecret))
	}
	if !validRequestEncLength(len(t.RequestEnc)) {
		return protocol.Errorf(protocol.InvalidToken, "requestEnc must be the Nenc of a supported KEM, got %d", len(t.RequestEnc))
	}
	return nil
}

// ExtractSessionRecoveryToken exports the HPKE shared secret from a
// RequestContext and returns a serializable token that can decrypt the
// corresponding response independently.
func ExtractSessionRecoveryToken(ctx *RequestContext) (*SessionRecoveryToken, error) {
	exportedSecret, err := ctx.Sender.Export(ExportLabel, ExportLength)
	if err != nil {
		return nil, protocol.Errorf(protocol.HPKESetupFailed, "failed to export HPKE secret: %w", err)
	}
	requestEnc := make([]byte, len(ctx.RequestEnc))
	copy(requestEnc, ctx.RequestEnc)
	return &SessionRecoveryToken{
		ExportedSecret: exportedSecret,
		RequestEnc:     requestEnc,
	}, nil
}

// DecryptResponseWithToken replaces an HTTP response body with an incremental
// authenticated plaintext stream using only a SessionRecoveryToken (no live
// HPKE context required).
//
// It returns only once the first chunk of the encrypted body has
// authenticated (SPEC 5.3); a chunk sealing an empty plaintext counts. Until
// then the response must not reach the application, so a 1xx or 2xx response
// that carries no authenticated chunk is never handed back as decrypted (its
// status and headers themselves stay unauthenticated; SPEC 7.5). If that first chunk
// fails to open, is too large or is cut short, if a 1xx or 2xx response ends
// before any chunk, or if reading the body fails first, DecryptResponseWithToken
// closes the original body and returns the error that a read would otherwise
// have returned. A 4xx or 5xx response may still carry an empty body.
//
// After that, plaintext frames become readable before the encrypted body
// reaches EOF, and a failure in a later frame is returned by Read. Closing the
// replacement body closes the original body.
func DecryptResponseWithToken(resp *http.Response, token *SessionRecoveryToken) error {
	if token == nil {
		return protocol.Errorf(protocol.InvalidInput, "session recovery token is nil")
	}

	if len(resp.Header.Values(protocol.ResponseNonceHeader)) > 1 {
		return protocol.Errorf(protocol.DuplicateResponseNonce, "duplicate %s header", protocol.ResponseNonceHeader)
	}
	responseNonceHex := resp.Header.Get(protocol.ResponseNonceHeader)
	if responseNonceHex == "" {
		return protocol.Errorf(protocol.MissingResponseNonce, "missing %s header", protocol.ResponseNonceHeader)
	}

	responseNonce, err := hex.DecodeString(responseNonceHex)
	if err != nil {
		return protocol.Errorf(protocol.InvalidResponseNonce, "invalid response nonce: %w", err)
	}

	if len(responseNonce) != ResponseNonceLength {
		return protocol.Errorf(protocol.InvalidResponseNonce, "invalid response nonce length: expected %d, got %d",
			ResponseNonceLength, len(responseNonce))
	}

	km, err := DeriveResponseKeys(token.ExportedSecret, token.RequestEnc, responseNonce)
	if err != nil {
		return fmt.Errorf("failed to derive response keys: %w", err)
	}

	aead, err := km.NewResponseAEAD()
	if err != nil {
		return fmt.Errorf("failed to create AEAD: %w", err)
	}

	// A 1xx or 2xx response must carry an authenticated chunk (SPEC 5.3). The
	// client refuses a redirect before it reaches this point.
	success := resp.StatusCode < http.StatusBadRequest
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusResetContent {
		// These cannot carry a body, so nothing could authenticate them.
		return protocol.Errorf(protocol.FramingTruncated, "status %d cannot carry an authenticated frame", resp.StatusCode)
	}

	if resp.Body == nil {
		// A hand-built response may leave Body nil; read it as empty.
		resp.Body = http.NoBody
	}
	decrypted := &DerivedStreamingDecryptReader{
		reader:       resp.Body,
		aead:         aead,
		requireFrame: success,
	}
	// Hold the response back until a chunk authenticates (SPEC 5.3): before
	// that, an on-path attacker could have forged the status and headers, and
	// a caller acting on them without reading the body would never learn.
	if err := decrypted.awaitFirstChunk(); err != nil {
		resp.Body.Close()
		return err
	}

	resp.Body = decrypted
	resp.ContentLength = -1
	// Any Content-Length header describes the encrypted body, not the
	// decrypted stream. Consumers that forward the response headers verbatim
	// (for example httputil.ReverseProxy) would otherwise announce a body
	// length that no longer matches what is written, truncating the reply.
	resp.Header.Del("Content-Length")

	return nil
}
