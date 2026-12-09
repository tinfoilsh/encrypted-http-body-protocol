package identity

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
)

type closeTrackingBody struct {
	io.Reader
	closed chan struct{}
}

func (b *closeTrackingBody) Close() error {
	close(b.closed)
	return nil
}

func TestSessionRecoveryTokenFields(t *testing.T) {
	serverIdentity, err := NewIdentity()
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/test", strings.NewReader("test body"))
	reqCtx, err := serverIdentity.EncryptRequestWithContext(req)
	require.NoError(t, err)
	require.NotNil(t, reqCtx)

	token, err := ExtractSessionRecoveryToken(reqCtx)
	require.NoError(t, err)

	assert.Len(t, token.ExportedSecret, ExportLength, "ExportedSecret must be 32 bytes")
	assert.Len(t, token.RequestEnc, 1120, "RequestEnc must be the MLKEM768-X25519 Nenc")
}

func TestSessionRecoveryTokenMatchesDirectExport(t *testing.T) {
	serverIdentity, err := NewIdentity()
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/test", strings.NewReader("test body"))
	reqCtx, err := serverIdentity.EncryptRequestWithContext(req)
	require.NoError(t, err)

	directExport, err := reqCtx.Sender.Export(ExportLabel, ExportLength)
	require.NoError(t, err)
	token, err := ExtractSessionRecoveryToken(reqCtx)
	require.NoError(t, err)

	assert.Equal(t, directExport, token.ExportedSecret,
		"Token exportedSecret must match direct Sender.Export result")
	assert.Equal(t, reqCtx.RequestEnc, token.RequestEnc,
		"Token requestEnc must match context requestEnc")
}

func TestSessionRecoveryTokenDiffersPerRequest(t *testing.T) {
	serverIdentity, err := NewIdentity()
	require.NoError(t, err)

	req1 := httptest.NewRequest("POST", "/test", strings.NewReader("request 1"))
	ctx1, err := serverIdentity.EncryptRequestWithContext(req1)
	require.NoError(t, err)

	req2 := httptest.NewRequest("POST", "/test", strings.NewReader("request 2"))
	ctx2, err := serverIdentity.EncryptRequestWithContext(req2)
	require.NoError(t, err)

	token1, err := ExtractSessionRecoveryToken(ctx1)
	require.NoError(t, err)
	token2, err := ExtractSessionRecoveryToken(ctx2)
	require.NoError(t, err)

	assert.NotEqual(t, token1.ExportedSecret, token2.ExportedSecret,
		"Different requests must produce different exported secrets")
	assert.NotEqual(t, token1.RequestEnc, token2.RequestEnc,
		"Different requests must produce different requestEnc values")
}

func TestSessionRecoveryTokenDoesNotMutateContext(t *testing.T) {
	serverIdentity, err := NewIdentity()
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/test", strings.NewReader("body"))
	reqCtx, err := serverIdentity.EncryptRequestWithContext(req)
	require.NoError(t, err)

	token, err := ExtractSessionRecoveryToken(reqCtx)
	require.NoError(t, err)

	// Mutate the token's slices — the context should be unaffected
	token.RequestEnc[0] ^= 0xFF
	token.ExportedSecret[0] ^= 0xFF

	token2, err := ExtractSessionRecoveryToken(reqCtx)
	require.NoError(t, err)
	assert.NotEqual(t, token.RequestEnc[0], token2.RequestEnc[0],
		"Mutating token must not affect the original context")
}

func TestDecryptResponseWithTokenSingleChunk(t *testing.T) {
	serverIdentity, err := NewIdentity()
	require.NoError(t, err)

	responseData := "response from server"

	// Client encrypts request
	req := httptest.NewRequest("POST", "/test", strings.NewReader("request"))
	reqCtx, err := serverIdentity.EncryptRequestWithContext(req)
	require.NoError(t, err)

	token, err := ExtractSessionRecoveryToken(reqCtx)
	require.NoError(t, err)

	// Server decrypts and responds
	respCtx, err := serverIdentity.DecryptRequestWithContext(req)
	require.NoError(t, err)
	io.ReadAll(req.Body)

	w := httptest.NewRecorder()
	writer, err := serverIdentity.SetupDerivedResponseEncryption(w, respCtx)
	require.NoError(t, err)
	writer.Write([]byte(responseData))
	writer.Flush()

	// Decrypt using only the token
	resp := &http.Response{
		Header: w.Header(),
		Body:   io.NopCloser(bytes.NewReader(w.Body.Bytes())),
	}

	err = DecryptResponseWithToken(resp, token)
	require.NoError(t, err)

	decrypted, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, responseData, string(decrypted))
}

func TestDecryptResponseWithTokenClearsStaleContentLength(t *testing.T) {
	serverIdentity, err := NewIdentity()
	require.NoError(t, err)

	responseData := "response from server"

	req := httptest.NewRequest("POST", "/test", strings.NewReader("request"))
	reqCtx, err := serverIdentity.EncryptRequestWithContext(req)
	require.NoError(t, err)

	token, err := ExtractSessionRecoveryToken(reqCtx)
	require.NoError(t, err)

	respCtx, err := serverIdentity.DecryptRequestWithContext(req)
	require.NoError(t, err)
	io.ReadAll(req.Body)

	w := httptest.NewRecorder()
	writer, err := serverIdentity.SetupDerivedResponseEncryption(w, respCtx)
	require.NoError(t, err)
	writer.Write([]byte(responseData))
	writer.Flush()

	// Buffering infrastructure between server and client can re-frame the
	// chunked encrypted reply with an explicit Content-Length describing the
	// encrypted body.
	encryptedLength := w.Body.Len()
	w.Header().Set("Content-Length", fmt.Sprintf("%d", encryptedLength))

	resp := &http.Response{
		Header:        w.Header(),
		Body:          io.NopCloser(bytes.NewReader(w.Body.Bytes())),
		ContentLength: int64(encryptedLength),
	}

	err = DecryptResponseWithToken(resp, token)
	require.NoError(t, err)

	assert.Empty(t, resp.Header.Get("Content-Length"),
		"stale encrypted Content-Length must not survive decryption")
	assert.Equal(t, int64(-1), resp.ContentLength)

	decrypted, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, responseData, string(decrypted))
}

func TestDecryptResponseWithTokenMultiChunk(t *testing.T) {
	serverIdentity, err := NewIdentity()
	require.NoError(t, err)

	// Client encrypts request
	req := httptest.NewRequest("POST", "/test", strings.NewReader("request"))
	reqCtx, err := serverIdentity.EncryptRequestWithContext(req)
	require.NoError(t, err)

	token, err := ExtractSessionRecoveryToken(reqCtx)
	require.NoError(t, err)

	// Server decrypts and responds with multiple chunks
	respCtx, err := serverIdentity.DecryptRequestWithContext(req)
	require.NoError(t, err)
	io.ReadAll(req.Body)

	w := httptest.NewRecorder()
	writer, err := serverIdentity.SetupDerivedResponseEncryption(w, respCtx)
	require.NoError(t, err)
	writer.Write([]byte("chunk1"))
	writer.Write([]byte("chunk2"))
	writer.Write([]byte("chunk3"))
	writer.Flush()

	resp := &http.Response{
		Header: w.Header(),
		Body:   io.NopCloser(bytes.NewReader(w.Body.Bytes())),
	}

	err = DecryptResponseWithToken(resp, token)
	require.NoError(t, err)

	decrypted, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "chunk1chunk2chunk3", string(decrypted))
}

func TestDecryptResponseWithTokenDeliversBeforeSourceEOF(t *testing.T) {
	serverIdentity, err := NewIdentity()
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/test", strings.NewReader("request"))
	reqCtx, err := serverIdentity.EncryptRequestWithContext(req)
	require.NoError(t, err)
	token, err := ExtractSessionRecoveryToken(reqCtx)
	require.NoError(t, err)

	respCtx, err := serverIdentity.DecryptRequestWithContext(req)
	require.NoError(t, err)
	_, err = io.ReadAll(req.Body)
	require.NoError(t, err)

	recorder := httptest.NewRecorder()
	writer, err := serverIdentity.SetupDerivedResponseEncryption(recorder, respCtx)
	require.NoError(t, err)
	_, err = writer.Write([]byte("first"))
	require.NoError(t, err)
	_, err = writer.Write([]byte("second"))
	require.NoError(t, err)
	writer.Flush()

	encrypted := recorder.Body.Bytes()
	firstFrameLength := 4 + int(binary.BigEndian.Uint32(encrypted[:4]))
	sourceReader, sourceWriter := io.Pipe()
	releaseTail := make(chan struct{})
	writeResult := make(chan error, 1)
	go func() {
		if _, writeErr := sourceWriter.Write(encrypted[:firstFrameLength]); writeErr != nil {
			writeResult <- writeErr
			return
		}
		<-releaseTail
		_, writeErr := sourceWriter.Write(encrypted[firstFrameLength:])
		closeErr := sourceWriter.CloseWithError(writeErr)
		if writeErr == nil {
			writeErr = closeErr
		}
		writeResult <- writeErr
	}()

	resp := &http.Response{
		Header: recorder.Header(),
		Body:   sourceReader,
	}
	require.NoError(t, DecryptResponseWithToken(resp, token))

	first := make([]byte, len("first"))
	_, err = io.ReadFull(resp.Body, first)
	require.NoError(t, err)
	assert.Equal(t, "first", string(first))

	close(releaseTail)
	tail, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "second", string(tail))
	require.NoError(t, <-writeResult)
}

func TestDecryptResponseWithTokenRejectsTruncatedLengthPrefix(t *testing.T) {
	token := &SessionRecoveryToken{
		ExportedSecret: make([]byte, ExportLength),
		RequestEnc:     make([]byte, ExportLength),
	}
	resp := &http.Response{
		Header: make(http.Header),
		Body:   io.NopCloser(bytes.NewReader([]byte{0, 0, 0})),
	}
	resp.Header.Set(protocol.ResponseNonceHeader, hex.EncodeToString(make([]byte, ResponseNonceLength)))

	err := DecryptResponseWithToken(resp, token)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "chunk length")
	assert.Equal(t, protocol.FramingTruncated, protocol.CodeOf(err))
}

// A failure is terminal: once a frame fails, every later read repeats it.
func TestDerivedStreamingDecryptReaderRepeatsTerminalError(t *testing.T) {
	keyMaterial := &ResponseKeyMaterial{
		Key:       make([]byte, AES256KeyLength),
		NonceBase: make([]byte, AESGCMNonceLength),
	}
	aead, err := keyMaterial.NewResponseAEAD()
	require.NoError(t, err)
	reader := &DerivedStreamingDecryptReader{
		reader: bytes.NewReader([]byte{0, 0, 0}),
		aead:   aead,
	}

	_, err = io.ReadAll(reader)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "chunk length")

	_, repeatedErr := reader.Read(make([]byte, 1))
	require.Error(t, repeatedErr)
	assert.Equal(t, err.Error(), repeatedErr.Error())
}

func TestDecryptResponseWithTokenCloseCancelsSource(t *testing.T) {
	source := &closeTrackingBody{
		Reader: strings.NewReader(""),
		closed: make(chan struct{}),
	}
	token := &SessionRecoveryToken{
		ExportedSecret: make([]byte, ExportLength),
		RequestEnc:     make([]byte, ExportLength),
	}
	// An error status may carry an empty body, so the call returns without
	// reading a frame.
	resp := &http.Response{
		StatusCode: http.StatusInternalServerError,
		Header:     make(http.Header),
		Body:       source,
	}
	resp.Header.Set(protocol.ResponseNonceHeader, hex.EncodeToString(make([]byte, ResponseNonceLength)))

	require.NoError(t, DecryptResponseWithToken(resp, token))
	require.NoError(t, resp.Body.Close())

	select {
	case <-source.closed:
	default:
		t.Fatal("closing decrypted response body did not close encrypted source")
	}
}

func TestDerivedStreamingDecryptReaderRejectsSequenceOverflow(t *testing.T) {
	keyMaterial := &ResponseKeyMaterial{
		Key:       make([]byte, AES256KeyLength),
		NonceBase: make([]byte, AESGCMNonceLength),
	}
	aead, err := keyMaterial.NewResponseAEAD()
	require.NoError(t, err)
	aead.seq = ^uint64(0)

	frame := make([]byte, 4+aead.Overhead())
	binary.BigEndian.PutUint32(frame[:4], uint32(aead.Overhead()))
	reader := &DerivedStreamingDecryptReader{
		reader: bytes.NewReader(frame),
		aead:   aead,
	}

	_, err = io.ReadAll(reader)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sequence overflow")
}

func TestDecryptResponseWithTokenEquivalentToContextPath(t *testing.T) {
	serverIdentity, err := NewIdentity()
	require.NoError(t, err)

	responseData := "identical-response"

	// First: encrypt request and extract token
	req := httptest.NewRequest("POST", "/test", strings.NewReader("request"))
	reqCtx, err := serverIdentity.EncryptRequestWithContext(req)
	require.NoError(t, err)

	token, err := ExtractSessionRecoveryToken(reqCtx)
	require.NoError(t, err)

	// Server decrypts and builds response
	respCtx, err := serverIdentity.DecryptRequestWithContext(req)
	require.NoError(t, err)
	io.ReadAll(req.Body)

	w := httptest.NewRecorder()
	writer, err := serverIdentity.SetupDerivedResponseEncryption(w, respCtx)
	require.NoError(t, err)
	writer.Write([]byte(responseData))
	writer.Flush()

	// Decrypt via context path (DecryptResponse delegates to token internally)
	resp1 := &http.Response{
		Header: w.Header(),
		Body:   io.NopCloser(bytes.NewReader(w.Body.Bytes())),
	}
	err = reqCtx.DecryptResponse(resp1)
	require.NoError(t, err)
	text1, err := io.ReadAll(resp1.Body)
	require.NoError(t, err)

	// Decrypt via token path
	resp2 := &http.Response{
		Header: w.Header(),
		Body:   io.NopCloser(bytes.NewReader(w.Body.Bytes())),
	}
	err = DecryptResponseWithToken(resp2, token)
	require.NoError(t, err)
	text2, err := io.ReadAll(resp2.Body)
	require.NoError(t, err)

	assert.Equal(t, string(text1), string(text2))
	assert.Equal(t, responseData, string(text1))
}

func TestDecryptResponseWithTokenErrors(t *testing.T) {
	t.Run("nil token returns error", func(t *testing.T) {
		resp := &http.Response{
			Header: make(http.Header),
			Body:   io.NopCloser(strings.NewReader("")),
		}
		resp.Header.Set(protocol.ResponseNonceHeader, hex.EncodeToString(make([]byte, 32)))

		err := DecryptResponseWithToken(resp, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "token is nil")
	})

	t.Run("missing response nonce header returns error", func(t *testing.T) {
		token := &SessionRecoveryToken{
			ExportedSecret: make([]byte, 32),
			RequestEnc:     make([]byte, 32),
		}
		resp := &http.Response{
			Header: make(http.Header),
			Body:   io.NopCloser(strings.NewReader("")),
		}

		err := DecryptResponseWithToken(resp, token)
		require.Error(t, err)
		assert.Contains(t, err.Error(), protocol.ResponseNonceHeader)
	})

	t.Run("invalid hex in response nonce returns error", func(t *testing.T) {
		token := &SessionRecoveryToken{
			ExportedSecret: make([]byte, 32),
			RequestEnc:     make([]byte, 32),
		}
		resp := &http.Response{
			Header: make(http.Header),
			Body:   io.NopCloser(strings.NewReader("")),
		}
		resp.Header.Set(protocol.ResponseNonceHeader, "not-valid-hex!")

		err := DecryptResponseWithToken(resp, token)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid response nonce")
	})

	t.Run("wrong length response nonce returns error", func(t *testing.T) {
		token := &SessionRecoveryToken{
			ExportedSecret: make([]byte, 32),
			RequestEnc:     make([]byte, 32),
		}
		resp := &http.Response{
			Header: make(http.Header),
			Body:   io.NopCloser(strings.NewReader("")),
		}
		resp.Header.Set(protocol.ResponseNonceHeader, "deadbeef")

		err := DecryptResponseWithToken(resp, token)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid response nonce length")
	})

	t.Run("wrong token fails decryption before returning", func(t *testing.T) {
		serverIdentity, err := NewIdentity()
		require.NoError(t, err)

		req := httptest.NewRequest("POST", "/test", strings.NewReader("request"))
		_, err = serverIdentity.EncryptRequestWithContext(req)
		require.NoError(t, err)

		respCtx, err := serverIdentity.DecryptRequestWithContext(req)
		require.NoError(t, err)
		io.ReadAll(req.Body)

		w := httptest.NewRecorder()
		writer, err := serverIdentity.SetupDerivedResponseEncryption(w, respCtx)
		require.NoError(t, err)
		writer.Write([]byte("secret"))
		writer.Flush()

		badToken := &SessionRecoveryToken{
			ExportedSecret: make([]byte, 32),
			RequestEnc:     make([]byte, 32),
		}

		resp := &http.Response{
			Header: w.Header(),
			Body:   io.NopCloser(bytes.NewReader(w.Body.Bytes())),
		}

		err = DecryptResponseWithToken(resp, badToken)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "decrypt")
		assert.Equal(t, protocol.AEADDecryptFailed, protocol.CodeOf(err))
	})
}

func TestSessionRecoveryTokenUnmarshalRejectsMalformedFields(t *testing.T) {
	short := strings.Repeat("ab", 16)
	full := strings.Repeat("ab", 32)
	for name, data := range map[string]string{
		"null":          `null`,
		"empty object":  `{}`,
		"missing field": `{"exportedSecret":"` + full + `"}`,
		"short secret":  `{"exportedSecret":"` + short + `","requestEnc":"` + full + `"}`,
		"short enc":     `{"exportedSecret":"` + full + `","requestEnc":"` + short + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var tok SessionRecoveryToken
			err := json.Unmarshal([]byte(data), &tok)
			assert.Equal(t, protocol.InvalidToken, protocol.CodeOf(err))
		})
	}
}

func TestSessionRecoveryTokenJSONRoundTrip(t *testing.T) {
	serverIdentity, err := NewIdentity()
	require.NoError(t, err)

	responseData := "recovered after serialization"

	req := httptest.NewRequest("POST", "/test", strings.NewReader("request"))
	reqCtx, err := serverIdentity.EncryptRequestWithContext(req)
	require.NoError(t, err)

	originalToken, err := ExtractSessionRecoveryToken(reqCtx)
	require.NoError(t, err)

	// Serialize to JSON and back
	jsonBytes, err := json.Marshal(originalToken)
	require.NoError(t, err)

	// Verify the JSON contains hex strings, not base64
	var raw map[string]any
	err = json.Unmarshal(jsonBytes, &raw)
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(originalToken.ExportedSecret), raw["exportedSecret"])
	assert.Equal(t, hex.EncodeToString(originalToken.RequestEnc), raw["requestEnc"])

	var restoredToken SessionRecoveryToken
	err = json.Unmarshal(jsonBytes, &restoredToken)
	require.NoError(t, err)

	assert.Equal(t, originalToken.ExportedSecret, restoredToken.ExportedSecret)
	assert.Equal(t, originalToken.RequestEnc, restoredToken.RequestEnc)

	// Server decrypts and responds
	respCtx, err := serverIdentity.DecryptRequestWithContext(req)
	require.NoError(t, err)
	io.ReadAll(req.Body)

	w := httptest.NewRecorder()
	writer, err := serverIdentity.SetupDerivedResponseEncryption(w, respCtx)
	require.NoError(t, err)
	writer.Write([]byte(responseData))
	writer.Flush()

	// Decrypt with the deserialized token
	resp := &http.Response{
		Header: w.Header(),
		Body:   io.NopCloser(bytes.NewReader(w.Body.Bytes())),
	}

	err = DecryptResponseWithToken(resp, &restoredToken)
	require.NoError(t, err)

	decrypted, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, responseData, string(decrypted))
}

func TestResponseDecryptionInteropVector(t *testing.T) {
	vectorJSON, err := os.ReadFile("../test-vectors/response-decryption.json")
	require.NoError(t, err)

	var vector struct {
		ExportedSecret    string `json:"exportedSecret"`
		RequestEnc        string `json:"requestEnc"`
		ResponseNonce     string `json:"responseNonce"`
		Plaintext         string `json:"plaintext"`
		EncryptedResponse string `json:"encryptedResponse"`
	}
	require.NoError(t, json.Unmarshal(vectorJSON, &vector))

	exportedSecret, _ := hex.DecodeString(vector.ExportedSecret)
	requestEnc, _ := hex.DecodeString(vector.RequestEnc)
	responseNonce, _ := hex.DecodeString(vector.ResponseNonce)
	expectedPlaintext, _ := hex.DecodeString(vector.Plaintext)
	encryptedResponse, _ := hex.DecodeString(vector.EncryptedResponse)

	km, err := DeriveResponseKeys(exportedSecret, requestEnc, responseNonce)
	require.NoError(t, err)

	aead, err := km.NewResponseAEAD()
	require.NoError(t, err)

	// Parse chunked framing: LEN (4 bytes) || ciphertext
	chunkLen := int(encryptedResponse[0])<<24 | int(encryptedResponse[1])<<16 |
		int(encryptedResponse[2])<<8 | int(encryptedResponse[3])
	ciphertext := encryptedResponse[4 : 4+chunkLen]

	decrypted, err := aead.Open(ciphertext, nil)
	require.NoError(t, err)
	assert.Equal(t, expectedPlaintext, decrypted)
}

func TestSessionRecoveryTokenInterop(t *testing.T) {
	vectorJSON, err := os.ReadFile("../test-vectors/session-recovery-token.json")
	require.NoError(t, err)

	var token SessionRecoveryToken
	err = json.Unmarshal(vectorJSON, &token)
	require.NoError(t, err)

	// Verify deserialized byte lengths
	assert.Len(t, token.ExportedSecret, 32, "exportedSecret must be 32 bytes")
	assert.Len(t, token.RequestEnc, 32, "requestEnc must be 32 bytes")

	// Verify expected byte values from the hex in the fixture
	assert.Equal(t, "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
		hex.EncodeToString(token.ExportedSecret))
	assert.Equal(t, "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
		hex.EncodeToString(token.RequestEnc))

	// Re-serialize and verify it produces identical JSON
	reserializedBytes, err := json.Marshal(&token)
	require.NoError(t, err)

	var original map[string]any
	var reserialized map[string]any
	require.NoError(t, json.Unmarshal(vectorJSON, &original))
	require.NoError(t, json.Unmarshal(reserializedBytes, &reserialized))
	assert.Equal(t, original, reserialized)
}

// =============================================================================
// First-chunk gate (SPEC 5.3): DecryptResponseWithToken returns only once a
// chunk has authenticated.
// =============================================================================

// sealedFrames seals each plaintext as one response frame under a random
// token and nonce, in sequence order.
func sealedFrames(t *testing.T, plaintexts ...string) (*SessionRecoveryToken, string, [][]byte) {
	t.Helper()
	token := &SessionRecoveryToken{
		ExportedSecret: randomBytes(t, ExportLength),
		RequestEnc:     randomBytes(t, 32),
	}
	nonce := randomBytes(t, ResponseNonceLength)
	km, err := DeriveResponseKeys(token.ExportedSecret, token.RequestEnc, nonce)
	require.NoError(t, err)
	aead, err := km.NewResponseAEAD()
	require.NoError(t, err)
	frames := make([][]byte, len(plaintexts))
	for i, plaintext := range plaintexts {
		frames[i] = frameOf(aead.Seal([]byte(plaintext), nil))
	}
	return token, hex.EncodeToString(nonce), frames
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return b
}

func frameOf(ciphertext []byte) []byte {
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(ciphertext)))
	return append(frame, ciphertext...)
}

func corruptLastByte(frame []byte) []byte {
	corrupted := bytes.Clone(frame)
	corrupted[len(corrupted)-1] ^= 1
	return corrupted
}

// feedBody is a response body whose bytes arrive when the test sends them,
// so that a test controls what the decrypter has seen. It never blocks the
// sender, ends when end is called, and records Close.
type feedBody struct {
	parts  chan []byte
	errs   chan error
	buf    []byte
	closed chan struct{}
	once   sync.Once
}

func newFeedBody(parts ...[]byte) *feedBody {
	b := &feedBody{parts: make(chan []byte, 16), errs: make(chan error, 1), closed: make(chan struct{})}
	for _, part := range parts {
		b.send(part)
	}
	return b
}

func (b *feedBody) send(part []byte) { b.parts <- part }
func (b *feedBody) end()             { close(b.parts) }
func (b *feedBody) fail(err error)   { b.errs <- err }

func (b *feedBody) Read(p []byte) (int, error) {
	for len(b.buf) == 0 {
		select {
		case part, ok := <-b.parts:
			if !ok {
				return 0, io.EOF
			}
			b.buf = part
		case err := <-b.errs:
			return 0, err
		case <-b.closed:
			return 0, errors.New("read from a closed body")
		}
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}

func (b *feedBody) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func (b *feedBody) isClosed() bool {
	select {
	case <-b.closed:
		return true
	default:
		return false
	}
}

// promptly runs fn and fails the test if it has not returned within a few
// seconds, so that a call blocked on bytes the test holds back fails instead
// of hanging.
func promptly[T any](t *testing.T, what string, fn func() T) T {
	t.Helper()
	done := make(chan T, 1)
	go func() { done <- fn() }()
	select {
	case v := <-done:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return", what)
		panic("unreachable")
	}
}

func sealedResponse(status int, nonce string, body io.ReadCloser) *http.Response {
	resp := &http.Response{StatusCode: status, Header: make(http.Header), Body: body}
	resp.Header.Set(protocol.ResponseNonceHeader, nonce)
	return resp
}

func TestFirstChunkGateRejectsForgedSuccessWithGarbageFrame(t *testing.T) {
	token, nonce, _ := sealedFrames(t)
	body := newFeedBody(frameOf(randomBytes(t, 48)))
	resp := sealedResponse(http.StatusOK, nonce, body)

	// The connection stays open after the bad frame; the call must not wait
	// for the end of the body.
	err := promptly(t, "DecryptResponseWithToken", func() error { return DecryptResponseWithToken(resp, token) })
	assert.Equal(t, protocol.AEADDecryptFailed, protocol.CodeOf(err))
	assert.True(t, body.isClosed(), "a failed first chunk must close the source body")
}

func TestFirstChunkGateRejectsForgedSuccessWithEmptyBody(t *testing.T) {
	token, nonce, _ := sealedFrames(t)
	body := newFeedBody()
	body.end()
	resp := sealedResponse(http.StatusOK, nonce, body)

	err := DecryptResponseWithToken(resp, token)
	assert.Equal(t, protocol.FramingTruncated, protocol.CodeOf(err))
	assert.ErrorContains(t, err, "response ended before any authenticated frame")
	assert.True(t, body.isClosed())
}

func TestFirstChunkGateRejectsNoContentWithNonce(t *testing.T) {
	token, nonce, _ := sealedFrames(t)
	for _, status := range []int{http.StatusNoContent, http.StatusResetContent} {
		resp := sealedResponse(status, nonce, http.NoBody)
		err := DecryptResponseWithToken(resp, token)
		assert.Equal(t, protocol.FramingTruncated, protocol.CodeOf(err), "status %d", status)
	}
}

func TestFirstChunkGateAcceptsSealedErrorWithEmptyBody(t *testing.T) {
	token, nonce, _ := sealedFrames(t)
	body := newFeedBody()
	body.end()
	resp := sealedResponse(http.StatusForbidden, nonce, body)

	require.NoError(t, DecryptResponseWithToken(resp, token))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	plain, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Empty(t, plain)
}

func TestFirstChunkGateRejectsSealedErrorWhoseFrameFails(t *testing.T) {
	token, nonce, frames := sealedFrames(t, "denied")
	body := newFeedBody(corruptLastByte(frames[0]))
	body.end()
	resp := sealedResponse(http.StatusForbidden, nonce, body)

	err := DecryptResponseWithToken(resp, token)
	assert.Equal(t, protocol.AEADDecryptFailed, protocol.CodeOf(err))
	assert.True(t, body.isClosed())
}

func TestFirstChunkGateReportsOtherFirstChunkFailures(t *testing.T) {
	token, nonce, frames := sealedFrames(t, "first")

	t.Run("a chunk that is too large", func(t *testing.T) {
		body := newFeedBody([]byte{0xff, 0xff, 0xff, 0xff})
		err := promptly(t, "DecryptResponseWithToken", func() error {
			return DecryptResponseWithToken(sealedResponse(http.StatusOK, nonce, body), token)
		})
		assert.Equal(t, protocol.ChunkTooLarge, protocol.CodeOf(err))
		assert.True(t, body.isClosed())
	})

	t.Run("a chunk that is cut short", func(t *testing.T) {
		body := newFeedBody(frames[0][:len(frames[0])-1])
		body.end()
		err := DecryptResponseWithToken(sealedResponse(http.StatusOK, nonce, body), token)
		assert.Equal(t, protocol.FramingTruncated, protocol.CodeOf(err))
		assert.True(t, body.isClosed())
	})

	t.Run("a read error while waiting", func(t *testing.T) {
		readErr := errors.New("connection reset")
		body := newFeedBody(frames[0][:3])
		body.fail(readErr)
		err := promptly(t, "DecryptResponseWithToken", func() error {
			return DecryptResponseWithToken(sealedResponse(http.StatusOK, nonce, body), token)
		})
		assert.ErrorIs(t, err, readErr)
		assert.True(t, body.isClosed())
	})
}

func TestFirstChunkGateReleasesOnEmptyPlaintextChunk(t *testing.T) {
	token, nonce, frames := sealedFrames(t, "", "data")
	// Only the first frame has arrived; the second is held back until the
	// call has returned.
	body := newFeedBody(frames[0])
	resp := sealedResponse(http.StatusOK, nonce, body)

	err := promptly(t, "DecryptResponseWithToken", func() error { return DecryptResponseWithToken(resp, token) })
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	body.send(frames[1])
	body.end()
	plain, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "data", string(plain))
}

func TestFirstChunkGateKeepsLaterChunksIncremental(t *testing.T) {
	token, nonce, frames := sealedFrames(t, "first", "second", "third")
	body := newFeedBody(frames[0])
	resp := sealedResponse(http.StatusOK, nonce, body)

	err := promptly(t, "DecryptResponseWithToken", func() error { return DecryptResponseWithToken(resp, token) })
	require.NoError(t, err)

	type readResult struct {
		data string
		err  error
	}
	readN := func(n int) readResult {
		buf := make([]byte, n)
		_, err := io.ReadFull(resp.Body, buf)
		return readResult{string(buf), err}
	}

	got := promptly(t, "reading the first chunk", func() readResult { return readN(len("first")) })
	require.NoError(t, got.err)
	assert.Equal(t, "first", got.data)

	body.send(frames[1])
	got = promptly(t, "reading the second chunk", func() readResult { return readN(len("second")) })
	require.NoError(t, got.err)
	assert.Equal(t, "second", got.data)

	// The sequence continues from the first chunk: a corrupt third chunk
	// fails when it is read, not earlier.
	body.send(corruptLastByte(frames[2]))
	got = promptly(t, "reading the third chunk", func() readResult { return readN(1) })
	assert.Equal(t, protocol.AEADDecryptFailed, protocol.CodeOf(got.err))
}
