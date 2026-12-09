package identity

import (
	"bufio"
	"context"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
)

// ClientError represents an error caused by invalid client input
type ClientError struct {
	Err error
}

func (e ClientError) Error() string {
	return e.Err.Error()
}

func (e ClientError) Unwrap() error {
	return e.Err
}

// NewClientError wraps an error as a client-caused error
func NewClientError(err error) error {
	return ClientError{Err: err}
}

// IsClientError determines if an error is caused by invalid client input
func IsClientError(err error) bool {
	var clientErr ClientError
	return errors.As(err, &clientErr)
}

// KeyConfigError represents a client/server key configuration mismatch.
// This is used for stale or incompatible HPKE key material that requires rekey.
type KeyConfigError struct {
	Err error
}

func (e KeyConfigError) Error() string {
	return e.Err.Error()
}

func (e KeyConfigError) Unwrap() error {
	return e.Err
}

// NewKeyConfigError wraps an error as a key configuration mismatch.
func NewKeyConfigError(err error) error {
	return KeyConfigError{Err: err}
}

// IsKeyConfigError determines if an error indicates key configuration mismatch.
func IsKeyConfigError(err error) bool {
	var keyErr KeyConfigError
	return errors.As(err, &keyErr)
}

// maxConsecutiveEmptyReads bounds reads that return no bytes and no error,
// the same limit bufio applies.
const maxConsecutiveEmptyReads = 100

// StreamingEncryptReader wraps an io.Reader for streaming encryption
type StreamingEncryptReader struct {
	reader io.Reader
	sender *hpke.Sender
	buffer []byte
	eof    bool
	sealed bool // at least one frame has been produced
}

// Read implements io.Reader, encrypting data as it's read
func (r *StreamingEncryptReader) Read(p []byte) (n int, err error) {
	if r.eof && len(r.buffer) == 0 {
		return 0, io.EOF
	}

	// If we have buffered encrypted data, return it first
	if len(r.buffer) > 0 {
		n = copy(p, r.buffer)
		r.buffer = r.buffer[n:]
		return n, nil
	}

	if r.eof {
		return 0, io.EOF
	}

	if len(p) == 0 {
		return 0, nil
	}

	// Read some data from the underlying reader
	chunkSize := min(8192, len(p)) // 8KB chunks

	// A read may return no bytes and no error; only io.EOF ends the body. A
	// reader that keeps doing so is reported rather than waited on forever.
	plaintext := make([]byte, chunkSize)
	var bytesRead int
	for empty := 0; bytesRead == 0 && !r.eof; empty++ {
		if empty == maxConsecutiveEmptyReads {
			return 0, io.ErrNoProgress
		}
		bytesRead, err = r.reader.Read(plaintext)
		if err == io.EOF {
			r.eof = true
		} else if err != nil {
			return 0, err
		}
	}

	if bytesRead == 0 {
		if !r.sealed {
			return 0, protocol.Errorf(protocol.FramingTruncated, "encrypted upload yielded no plaintext")
		}
		return 0, io.EOF
	}

	// Encrypt chunk
	encrypted, err := r.sender.Seal(nil, plaintext[:bytesRead])
	if err != nil {
		return 0, protocol.Errorf(protocol.HPKESetupFailed, "failed to encrypt chunk: %w", err)
	}

	r.sealed = true

	// Chunk with length prefix
	chunkHeader := make([]byte, 4)
	binary.BigEndian.PutUint32(chunkHeader, uint32(len(encrypted)))

	fullChunk := append(chunkHeader, encrypted...)

	// Return as much as fits in p
	n = copy(p, fullChunk)
	if n < len(fullChunk) {
		r.buffer = fullChunk[n:]
	}

	return n, nil
}

// Close implements io.Closer
func (r *StreamingEncryptReader) Close() error {
	if closer, ok := r.reader.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// StreamingDecryptReader wraps an io.Reader for streaming decryption
type StreamingDecryptReader struct {
	reader     io.Reader
	recipient  *hpke.Recipient
	buffer     []byte
	eof        bool
	failure    error // first framing or authentication failure, sticky
	opened     bool  // at least one chunk authenticated under this key
	hasPayload bool  // at least one authenticated plaintext byte
}

// Err reports the first framing or authentication failure seen while
// streaming, or nil. The middleware consults it after the handler returns to
// decide whether the exchange may complete (SPEC 5.2).
func (r *StreamingDecryptReader) Err() error { return r.failure }

// NewStreamingDecryptReader creates a new streaming decrypt reader
func NewStreamingDecryptReader(reader io.Reader, recipient *hpke.Recipient) *StreamingDecryptReader {
	return &StreamingDecryptReader{
		reader:    reader,
		recipient: recipient,
		buffer:    nil,
		eof:       false,
	}
}

// Read implements io.Reader, decrypting data as it's read. A protocol failure
// is sticky: every later Read returns it and Err exposes it.
func (r *StreamingDecryptReader) Read(p []byte) (int, error) {
	if r.failure != nil {
		return 0, r.failure
	}
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.buffer) == 0 {
		if err := r.nextFrame(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.buffer)
	r.buffer = r.buffer[n:]
	return n, nil
}

// requireRequestPayload leaves the first nonempty plaintext buffered for the handler.
func (r *StreamingDecryptReader) requireRequestPayload() error {
	for !r.hasPayload && r.failure == nil {
		if err := r.nextFrame(); err != nil {
			return err
		}
	}
	return r.failure
}

func (r *StreamingDecryptReader) nextFrame() error {
	if r.eof {
		return io.EOF
	}
	plain, err := r.openFrame()
	switch err {
	case nil:
		r.opened = true
		r.hasPayload = r.hasPayload || len(plain) > 0
		r.buffer = plain
	case io.EOF:
		r.eof = true
	default:
		r.failure = err
	}
	return err
}

func (r *StreamingDecryptReader) openFrame() ([]byte, error) {
	// Read the length prefix, skipping zero-length chunks (SPEC 4.3) in a
	// loop so a burst of empty frames cannot grow the stack.
	chunkLenBytes := make([]byte, 4)
	var chunkLen uint32
	for chunkLen == 0 {
		if _, err := io.ReadFull(r.reader, chunkLenBytes); err != nil {
			if err == io.EOF {
				if !r.hasPayload {
					return nil, NewClientError(protocol.Errorf(protocol.FramingTruncated, "encrypted request ended before any plaintext"))
				}
				return nil, io.EOF
			}
			if err == io.ErrUnexpectedEOF {
				return nil, NewClientError(protocol.Errorf(protocol.FramingTruncated, "invalid chunk length framing: %w", err))
			}
			return nil, NewClientError(protocol.Errorf(protocol.FramingTruncated, "failed to read chunk length: %w", err))
		}
		chunkLen = binary.BigEndian.Uint32(chunkLenBytes)
	}
	if chunkLen > maxChunkBytes {
		return nil, NewClientError(protocol.Errorf(protocol.ChunkTooLarge, "encrypted request chunk exceeds maximum allowed size"))
	}

	// Read encrypted chunk
	encryptedChunk, err := readChunk(r.reader, chunkLen)
	if err != nil {
		return nil, NewClientError(protocol.Errorf(protocol.FramingTruncated, "failed to read encrypted chunk: %w", err))
	}

	// Decrypt chunk
	decryptedChunk, err := r.recipient.Open(nil, encryptedChunk)
	if err != nil {
		// Decryption failure at this stage typically indicates request/receiver key mismatch
		// (for example stale client key after server key rotation).
		perr := protocol.Errorf(protocol.AEADDecryptFailed, "failed to decrypt chunk: %w", err)
		if r.opened {
			// An earlier chunk authenticated, so the key is right: this is
			// corruption or tampering (400), not a stale key (422). SPEC 5.4.2.
			return nil, NewClientError(perr)
		}
		return nil, NewKeyConfigError(perr)
	}
	return decryptedChunk, nil
}

// Close implements io.Closer
func (r *StreamingDecryptReader) Close() error {
	if closer, ok := r.reader.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// =============================================================================
// Server-side: Request decryption and response encryption
// =============================================================================

// ResponseContext holds the HPKE context information needed for response encryption.
// This is returned by DecryptRequestWithContext and passed to SetupDerivedResponseEncryption.
type ResponseContext struct {
	recipient  *hpke.Recipient // The recipient from request decryption (has Export method)
	RequestEnc []byte          // The encapsulated key from the request
	decryptor  *StreamingDecryptReader
}

// DerivedResponseWriter wraps an http.ResponseWriter for streaming encryption
// using keys derived from the request's HPKE context.
type DerivedResponseWriter struct {
	http.ResponseWriter
	aead        *ResponseAEAD
	wroteHeader bool
	wroteFrame  bool
	statusCode  int
}

// WriteHeader captures the status code and delegates to the underlying ResponseWriter
func (w *DerivedResponseWriter) WriteHeader(statusCode int) {
	// An informational response precedes the final one and does not replace it.
	if statusCode >= http.StatusContinue && statusCode < http.StatusOK && statusCode != http.StatusSwitchingProtocols {
		if !w.wroteHeader {
			w.ResponseWriter.WriteHeader(statusCode)
		}
		return
	}
	// 204 and 205 cannot carry the chunk a client needs to authenticate a
	// success (SPEC 5.2), so they are sent as 200 with an empty body.
	if statusCode == http.StatusNoContent || statusCode == http.StatusResetContent {
		statusCode = http.StatusOK
	}
	if !w.wroteHeader {
		w.ResponseWriter.Header().Del("Content-Length")
		w.statusCode = statusCode
		w.ResponseWriter.WriteHeader(statusCode)
		w.wroteHeader = true
	}
}

// Write encrypts data as chunks and writes them to the underlying ResponseWriter.
func (w *DerivedResponseWriter) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}

	if len(data) == 0 {
		return 0, nil
	}
	return w.writeFrame(data)
}

// Finish gives a response with no body one frame of empty plaintext, so the
// client has something to authenticate (SPEC 5.3). A 101 or 304, which cannot
// carry a body, is left alone. Middleware calls it when the handler returns; code
// that drives the writer directly calls it once the response is complete.
func (w *DerivedResponseWriter) Finish() error {
	if w.wroteFrame {
		return nil
	}
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.statusCode == http.StatusSwitchingProtocols || w.statusCode == http.StatusNotModified {
		return nil
	}
	_, err := w.writeFrame(nil)
	return err
}

func (w *DerivedResponseWriter) writeFrame(data []byte) (int, error) {
	// Encrypt the chunk (nonce is computed and sequence incremented automatically)
	encrypted := w.aead.Seal(data, nil)

	// Write chunk header (4 bytes big-endian length)
	chunkHeader := make([]byte, 4)
	binary.BigEndian.PutUint32(chunkHeader, uint32(len(encrypted)))

	if _, err := w.ResponseWriter.Write(chunkHeader); err != nil {
		return 0, err
	}
	if _, err := w.ResponseWriter.Write(encrypted); err != nil {
		return 0, err
	}
	w.wroteFrame = true

	return len(data), nil
}

func (w *DerivedResponseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// DecryptRequestWithContext decrypts the request body and returns the HPKE context
// needed for response encryption.
//
// The returned ResponseContext contains the HPKE recipient which can be used to
// export the shared secret for response key derivation.
func (i *Identity) DecryptRequestWithContext(req *http.Request) (*ResponseContext, error) {
	keys := req.Header.Values(protocol.EncapsulatedKeyHeader)
	if len(keys) == 0 && (req.Body == nil || req.Body == http.NoBody) {
		return nil, nil
	}

	// Get the encapsulated key header
	if len(keys) > 1 {
		return nil, NewClientError(protocol.Errorf(protocol.InvalidEncapsulatedKey, "duplicate %s header", protocol.EncapsulatedKeyHeader))
	}
	encapKeyHex := req.Header.Get(protocol.EncapsulatedKeyHeader)
	if encapKeyHex == "" {
		return nil, NewClientError(protocol.Errorf(protocol.InvalidEncapsulatedKey, "missing %s header", protocol.EncapsulatedKeyHeader))
	}

	encapKey, err := hex.DecodeString(encapKeyHex)
	if err != nil {
		return nil, NewClientError(protocol.Errorf(protocol.InvalidEncapsulatedKey, "invalid encapsulated key: %w", err))
	}

	// Wrong length is a syntactic error (400); only a well-formed key that
	// fails to decapsulate is treated as a key-configuration mismatch. The
	// length also selects the key when several KEMs are advertised (SPEC 5.2).
	id := i.forRequestEnc(len(encapKey))
	if id == nil {
		return nil, NewClientError(protocol.Errorf(protocol.InvalidEncapsulatedKey, "encapsulated key must be the Nenc of an advertised KEM, got %d", len(encapKey)))
	}
	if req.Body == nil || req.Body == http.NoBody {
		return nil, NewClientError(protocol.Errorf(protocol.FramingTruncated, "encrypted request has no frame"))
	}

	// Create recipient and setup decryption
	// The info parameter must match the sender's info for domain separation
	recipient, err := hpke.NewRecipient(encapKey, id.sk, id.kdf, id.aead, []byte(HPKERequestInfo))
	if err != nil {
		// A failed decapsulation is indistinguishable from a stale client key
		// and recovers the same way: 422, refresh the key configuration (SPEC 5.4.2).
		return nil, NewKeyConfigError(protocol.Errorf(protocol.HPKESetupFailed, "failed to setup decryption: %w", err))
	}

	// Wrap the body with streaming decryption
	streamingReader := &StreamingDecryptReader{
		reader:    req.Body,
		recipient: recipient,
		buffer:    nil,
		eof:       false,
	}

	req.Body = streamingReader
	req.ContentLength = -1
	req.Header.Del("Content-Length")

	// Return the context for response encryption
	return &ResponseContext{
		recipient:  recipient,
		RequestEnc: encapKey,
		decryptor:  streamingReader,
	}, nil
}

// SetupDerivedResponseEncryption creates an encrypted response writer using
// keys derived from the request's HPKE context.
func (i *Identity) SetupDerivedResponseEncryption(
	w http.ResponseWriter,
	respCtx *ResponseContext,
) (*DerivedResponseWriter, error) {
	if respCtx == nil {
		return nil, protocol.Errorf(protocol.InvalidInput, "response context is nil")
	}
	if respCtx.decryptor == nil {
		return nil, protocol.Errorf(protocol.InvalidInput, "response context requires an encrypted request")
	}

	if err := respCtx.decryptor.requireRequestPayload(); err != nil {
		return nil, err
	}

	// Export secret from the request's HPKE context
	exportedSecret, err := respCtx.recipient.Export(ExportLabel, ExportLength)
	if err != nil {
		return nil, protocol.Errorf(protocol.HPKESetupFailed, "failed to export secret: %w", err)
	}

	// Generate random response nonce
	responseNonce := make([]byte, ResponseNonceLength)
	if _, err := rand.Read(responseNonce); err != nil {
		return nil, fmt.Errorf("failed to generate response nonce: %w", err)
	}

	// Derive response keys
	km, err := DeriveResponseKeys(exportedSecret, respCtx.RequestEnc, responseNonce)
	if err != nil {
		return nil, fmt.Errorf("failed to derive response keys: %w", err)
	}

	// Create AEAD
	aead, err := km.NewResponseAEAD()
	if err != nil {
		return nil, fmt.Errorf("failed to create AEAD: %w", err)
	}

	// Set response headers
	w.Header().Set(protocol.ResponseNonceHeader, hex.EncodeToString(responseNonce))
	w.Header().Set("Transfer-Encoding", "chunked")
	w.Header().Del("Content-Length")

	return &DerivedResponseWriter{
		ResponseWriter: w,
		aead:           aead,
		wroteHeader:    false,
	}, nil
}

// =============================================================================
// Client-side: Request encryption and response decryption
// =============================================================================

// RequestContext holds the HPKE context needed for response decryption.
// This is returned by EncryptRequestWithContext and passed to DecryptResponseWithContext.
type RequestContext struct {
	Sender     *hpke.Sender // The sender from request encryption (has Export method)
	RequestEnc []byte       // The encapsulated key we sent
}

// peekRequestBody keeps bytes read ahead and preserves ownership of the original body.
// A transport may need Close to unblock a reader while waiting for the first byte.
func peekRequestBody(req *http.Request) error {
	body := req.Body
	closed := make(chan struct{})
	stop := context.AfterFunc(req.Context(), func() {
		_ = body.Close()
		close(closed)
	})
	reader := bufio.NewReaderSize(body, 8192)
	_, err := reader.Peek(1)
	if !stop() {
		<-closed
		return req.Context().Err()
	}
	switch err {
	case nil:
		req.Body = struct {
			io.Reader
			io.Closer
		}{reader, body}
	case io.EOF:
		if err := body.Close(); err != nil {
			return err
		}
		req.Body = http.NoBody
		req.ContentLength = 0
		req.GetBody = nil
		req.TransferEncoding = nil
		req.Header.Del("Content-Length")
		req.Header.Del("Transfer-Encoding")
	default:
		_ = body.Close()
		return err
	}
	return nil
}

// EncryptRequestWithContext encrypts the request body TO this identity's public key
// and returns the HPKE context needed for response decryption.
//
// For requests whose body is nil or http.NoBody, returns nil - the request
// passes through unencrypted and the response will also be unencrypted.
// See SPEC.md Section 6.4 for the security rationale.
func (i *Identity) EncryptRequestWithContext(req *http.Request) (*RequestContext, error) {
	// A non-nil body with ContentLength zero or -1 can be a stream of unknown length.
	if req.Body != nil && req.Body != http.NoBody && req.ContentLength <= 0 {
		if err := peekRequestBody(req); err != nil {
			return nil, err
		}
	}
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}

	// Set up encryption to this identity's public key
	encapKey, sender, err := hpke.NewSender(i.pk, i.kdf, i.aead, []byte(HPKERequestInfo))
	if err != nil {
		return nil, protocol.Errorf(protocol.HPKESetupFailed, "failed to setup encryption: %w", err)
	}

	// Set the request enc header
	req.Header.Set(protocol.EncapsulatedKeyHeader, hex.EncodeToString(encapKey))
	req.Header.Set("Transfer-Encoding", "chunked")

	// Wrap body with streaming encryption
	streamingReader := &StreamingEncryptReader{
		reader: req.Body,
		sender: sender,
		buffer: nil,
		eof:    false,
	}
	req.Body = streamingReader
	req.ContentLength = -1
	req.GetBody = nil

	return &RequestContext{
		Sender:     sender,
		RequestEnc: encapKey,
	}, nil
}

// DecryptResponse decrypts a response using keys derived from the request's HPKE context.
//
// The response decryption keys are derived using the same process as the server:
//  1. Export a secret from the HPKE context using label "ehbp response"
//  2. Read the response nonce from the Ehbp-Response-Nonce header
//  3. Derive key and IV using HKDF with salt = requestEnc || responseNonce
//
// Like DecryptResponseWithToken, it returns only once the first chunk of the
// body has authenticated, and returns that chunk's error otherwise; a 4xx or
// 5xx response with an empty body returns without one.
func (ctx *RequestContext) DecryptResponse(resp *http.Response) error {
	if ctx == nil {
		return protocol.Errorf(protocol.InvalidInput, "request context is nil")
	}

	token, err := ExtractSessionRecoveryToken(ctx)
	if err != nil {
		return fmt.Errorf("failed to extract session recovery token: %w", err)
	}
	return DecryptResponseWithToken(resp, token)
}

// maxChunkBytes bounds a single framed chunk in either direction so a malicious
// or tampered length prefix cannot force an unbounded allocation before the
// frame is authenticated.
const maxChunkBytes = 64 << 20

// chunkReadStep is how much of a chunk is allocated ahead of the bytes that
// have arrived.
const chunkReadStep = 64 << 10

// readChunk reads a chunk of the announced length. Memory grows with the
// bytes received rather than with the length prefix, which is not
// authenticated: a peer that announces a large chunk and sends nothing holds
// one step, not the whole chunk.
func readChunk(r io.Reader, length uint32) ([]byte, error) {
	chunk := make([]byte, 0, min(int(length), chunkReadStep))
	for len(chunk) < int(length) {
		step := min(int(length)-len(chunk), chunkReadStep)
		chunk = slices.Grow(chunk, step)
		n, err := io.ReadFull(r, chunk[len(chunk):len(chunk)+step])
		chunk = chunk[:len(chunk)+n]
		// The end of the stream inside a chunk is a truncation wherever it falls.
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, err
		}
	}
	return chunk, nil
}

// DerivedStreamingDecryptReader decrypts response chunks using derived keys.
// It emits each plaintext chunk as soon as the complete encrypted frame has
// been authenticated and rejects truncated framing at end-of-stream.
//
// DecryptResponseWithToken reads the first chunk through the same parser
// before it returns (see awaitFirstChunk), so a failure in that chunk is
// returned by the call and only later chunks fail at read time.
type DerivedStreamingDecryptReader struct {
	reader      io.Reader
	aead        *ResponseAEAD
	buffer      []byte
	eof         bool
	terminalErr error
	// requireFrame makes a body that ends before any frame authenticated a
	// failure: the response claims success, and without a frame nothing
	// shows the server produced it (SPEC 5.3).
	requireFrame  bool
	authenticated bool
}

// Read implements io.Reader, decrypting chunks as they are read.
func (r *DerivedStreamingDecryptReader) Read(p []byte) (n int, err error) {
	for len(r.buffer) == 0 {
		if r.terminalErr != nil {
			return 0, r.terminalErr
		}
		if r.eof {
			return 0, io.EOF
		}
		// A chunk sealing an empty plaintext carries no data; keep reading.
		if r.buffer, err = r.nextChunk(); err != nil {
			return 0, err
		}
	}

	// Return as much as fits, buffer the rest
	n = copy(p, r.buffer)
	r.buffer = r.buffer[n:]
	return n, nil
}

// awaitFirstChunk reads until a chunk authenticates and buffers its
// plaintext for Read. A body that ends cleanly first is accepted only when
// requireFrame is unset. On failure the error is also recorded as terminal.
func (r *DerivedStreamingDecryptReader) awaitFirstChunk() error {
	plaintext, err := r.nextChunk()
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	r.buffer = plaintext
	return nil
}

// nextChunk parses the next LEN || CIPHERTEXT frame and returns its
// authenticated plaintext, which may be empty. It returns io.EOF at a clean
// end of the body and any other error is terminal: later calls repeat it.
func (r *DerivedStreamingDecryptReader) nextChunk() ([]byte, error) {
	if r.terminalErr != nil {
		return nil, r.terminalErr
	}
	if r.eof {
		return nil, io.EOF
	}
	for {
		// Read chunk length (4 bytes)
		var chunkLenBytes [4]byte
		bytesRead, err := io.ReadFull(r.reader, chunkLenBytes[:])
		if err != nil {
			if err == io.EOF && bytesRead == 0 {
				if r.requireFrame && !r.authenticated {
					return nil, r.fail(protocol.Errorf(protocol.FramingTruncated, "response ended before any authenticated frame"))
				}
				r.eof = true
				return nil, io.EOF
			}
			return nil, r.fail(protocol.Errorf(protocol.FramingTruncated, "failed to read chunk length: %w", err))
		}

		chunkLen := binary.BigEndian.Uint32(chunkLenBytes[:])
		if chunkLen == 0 {
			continue
		}
		if chunkLen > maxChunkBytes {
			return nil, r.fail(protocol.Errorf(protocol.ChunkTooLarge, "encrypted response chunk exceeds maximum allowed size"))
		}

		// Read encrypted chunk
		encryptedChunk, err := readChunk(r.reader, chunkLen)
		if err != nil {
			return nil, r.fail(protocol.Errorf(protocol.FramingTruncated, "failed to read encrypted chunk: %w", err))
		}

		// Decrypt chunk (nonce is computed and sequence incremented automatically)
		decryptedChunk, err := r.aead.Open(encryptedChunk, nil)
		if err != nil {
			return nil, r.fail(err)
		}
		r.authenticated = true
		return decryptedChunk, nil
	}
}

func (r *DerivedStreamingDecryptReader) fail(err error) error {
	r.terminalErr = err
	return err
}

func (r *DerivedStreamingDecryptReader) Close() error {
	if closer, ok := r.reader.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}
