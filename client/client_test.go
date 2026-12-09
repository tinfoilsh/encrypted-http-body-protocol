package client

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	"github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
)

func TestSecureClient(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	middleware := serverIdentity.Middleware()

	mux := http.NewServeMux()
	mux.HandleFunc(protocol.KeysPath, serverIdentity.ConfigHandler)

	mux.Handle("/secure", middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Failed to read request body", http.StatusInternalServerError)
			return
		}

		if _, err := w.Write([]byte("Hello, " + string(body))); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	})))

	mux.Handle("/stream", middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Transfer-Encoding", "chunked")

		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "Streaming not supported", http.StatusInternalServerError)
			return
		}

		for i := 1; i <= 10; i++ {
			_, err := fmt.Fprintf(w, "Number: %d\n", i)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			flusher.Flush()
			time.Sleep(100 * time.Millisecond)
		}
	})))

	server := httptest.NewServer(mux)
	defer server.Close()

	secureTransport, err := NewTransport(server.URL)
	assert.NoError(t, err)
	httpClient := &http.Client{
		Transport: secureTransport,
	}

	t.Run("secure endpoint", func(t *testing.T) {
		req, err := http.NewRequest("POST", server.URL+"/secure", bytes.NewBuffer([]byte("test")))
		assert.NoError(t, err)

		resp, err := httpClient.Do(req)
		assert.NoError(t, err)
		defer resp.Body.Close()

		body, err := io.ReadAll(resp.Body)
		assert.NoError(t, err)
		assert.Equal(t, "Hello, test", string(body))
	})

	t.Run("streaming endpoint", func(t *testing.T) {
		req, err := http.NewRequest("GET", server.URL+"/stream", nil)
		assert.NoError(t, err)

		resp, err := httpClient.Do(req)
		assert.NoError(t, err)
		defer resp.Body.Close()

		var completeResponse strings.Builder
		buf := make([]byte, 1024)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				completeResponse.WriteString(string(buf[:n]))
			}

			if err == io.EOF {
				break
			}

			if err != nil {
				assert.NoError(t, err)
				break
			}
		}

		assert.Equal(t, "Number: 1\nNumber: 2\nNumber: 3\nNumber: 4\nNumber: 5\nNumber: 6\nNumber: 7\nNumber: 8\nNumber: 9\nNumber: 10\n", completeResponse.String())
	})
}

func TestNewTransportWithIdentity(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	middleware := serverIdentity.Middleware()
	mux := http.NewServeMux()
	mux.Handle("/secure", middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Failed to read request body", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("Hello, " + string(body)))
	})))

	server := httptest.NewServer(mux)
	defer server.Close()

	// Build a public-only identity from the server's attested public key, with
	// no network fetch of the key configuration.
	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)

	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)

	httpClient := &http.Client{Transport: transport}
	req, err := http.NewRequest("POST", server.URL+"/secure", bytes.NewBuffer([]byte("test")))
	assert.NoError(t, err)

	resp, err := httpClient.Do(req)
	assert.NoError(t, err)
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, "Hello, test", string(body))
}

func TestNewTransportWithIdentityRequiresIdentity(t *testing.T) {
	_, err := NewTransportWithIdentity(nil)
	assert.Error(t, err)
}

// A redirect answering an encrypted request is refused, with or without a
// nonce, so no caller can be steered into a follow-up request that EHBP does
// not protect.
func TestTransportRejectsRedirects(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)

	const forged = "forged answer"
	for _, tc := range []struct {
		name   string
		status int
		nonce  string
	}{
		{"plaintext body under a redirect status", http.StatusMultipleChoices, ""},
		{"see other without a nonce", http.StatusSeeOther, ""},
		{"see other with a made-up nonce and no body", http.StatusSeeOther, strings.Repeat("ab", 32)},
		{"temporary redirect", http.StatusTemporaryRedirect, ""},
		{"permanent redirect", http.StatusPermanentRedirect, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var followUps atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc("/sealed", func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadAll(r.Body)
				w.Header().Set("Location", "/followed")
				if tc.nonce != "" {
					w.Header().Set(protocol.ResponseNonceHeader, tc.nonce)
					w.WriteHeader(tc.status)
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(forged))
			})
			mux.HandleFunc("/followed", func(w http.ResponseWriter, r *http.Request) {
				followUps.Add(1)
				_, _ = w.Write([]byte(forged))
			})
			server := httptest.NewServer(mux)
			defer server.Close()

			transport, err := NewTransportWithIdentity(pubIdentity)
			assert.NoError(t, err)

			// The default client follows redirects, as most callers' clients do.
			req, err := http.NewRequest("POST", server.URL+"/sealed", bytes.NewBufferString("secret"))
			assert.NoError(t, err)
			resp, err := (&http.Client{Transport: transport}).Do(req)
			if resp != nil {
				resp.Body.Close()
			}
			assert.Equal(t, protocol.UnexpectedRedirect, protocol.CodeOf(err))
			assert.Zero(t, followUps.Load())
			assert.Nil(t, transport.GetSessionRecoveryToken())
		})
	}
}

// A 101 hands the connection to another protocol; without a nonce it is not
// an error to pass through, and its bytes must not reach the caller.
func TestTransportRejectsNonceLessProtocolSwitch(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: forged\r\n\r\nforged answer")
		_ = buf.Flush()
	}))
	defer server.Close()

	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)
	req, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("secret"))
	assert.NoError(t, err)

	resp, err := transport.RoundTrip(req)
	assert.Nil(t, resp)
	assert.Equal(t, protocol.MissingResponseNonce, protocol.CodeOf(err))
}

// TestTransportClearsRequestURI ensures the transport can carry a request that
// originated as an inbound server request, which is how httputil.ReverseProxy
// drives a RoundTripper. Such requests have RequestURI populated, and
// http.Client.Do rejects that; the transport must clear it before sending.
func TestTransportClearsRequestURI(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	middleware := serverIdentity.Middleware()
	mux := http.NewServeMux()
	mux.Handle("/secure", middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte("Hello, " + string(body)))
	})))

	server := httptest.NewServer(mux)
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)

	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)

	req, err := http.NewRequest("POST", server.URL+"/secure", bytes.NewBuffer([]byte("test")))
	assert.NoError(t, err)
	// Populated by the http server on inbound requests and preserved by
	// req.Clone; forwarding it unchanged would make http.Client.Do fail.
	req.RequestURI = "/secure"

	// Call RoundTrip directly, mirroring how a reverse proxy invokes the
	// transport (http.Client.Do would reject RequestURI before the transport).
	resp, err := transport.RoundTrip(req)
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, "Hello, test", string(body))
}

// TestTransportBehindReverseProxyNonStreaming forwards a non-streaming reply
// through httputil.ReverseProxy when the encrypted upstream response carries a
// Content-Length header, as buffering middleboxes add when they re-frame the
// server's chunked reply. That header describes the encrypted body; if the
// transport leaves it on the decrypted response, the reverse proxy announces
// more bytes than it writes and the downstream client sees a truncated reply.
func TestTransportBehindReverseProxyNonStreaming(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	const reply = "Hello from the enclave, this reply must arrive intact"

	middleware := serverIdentity.Middleware()
	mux := http.NewServeMux()
	mux.HandleFunc(protocol.KeysPath, serverIdentity.ConfigHandler)
	mux.Handle("/secure", middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(reply))
	})))
	backend := httptest.NewServer(mux)
	defer backend.Close()

	// Buffers each upstream response and re-frames it with an explicit
	// Content-Length matching the encrypted body.
	buffering := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequest(r.Method, backend.URL+r.URL.Path, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		req.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		encryptedBody, err := io.ReadAll(resp.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		for key, values := range resp.Header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(encryptedBody)))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(encryptedBody)
	}))
	defer buffering.Close()

	transport, err := NewTransport(buffering.URL)
	assert.NoError(t, err)

	t.Run("decrypted response drops encrypted framing", func(t *testing.T) {
		req, err := http.NewRequest("POST", buffering.URL+"/secure", bytes.NewBufferString("test"))
		assert.NoError(t, err)

		resp, err := transport.RoundTrip(req)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		defer resp.Body.Close()

		assert.Empty(t, resp.Header.Get("Content-Length"))
		assert.Equal(t, int64(-1), resp.ContentLength)

		body, err := io.ReadAll(resp.Body)
		assert.NoError(t, err)
		assert.Equal(t, reply, string(body))
	})

	t.Run("full reply reaches the reverse proxy client", func(t *testing.T) {
		target, err := url.Parse(buffering.URL)
		assert.NoError(t, err)
		reverseProxy := httputil.NewSingleHostReverseProxy(target)
		reverseProxy.Transport = transport
		proxyServer := httptest.NewServer(reverseProxy)
		defer proxyServer.Close()

		resp, err := http.Post(proxyServer.URL+"/secure", "text/plain", bytes.NewBufferString("test"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		defer resp.Body.Close()

		body, err := io.ReadAll(resp.Body)
		assert.NoError(t, err)
		assert.Equal(t, reply, string(body))
	})
}

type recordingRoundTripper struct {
	inner http.RoundTripper
	count int
}

func (r *recordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	r.count++
	return r.inner.RoundTrip(req)
}

type corruptingRoundTripper struct {
	inner http.RoundTripper
}

func (r corruptingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.inner.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.Header.Get(protocol.ResponseNonceHeader) == "" {
		return resp, nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		resp.Body.Close()
		return nil, err
	}
	resp.Body.Close()
	body[len(body)-1] ^= 1
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

type firstResponseCorruptingRoundTripper struct {
	inner http.RoundTripper
	mu    sync.Mutex
	count int
}

func (r *firstResponseCorruptingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.inner.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.Header.Get(protocol.ResponseNonceHeader) == "" {
		return resp, nil
	}

	r.mu.Lock()
	r.count++
	shouldCorrupt := r.count == 1
	r.mu.Unlock()
	if !shouldCorrupt {
		return resp, nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		resp.Body.Close()
		return nil, err
	}
	resp.Body.Close()
	body[len(body)-1] ^= 1
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

func TestTransportHostHeaderFollowsURL(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	cfg, err := serverIdentity.MarshalConfig()
	assert.NoError(t, err)

	var wireHost string
	recorder := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		wireHost = req.Host
		return &http.Response{StatusCode: http.StatusBadGateway, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	transport, err := NewTransportWithConfig("http://configured.example", cfg,
		WithHTTPClient(&http.Client{Transport: recorder}))
	assert.NoError(t, err)

	req, err := http.NewRequest("POST", "http://configured.example/probe", strings.NewReader("x"))
	assert.NoError(t, err)
	req.Host = "attacker.invalid"
	_, _ = transport.RoundTrip(req)
	// An empty Host makes net/http derive it from the URL.
	assert.Equal(t, "", wireHost)
}

func TestTransportRejectsRequestsThatEscapeTheOrigin(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	cfg, err := serverIdentity.MarshalConfig()
	assert.NoError(t, err)

	sent := false
	recorder := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		sent = true
		return &http.Response{StatusCode: http.StatusBadGateway, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	transport, err := NewTransportWithConfig("http://configured.example", cfg,
		WithHTTPClient(&http.Client{Transport: recorder}))
	assert.NoError(t, err)

	cases := map[string]func(*http.Request){
		"cross origin":    func(r *http.Request) { r.URL, _ = url.Parse("http://attacker.invalid/probe") },
		"url credentials": func(r *http.Request) { r.URL.User = url.UserPassword("user", "pass") },
		"reserved header": func(r *http.Request) { r.Header.Set(protocol.ResponseNonceHeader, strings.Repeat("0", 64)) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest("POST", "http://configured.example/probe", strings.NewReader("x"))
			assert.NoError(t, err)
			mutate(req)
			resp, err := transport.RoundTrip(req)
			assert.Nil(t, resp)
			assert.Equal(t, protocol.InvalidInput, protocol.CodeOf(err))
			assert.False(t, sent)
		})
	}

	_, err = NewTransportWithConfig("http://user:pass@configured.example", cfg)
	assert.Equal(t, protocol.InvalidInput, protocol.CodeOf(err))
}

func TestWithHTTPClient(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	middleware := serverIdentity.Middleware()
	mux := http.NewServeMux()
	mux.Handle("/secure", middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte("Hello, " + string(body)))
	})))

	server := httptest.NewServer(mux)
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)

	rec := &recordingRoundTripper{inner: http.DefaultTransport}
	transport, err := NewTransportWithIdentity(pubIdentity, WithHTTPClient(&http.Client{Transport: rec}))
	assert.NoError(t, err)

	httpClient := &http.Client{Transport: transport}
	req, err := http.NewRequest("POST", server.URL+"/secure", bytes.NewBuffer([]byte("test")))
	assert.NoError(t, err)

	resp, err := httpClient.Do(req)
	assert.NoError(t, err)
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, "Hello, test", string(body))
	assert.GreaterOrEqual(t, rec.count, 1, "injected http client must be used to send encrypted requests")
}

func TestWithHTTPClientIgnoresNil(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)

	// A nil client must not null out the default, which would panic on use.
	transport, err := NewTransportWithIdentity(pubIdentity, WithHTTPClient(nil))
	assert.NoError(t, err)
	assert.NotNil(t, transport.httpClient)
}

func TestTransportReturnsErrorOnKeyConfigMismatch(t *testing.T) {
	identityA, err := identity.NewIdentity()
	assert.NoError(t, err)
	identityB, err := identity.NewIdentity()
	assert.NoError(t, err)

	var (
		mu     sync.RWMutex
		active = identityA
	)

	secureHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Failed to read request body", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("Hello, " + string(body)))
	})

	mux := http.NewServeMux()
	mux.HandleFunc(protocol.KeysPath, func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		current := active
		mu.RUnlock()
		current.ConfigHandler(w, r)
	})
	mux.Handle("/secure", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		current := active
		mu.RUnlock()
		current.Middleware()(secureHandler).ServeHTTP(w, r)
	}))

	server := httptest.NewServer(mux)
	defer server.Close()

	transport, err := NewTransport(server.URL)
	assert.NoError(t, err)

	// Rotate key after client initialization to force a stale-key attempt.
	mu.Lock()
	active = identityB
	mu.Unlock()

	httpClient := &http.Client{Transport: transport}
	req, err := http.NewRequest("POST", server.URL+"/secure", bytes.NewBuffer([]byte("test")))
	assert.NoError(t, err)

	_, err = httpClient.Do(req)
	assert.Error(t, err)
	assert.True(t, identity.IsKeyConfigError(err))
}

func TestTransportPassesThroughNonceLessErrorResponse(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Upstream-Error", "rate-limited")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"try again later"}`))
	}))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)

	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)

	req, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("secret"))
	assert.NoError(t, err)

	resp, err := transport.RoundTrip(req)
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "rate-limited", resp.Header.Get("X-Upstream-Error"))
	assert.Equal(t, `{"error":"try again later"}`, string(body))
	assert.Nil(t, transport.GetSessionRecoveryToken())
}

func TestTransportRejectsNonceLessSuccessResponse(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("plaintext"))
	}))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)

	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)

	req, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("secret"))
	assert.NoError(t, err)

	resp, err := transport.RoundTrip(req)
	assert.Nil(t, resp)
	assert.ErrorContains(t, err, protocol.ResponseNonceHeader)
	assert.Nil(t, transport.GetSessionRecoveryToken())
}

func TestTransportRejectsDuplicateResponseNonce(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := strings.Repeat("00", identity.ResponseNonceLength)
		w.Header().Add(protocol.ResponseNonceHeader, nonce)
		w.Header().Add(protocol.ResponseNonceHeader, nonce)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)
	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)

	req, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("secret"))
	assert.NoError(t, err)

	resp, err := transport.RoundTrip(req)
	assert.Nil(t, resp)
	assert.Equal(t, protocol.DuplicateResponseNonce, protocol.CodeOf(err))
}

func TestTransportGetSessionRecoveryToken(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	middleware := serverIdentity.Middleware()

	mux := http.NewServeMux()
	mux.HandleFunc(protocol.KeysPath, serverIdentity.ConfigHandler)

	mux.Handle("/secure", middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Failed to read request body", http.StatusInternalServerError)
			return
		}
		w.Write([]byte("Hello, " + string(body)))
	})))

	mux.Handle("/plain", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("plaintext"))
	}))

	server := httptest.NewServer(mux)
	defer server.Close()

	transport, err := NewTransport(server.URL)
	assert.NoError(t, err)
	httpClient := &http.Client{Transport: transport}

	t.Run("nil before any request", func(t *testing.T) {
		token := transport.GetSessionRecoveryToken()
		assert.Nil(t, token)
	})

	t.Run("cleared after successful full response consumption", func(t *testing.T) {
		req, err := http.NewRequest("POST", server.URL+"/secure", bytes.NewBuffer([]byte("test")))
		assert.NoError(t, err)

		resp, err := httpClient.Do(req)
		assert.NoError(t, err)
		defer resp.Body.Close()

		token := transport.GetSessionRecoveryToken()
		assert.NotNil(t, token)
		assert.Len(t, token.ExportedSecret, 32)
		assert.Len(t, token.RequestEnc, 1120) // MLKEM768-X25519 enc

		_, err = io.ReadAll(resp.Body)
		assert.NoError(t, err)
		assert.Nil(t, transport.GetSessionRecoveryToken())
	})

	t.Run("cleared when the response body is closed before EOF", func(t *testing.T) {
		// SPEC 6.3: an abandoned body ends the exchange like any other outcome.
		req, err := http.NewRequest("POST", server.URL+"/secure", bytes.NewBuffer([]byte("test")))
		assert.NoError(t, err)

		resp, err := httpClient.Do(req)
		assert.NoError(t, err)
		assert.NotNil(t, transport.GetSessionRecoveryToken())
		assert.NoError(t, resp.Body.Close())

		assert.Nil(t, transport.GetSessionRecoveryToken())
	})

	t.Run("updates on each new request", func(t *testing.T) {
		req1, _ := http.NewRequest("POST", server.URL+"/secure", bytes.NewBuffer([]byte("req1")))
		resp1, err := httpClient.Do(req1)
		assert.NoError(t, err)
		token1 := transport.GetSessionRecoveryToken()
		resp1.Body.Close()

		req2, _ := http.NewRequest("POST", server.URL+"/secure", bytes.NewBuffer([]byte("req2")))
		resp2, err := httpClient.Do(req2)
		assert.NoError(t, err)
		token2 := transport.GetSessionRecoveryToken()
		resp2.Body.Close()

		assert.NotEqual(t, token1.ExportedSecret, token2.ExportedSecret,
			"Tokens from different requests must have different exported secrets")
	})

	t.Run("cleared for bodyless requests", func(t *testing.T) {
		// First make a POST to set a token
		req1, _ := http.NewRequest("POST", server.URL+"/secure", bytes.NewBuffer([]byte("body")))
		resp1, err := httpClient.Do(req1)
		require.NoError(t, err)
		defer resp1.Body.Close()
		require.NotNil(t, transport.GetSessionRecoveryToken())

		// GET without body should clear the token
		req2, _ := http.NewRequest("GET", server.URL+"/plain", nil)
		resp2, err := httpClient.Do(req2)
		require.NoError(t, err)
		defer resp2.Body.Close()

		assert.Nil(t, transport.GetSessionRecoveryToken(),
			"Token should be cleared after bodyless request")
	})
}

func TestTransportLatestRequestOwnsRecoveryToken(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	server := httptest.NewServer(serverIdentity.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		assert.NoError(t, readErr)
		if string(body) == "first" {
			close(firstStarted)
			<-releaseFirst
		}
		_, _ = w.Write([]byte("ok"))
	})))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)
	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)
	httpClient := &http.Client{Transport: transport}

	firstResult := make(chan error, 1)
	go func() {
		req, reqErr := http.NewRequest("POST", server.URL, bytes.NewBufferString("first"))
		if reqErr != nil {
			firstResult <- reqErr
			return
		}
		resp, doErr := httpClient.Do(req)
		if doErr == nil {
			resp.Body.Close()
		}
		firstResult <- doErr
	}()

	<-firstStarted
	secondReq, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("second"))
	assert.NoError(t, err)
	secondResp, err := httpClient.Do(secondReq)
	assert.NoError(t, err)
	secondToken := append([]byte(nil), transport.GetSessionRecoveryToken().RequestEnc...)

	close(releaseFirst)
	assert.NoError(t, <-firstResult)
	assert.Equal(t, secondToken, transport.GetSessionRecoveryToken().RequestEnc,
		"an older response completing (and being closed) must not replace or clear the latest token")
	secondResp.Body.Close()
	assert.Nil(t, transport.GetSessionRecoveryToken(), "closing the latest body consumes its token (SPEC 6.3)")
}

func TestTransportInvalidatesRecoveryTokenWhenRequestStarts(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)

	blockedStarted := make(chan struct{})
	releaseBlocked := make(chan struct{})
	server := httptest.NewServer(serverIdentity.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		assert.NoError(t, readErr)
		if string(body) == "blocked" {
			close(blockedStarted)
			<-releaseBlocked
		}
		_, _ = w.Write([]byte("ok"))
	})))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)
	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)
	httpClient := &http.Client{Transport: transport}

	initialReq, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("initial"))
	assert.NoError(t, err)
	initialResp, err := httpClient.Do(initialReq)
	assert.NoError(t, err)
	initialToken := transport.GetSessionRecoveryToken()
	assert.NotNil(t, initialToken)
	initialResp.Body.Close()

	blockedResult := make(chan error, 1)
	go func() {
		req, reqErr := http.NewRequest("POST", server.URL, bytes.NewBufferString("blocked"))
		if reqErr != nil {
			blockedResult <- reqErr
			return
		}
		resp, doErr := httpClient.Do(req)
		if doErr == nil {
			resp.Body.Close()
		}
		blockedResult <- doErr
	}()

	<-blockedStarted
	// SPEC 6: the new exchange's token replaces the old one as soon as the
	// request is sent, so a crash while the response is pending can recover.
	inFlight := transport.GetSessionRecoveryToken()
	assert.NotNil(t, inFlight)
	assert.NotEqual(t, initialToken.RequestEnc, inFlight.RequestEnc, "the in-flight token belongs to the new request")
	close(releaseBlocked)
	assert.NoError(t, <-blockedResult)
	assert.Nil(t, transport.GetSessionRecoveryToken(), "the blocked exchange was read and closed: consumed (SPEC 6.3)")
}

func TestTransportPublishesRecoveryTokenBeforeSending(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	cfg, err := serverIdentity.MarshalConfig()
	assert.NoError(t, err)

	var transport *Transport
	var seenEnc, published string
	stub := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		seenEnc = req.Header.Get(protocol.EncapsulatedKeyHeader)
		if tok := transport.GetSessionRecoveryToken(); tok != nil {
			published = hex.EncodeToString(tok.RequestEnc)
		}
		return nil, errors.New("connection refused")
	})
	transport, err = NewTransportWithConfig("http://configured.example", cfg,
		WithHTTPClient(&http.Client{Transport: stub}))
	assert.NoError(t, err)

	req, _ := http.NewRequest("POST", "http://configured.example/x", strings.NewReader("hello"))
	_, err = transport.RoundTrip(req)
	assert.Error(t, err)
	assert.NotEmpty(t, seenEnc)
	assert.Equal(t, seenEnc, published, "token is readable inside the send, and matches the request")
	assert.Nil(t, transport.GetSessionRecoveryToken(), "a transport failure consumes it")
}

// twoFrameHandler answers in two frames, so that corrupting the last byte of
// the body breaks the second frame and leaves the first one authentic.
func twoFrameHandler(w http.ResponseWriter, r *http.Request) {
	_, _ = io.ReadAll(r.Body)
	_, _ = w.Write([]byte("encrypted "))
	_, _ = w.Write([]byte("response"))
}

func TestTransportClearsRecoveryTokenAfterStreamFailure(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	server := httptest.NewServer(serverIdentity.Middleware()(http.HandlerFunc(twoFrameHandler)))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)
	transport, err := NewTransportWithIdentity(pubIdentity, WithHTTPClient(&http.Client{
		Transport: corruptingRoundTripper{inner: http.DefaultTransport},
	}))
	assert.NoError(t, err)

	req, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("request"))
	assert.NoError(t, err)
	resp, err := transport.RoundTrip(req)
	assert.NoError(t, err)
	assert.NotNil(t, transport.GetSessionRecoveryToken())

	_, err = io.ReadAll(resp.Body)
	assert.ErrorContains(t, err, "failed to decrypt chunk")
	assert.Nil(t, transport.GetSessionRecoveryToken())
}

// A first frame that fails to open fails the round trip itself: the response
// never reaches the caller, and the token is consumed.
func TestTransportFailsTheRoundTripWhenTheFirstFrameFails(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	server := httptest.NewServer(serverIdentity.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte("encrypted response"))
	})))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)
	transport, err := NewTransportWithIdentity(pubIdentity, WithHTTPClient(&http.Client{
		Transport: corruptingRoundTripper{inner: http.DefaultTransport},
	}))
	assert.NoError(t, err)

	req, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("request"))
	assert.NoError(t, err)
	resp, err := transport.RoundTrip(req)
	assert.Nil(t, resp)
	assert.Equal(t, protocol.AEADDecryptFailed, protocol.CodeOf(err))
	assert.Nil(t, transport.GetSessionRecoveryToken())
}

func TestOlderStreamFailurePreservesNewerRecoveryToken(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	server := httptest.NewServer(serverIdentity.Middleware()(http.HandlerFunc(twoFrameHandler)))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)
	corruptingTransport := &firstResponseCorruptingRoundTripper{inner: http.DefaultTransport}
	transport, err := NewTransportWithIdentity(pubIdentity, WithHTTPClient(&http.Client{
		Transport: corruptingTransport,
	}))
	assert.NoError(t, err)

	firstReq, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("first"))
	assert.NoError(t, err)
	firstResp, err := transport.RoundTrip(firstReq)
	assert.NoError(t, err)
	defer firstResp.Body.Close()

	secondReq, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("second"))
	assert.NoError(t, err)
	secondResp, err := transport.RoundTrip(secondReq)
	assert.NoError(t, err)
	defer secondResp.Body.Close()
	newerToken := append([]byte(nil), transport.GetSessionRecoveryToken().RequestEnc...)

	_, err = io.ReadAll(firstResp.Body)
	assert.ErrorContains(t, err, "failed to decrypt chunk")
	assert.Equal(t, newerToken, transport.GetSessionRecoveryToken().RequestEnc)
}

func TestOlderStreamCompletionPreservesNewerRecoveryToken(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	server := httptest.NewServer(serverIdentity.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte("encrypted response"))
	})))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)
	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)

	firstReq, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("first"))
	assert.NoError(t, err)
	firstResp, err := transport.RoundTrip(firstReq)
	assert.NoError(t, err)
	defer firstResp.Body.Close()

	secondReq, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("second"))
	assert.NoError(t, err)
	secondResp, err := transport.RoundTrip(secondReq)
	assert.NoError(t, err)
	defer secondResp.Body.Close()
	newerToken := append([]byte(nil), transport.GetSessionRecoveryToken().RequestEnc...)

	_, err = io.ReadAll(firstResp.Body)
	assert.NoError(t, err)
	assert.Equal(t, newerToken, transport.GetSessionRecoveryToken().RequestEnc)
}

func TestTransportBoundsProblemDetailsParsing(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	body := `{"type":"` + protocol.KeyConfigProblemType + `","title":"` +
		strings.Repeat("x", maxProblemDetailsBytes) + `"}`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", protocol.ProblemJSONMediaType)
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)
	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)

	req, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("request"))
	assert.NoError(t, err)
	resp, err := transport.RoundTrip(req)
	assert.NoError(t, err)
	defer resp.Body.Close()

	got, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, body, string(got))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// refusingH2CServer speaks just enough prior-knowledge HTTP/2 to refuse the
// first stream it sees, as a TLS-terminating gateway may, and reset every later
// one. It returns the request body received on each stream.
func refusingH2CServer(t *testing.T) (string, func() [][]byte) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	assert.NoError(t, err)
	t.Cleanup(func() { ln.Close() })

	var mu sync.Mutex
	var bodies [][]byte
	refused := false

	serve := func(c net.Conn) {
		defer c.Close()
		writeFrame := func(typ, flags byte, stream uint32, payload []byte) {
			hdr := []byte{byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)), typ, flags, 0, 0, 0, 0}
			binary.BigEndian.PutUint32(hdr[5:], stream)
			_, _ = c.Write(append(hdr, payload...))
		}
		if _, err := io.ReadFull(c, make([]byte, len("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))); err != nil {
			return
		}
		writeFrame(0x4, 0, 0, nil) // SETTINGS
		streams := map[uint32][]byte{}
		hdr := make([]byte, 9)
		for {
			if _, err := io.ReadFull(c, hdr); err != nil {
				return
			}
			payload := make([]byte, int(hdr[0])<<16|int(hdr[1])<<8|int(hdr[2]))
			if _, err := io.ReadFull(c, payload); err != nil {
				return
			}
			typ, flags, stream := hdr[3], hdr[4], binary.BigEndian.Uint32(hdr[5:])&0x7fffffff
			switch {
			case typ == 0x4 && flags&0x1 == 0:
				writeFrame(0x4, 0x1, 0, nil) // SETTINGS ACK
			case typ == 0x0:
				streams[stream] = append(streams[stream], payload...)
				if flags&0x1 == 0 {
					continue
				}
				mu.Lock()
				bodies = append(bodies, streams[stream])
				code := uint32(0x2) // INTERNAL_ERROR, not retryable
				if !refused {
					refused, code = true, 0x7 // REFUSED_STREAM
				}
				mu.Unlock()
				writeFrame(0x3, 0, stream, binary.BigEndian.AppendUint32(nil, code))
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			go serve(c)
		}
	}()

	return "http://" + ln.Addr().String(), func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return bodies
	}
}

func TestTransportDoesNotReplayPlaintextOnRefusedStream(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)

	serverURL, bodies := refusingH2CServer(t)

	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	h2c := &http.Transport{Protocols: &protocols}
	defer h2c.CloseIdleConnections()
	transport, err := NewTransportWithIdentity(pubIdentity, WithHTTPClient(&http.Client{Transport: h2c}))
	assert.NoError(t, err)

	const secret = "plaintext that only the enclave may read"
	// bytes.Reader makes http.NewRequest set GetBody, as most SDKs do.
	req, err := http.NewRequest("POST", serverURL+"/secure", bytes.NewReader([]byte(secret)))
	assert.NoError(t, err)
	assert.NotNil(t, req.GetBody)

	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err == nil {
		resp.Body.Close()
	}
	assert.Error(t, err)

	got := bodies()
	assert.NotEmpty(t, got, "server must have received the encrypted request")
	for i, body := range got {
		assert.NotContains(t, string(body), secret, "stream %d carried the plaintext body", i)
	}
}

// pausingReader yields its parts one per read, with a read of no bytes and no
// error before each, as io.Reader permits.
type pausingReader struct {
	parts  []string
	paused bool
}

func (r *pausingReader) Read(p []byte) (int, error) {
	if len(r.parts) == 0 {
		return 0, io.EOF
	}
	if !r.paused {
		r.paused = true
		return 0, nil
	}
	r.paused = false
	n := copy(p, r.parts[0])
	r.parts = r.parts[1:]
	return n, nil
}

func TestTransportSendsTheWholeBodyAcrossEmptyReads(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	server := httptest.NewServer(serverIdentity.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write(body)
	})))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)
	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)

	req, err := http.NewRequest("POST", server.URL, &pausingReader{parts: []string{"first part, ", "second part"}})
	assert.NoError(t, err)
	resp, err := transport.RoundTrip(req)
	if !assert.NoError(t, err) {
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, "first part, second part", string(body))
}

func TestInformationalResponseKeepsTheFinalStatus(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	server := httptest.NewServer(serverIdentity.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("forbidden"))
	})))
	defer server.Close()

	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)
	transport, err := NewTransportWithIdentity(pubIdentity)
	assert.NoError(t, err)

	req, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("secret"))
	assert.NoError(t, err)
	resp, err := transport.RoundTrip(req)
	if !assert.NoError(t, err) {
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, "forbidden", string(body))
}

// A response that claims success must carry at least one frame the client
// can authenticate; without one, nothing shows the server produced it.
func TestTransportRequiresAnAuthenticatedFrameOnSuccess(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	assert.NoError(t, err)
	pubIdentity, err := identity.FromPublicKeyHex(serverIdentity.MarshalPublicKeyHex())
	assert.NoError(t, err)
	madeUpNonce := strings.Repeat("ab", 32)

	post := func(t *testing.T, handler http.Handler) (*http.Response, error) {
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		transport, err := NewTransportWithIdentity(pubIdentity)
		assert.NoError(t, err)
		req, err := http.NewRequest("POST", server.URL, bytes.NewBufferString("secret"))
		assert.NoError(t, err)
		return transport.RoundTrip(req)
	}

	t.Run("an empty success with a made-up nonce is refused", func(t *testing.T) {
		resp, err := post(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(protocol.ResponseNonceHeader, madeUpNonce)
			w.WriteHeader(http.StatusOK)
		}))
		assert.Nil(t, resp)
		assert.Equal(t, protocol.FramingTruncated, protocol.CodeOf(err))
	})

	t.Run("a success with a made-up nonce and a garbage frame is refused", func(t *testing.T) {
		resp, err := post(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(protocol.ResponseNonceHeader, madeUpNonce)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte{0, 0, 0, 20})
			_, _ = w.Write(bytes.Repeat([]byte{0x42}, 20))
		}))
		assert.Nil(t, resp)
		assert.Equal(t, protocol.AEADDecryptFailed, protocol.CodeOf(err))
	})

	t.Run("a status that cannot carry a frame is refused", func(t *testing.T) {
		for _, status := range []int{http.StatusNoContent, http.StatusResetContent} {
			resp, err := post(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(protocol.ResponseNonceHeader, madeUpNonce)
				w.WriteHeader(status)
			}))
			assert.Nil(t, resp)
			assert.Equal(t, protocol.FramingTruncated, protocol.CodeOf(err))
		}
	})

	t.Run("a handler that writes nothing still answers with a frame", func(t *testing.T) {
		for _, handler := range []http.HandlerFunc{
			func(w http.ResponseWriter, r *http.Request) { _, _ = io.ReadAll(r.Body) },
			func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusAccepted) },
		} {
			resp, err := post(t, serverIdentity.Middleware()(handler))
			if !assert.NoError(t, err) {
				continue
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			assert.NoError(t, err)
			assert.Empty(t, body)
		}
	})

	t.Run("the server answers 200 where a handler chose 204 or 205", func(t *testing.T) {
		for _, status := range []int{http.StatusNoContent, http.StatusResetContent} {
			resp, err := post(t, serverIdentity.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			})))
			if !assert.NoError(t, err) {
				continue
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			assert.NoError(t, err)
			assert.Empty(t, body)
			assert.Equal(t, http.StatusOK, resp.StatusCode)
		}
	})

	t.Run("an authenticated error may still be empty", func(t *testing.T) {
		resp, err := post(t, serverIdentity.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		})))
		assert.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		assert.NoError(t, err)
		assert.Empty(t, body)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})
}
