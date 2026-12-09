# Encrypted HTTP Body Protocol (EHBP)

EHBP (Encrypted HTTP Body Protocol) encrypts the HTTP message body while leaving the rest of the message unmodified.
Proxies can inspect and route upon request metadata without seeing the body.

The protocol uses HPKE, with a Go reference implementation (server middleware and client transport), a JavaScript/TypeScript client, a Swift client, and a Kotlin client (JVM and Android).

- Protocol specification: [SPEC.md](SPEC.md)
- JavaScript client: [js/README.md](js/README.md)
- Swift client: [swift/](swift/)
- Kotlin client: [kotlin/README.md](kotlin/README.md)

## Motivation
EHBP makes it practical to add body encryption without needing to rethink existing HTTP stacks.
All HTTP metadata (method, URL, headers, query parameters) stays routable, only the message body is sealed.
This ensures that EHBP keeps streaming semantics intact and can be used as a drop-in replacement for HTTP.

## Requirements

- Go 1.26+

## Quickstart (Go)

1. Run the example server:

   ```sh
   go run ./cmd/example/server -l :8080 -i server_identity.json -v
   ```

   _The server writes `server_identity.json` on first run if it is absent._

2. Run the example client:

   ```sh
   go run ./cmd/example/client -s http://localhost:8080 -v
   ```

3. Use the curl-like fetcher (sends encrypted requests and decrypts responses):

   ```sh
   go run ./cmd/fetch -X POST -d 'hello' http://localhost:8080/secure
   ```

4. Enable server plaintext fallback (for testing):

   ```sh
   go run ./cmd/example/server -p -v
   ```


## Go Usage

### Server middleware

```go
package main

import (
  "log"
  "net/http"

  "github.com/tinfoilsh/encrypted-http-body-protocol/identity"
  "github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
)

func main() {
  id, err := identity.FromFile("server_identity.json")
  if err != nil {
    log.Fatalf("server exited: %v", err)
  }

  mux := http.NewServeMux()
  mux.HandleFunc(protocol.KeysPath, id.ConfigHandler)
  mux.Handle("/secure", id.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    w.Write([]byte("ok"))
  })))

  if err := http.ListenAndServe(":8080", mux); err != nil {
    log.Fatalf("server exited: %v", err)
  }
}
```

### Client transport

```go
package main

import (
  "bytes"
  "log"
  "net/http"

  "github.com/tinfoilsh/encrypted-http-body-protocol/client"
)

func main() {
  tr, err := client.NewTransport("http://localhost:8080")
  if err != nil {
    log.Fatalf("client exited: %v", err)
  }

  httpClient := &http.Client{Transport: tr}
  resp, err := httpClient.Post("http://localhost:8080/secure", "text/plain", bytes.NewBufferString("hi"))
  if err != nil {
    log.Fatalf("client exited: %v", err)
  }
  defer resp.Body.Close()
}
```

For an encrypted response, `RoundTrip` (and so `http.Client.Do`) returns only
after the first chunk of the body has authenticated, so a 1xx or 2xx response
that carries no authenticated body never reaches the caller. If that chunk
fails to decrypt, or a 1xx or 2xx response ends before any chunk, the call
returns an error. A 4xx or 5xx response may carry an empty body, and one without
`Ehbp-Response-Nonce` is passed through unauthenticated (SPEC 5.3); a 3xx is
refused. A failure in a later chunk is returned when the response body is read.
The status and headers are still not authenticated; see
[SPEC.md, Section 7.5](SPEC.md#75-limitations).

## Limitations

EHBP keeps a message body confidential from intermediaries and authenticates a response body as the server's answer. It does not protect the method, URL, headers or status, does not detect truncation at a chunk boundary or a request delivered twice, hides no message sizes, and has no forward secrecy. See [SPEC.md, Section 7.5](SPEC.md#75-limitations) before relying on it for more than that.

## Reporting Vulnerabilities

See [SECURITY.md](SECURITY.md).
