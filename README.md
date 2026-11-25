# Encrypted HTTP Body Protocol (EHBP)

EHBP encrypts the HTTP message body and leaves the rest of the message unmodified, so proxies can inspect and route on request metadata without seeing the body. Start with [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md): it reads the repository top to bottom, from the protocol ([SPEC.md](SPEC.md)) through the verified Dafny core and its proofs to the six ports and how they are checked. The same material as a static site, browsable by component with every rule's spec → code → lemma → residual path: published at `https://<owner>.github.io/<repo>/` by `.github/workflows/pages.yml`, or locally with `python3 docs/site/build.py --serve`.

One verified core (`dafny/`, [docs/core.md](docs/core.md)) drives every implementation: a Go reference (server middleware and client transport) and JavaScript/TypeScript, Python, Rust, Swift and Kotlin (JVM and Android) clients ([docs/ports.md](docs/ports.md)). Translated code lives under `generated/` ([docs/generated.md](docs/generated.md)); one fixture set runs on every client ([docs/conformance.md](docs/conformance.md)).

## Install

| Language | Install | Notes |
| --- | --- | --- |
| Go | `go get github.com/tinfoilsh/encrypted-http-body-protocol` | packages `client`, `identity`, `protocol`; Go 1.26+ |
| JavaScript | `npm install ehbp` | [js/README.md](js/README.md) |
| Python | `pip install tinfoil-ehbp` | package `ehbp`; [python/](python/) |
| Rust | `cargo add tinfoil-ehbp` | [rust/](rust/) |
| Swift | add this repository as a package dependency, product `EHBP` | [swift/](swift/); the core is an xcframework built by `swift/build-core.sh` ([docs/swift-ffi.md](docs/swift-ffi.md)) |
| Kotlin | `implementation("com.github.tinfoilsh:encrypted-http-body-protocol:v<version>")` via JitPack | [kotlin/README.md](kotlin/README.md) |

## Quickstart (Go)

```sh
go run ./cmd/example/server -l :8080 -i server_identity.json -v   # writes server_identity.json on first run
go run ./cmd/example/client -s http://localhost:8080 -v
go run ./cmd/fetch -X POST -d 'hello' http://localhost:8080/secure   # curl-like: encrypts the request, decrypts the response
```

Server middleware and client transport:

```go
id, err := identity.FromFile("server_identity.json")
mux.HandleFunc(protocol.KeysPath, id.ConfigHandler)
mux.Handle("/secure", id.Middleware()(handler))

tr, err := client.New("http://localhost:8080", client.Discovered())
resp, err := (&http.Client{Transport: tr}).Post("http://localhost:8080/secure", "text/plain", body)
```

## Limitations

EHBP keeps a message body confidential from intermediaries and authenticates a response body as the server's answer. It does not protect the method, URL, headers or status, does not detect truncation at a chunk boundary or a request delivered twice, hides no message sizes, and has no forward secrecy. See [SPEC.md, Section 7.5](SPEC.md#75-limitations) before relying on it for more than that.

## Reporting vulnerabilities

See [SECURITY.md](SECURITY.md).
