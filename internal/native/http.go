package native

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	neturl "net/url"
	"sync"

	ev "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/EHBPEvents"
	_dafny "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/dafny"
)

// http: the only block holding native state; one Http per request or discovery.

type Http struct {
	mu                        sync.Mutex
	state                     ev.State
	session                   *Session
	do                        func(*http.Request) (*http.Response, error)
	tmpl                      *http.Request
	body                      io.ReadCloser  // the caller's request body, nil when absent
	pr                        *io.PipeReader // the encrypted upload, fed by Write
	pw                        *io.PipeWriter
	wbuf                      *bufio.Writer // frames are batched; a pipe write is a goroutine hand-off
	handed                    bool          // the upload lane owns body
	respBody                  io.ReadCloser // the native response body
	sendErr, respErr, bodyErr error         // native causes behind a Transport failure

	// The outcome, written by the terminal actions and read by the shim.
	Response                    *http.Response // the native response, every field the stack set
	Failure                     error
	Passthrough, Done, Finished bool
	Prefix, PublicKey, Plain    []byte // Plain: EmitPlaintext since the last Read
	Headers                     http.Header
}

// NewHttp binds a core state to the native pieces: send performs one HTTP transaction from template; body is the caller's body or nil.
func NewHttp(state ev.State, session *Session, send func(*http.Request) (*http.Response, error), template *http.Request, body io.ReadCloser) *Http {
	x := &Http{state: state, session: session, do: send, tmpl: template, body: body}
	if body != nil {
		x.pr, x.pw = io.Pipe()
		x.wbuf = bufio.NewWriterSize(x.pw, 256<<10)
	}
	return x
}

// ResponseHttp starts at a response head (DecryptStart, DeriveStart); body may be nil.
func ResponseHttp(body io.ReadCloser) *Http { return &Http{respBody: body} }

// http: the four performers over net/http (send, write, read, close), written by hand.

// send performs the transaction and reports its head; with a body it blocks
// while the upload lane feeds the pipe. A redirect is seen and never followed.
func (x *Http) send(verb, url string, headers http.Header, hasBody bool) (bool, int, http.Header) {
	req := x.tmpl.Clone(x.tmpl.Context())
	target, err := neturl.Parse(url)
	if err != nil {
		x.sendErr = err
		return false, 0, nil
	}
	req.Method, req.URL, req.Host, req.Header = verb, target, "", headers
	req.Body, req.ContentLength, req.GetBody = http.NoBody, 0, nil
	if hasBody {
		req.Body, req.ContentLength = x.pr, -1
	}
	resp, err := x.do(req)
	if err != nil {
		x.sendErr = err
		if hasBody {
			_ = x.pr.Close() // the transport gave up; unblock the upload lane
		}
		return false, 0, nil
	}
	x.Response, x.respBody = resp, resp.Body
	return true, resp.StatusCode, resp.Header
}

// write feeds one encrypted chunk and, by end, ends the upload: Last closes
// the pipe, Aborted fails it with the code; false once the transport is gone.
func (x *Http) write(data []byte, end ev.BodyEnd) bool {
	if _, err := x.wbuf.Write(data); err != nil {
		x.close(requestBody)
		return false
	}
	if end.Is_More() {
		return true
	}
	var reason error // CloseWithError(nil) is Close
	if end.Is_Aborted() {
		reason = Error(end.Dtor_code(), "request body failed", x.bodyErr)
	} else if err := x.wbuf.Flush(); err != nil {
		reason = err
	}
	_ = x.pw.CloseWithError(reason)
	x.close(requestBody)
	return true
}

// read reads once from the caller's body or the native response: the chunk, eof, ok; a failure is kept as the cause.
func (x *Http) read(stream ev.Stream) ([]byte, bool, bool) {
	if stream.Is_RequestBody() {
		// Nothing sealed is held while the lane waits for the caller.
		if x.wbuf != nil && x.wbuf.Buffered() > 0 {
			if err := x.wbuf.Flush(); err != nil {
				x.bodyErr = err
				return nil, false, false
			}
		}
		return readChunk(x.body, &x.bodyErr)
	}
	return readChunk(x.respBody, &x.respErr)
}

// close releases the native stream, if it exists.
func (x *Http) close(stream ev.Stream) {
	r := x.body // set once; respBody is written by Send on the other lane
	if stream.Is_ResponseBody() {
		r = x.respBody
	}
	if r != nil {
		_ = r.Close()
	}
}

func readChunk(r io.Reader, cause *error) ([]byte, bool, bool) {
	buf := make([]byte, 128<<10)
	n, err := r.Read(buf)
	if errors.Is(err, io.EOF) {
		return buf[:n], true, true
	}
	*cause = err
	return buf[:n], false, err == nil
}

var requestBody = ev.Companion_Stream_.Create_RequestBody_()

// Http is the core's Http trait: each method converts at the runtime
// boundary and calls one binding.
func (x *Http) String() string { return "Http" }
func (x *Http) Send(verb, url, headers _dafny.Sequence, hasBody bool) (bool, _dafny.Int, _dafny.Sequence, bool) {
	ok, status, head := x.send(String(verb), String(url), HeaderPairs(headers), hasBody)
	return ok, _dafny.IntOfInt(status), HeaderSeq(head), false
}
func (x *Http) Write(data _dafny.Sequence, end ev.BodyEnd) bool { return x.write(Bytes(data), end) }
func (x *Http) Read(stream ev.Stream) (bool, _dafny.Sequence, bool) {
	data, eof, ok := x.read(stream)
	return ok, Seq(data), eof
}
func (x *Http) Close(stream ev.Stream)             { x.close(stream) }
func (x *Http) EmitPlaintext(data _dafny.Sequence) { x.Plain = append(x.Plain, Bytes(data)...) }
