package native

import (
	"cmp"
	"errors"
	"io"
	"net/http"

	core "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/EHBP"
	ev "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/EHBPEvents"
	_dafny "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/dafny"
	"github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
)

// pump: docs/ports.md section 2. Perform (ehbp_events.dfy) dispatches one
// action to Crypto, Http or Session; run is the loop.

// run feeds events to Step until a terminal action. A Send with a body hands
// the rest of its action list, the upload, to a second lane (a goroutine) so
// the transaction can block for the response head; this lane stops there.
func (x *Http) run(acts []ev.Action) {
	var events []ev.Event
	for {
		for i, a := range acts {
			switch {
			case a.Is_Passthrough():
				x.Passthrough, x.Prefix = true, Bytes(a.Dtor_prefix())
				return
			case a.Is_Done():
				x.Done, x.Headers = true, HeaderPairs(a.Dtor_headers())
				return
			case a.Is_Finished():
				x.Finished = true
				return
			case a.Is_Discovered():
				x.PublicKey = Bytes(a.Dtor_publicKey())
				return
			case a.Is_Fail():
				x.Failure = Error(a.Dtor_code(), String(a.Dtor_message()), cmp.Or(x.sendErr, x.respErr, x.bodyErr))
				return
			case a.Is_Send() && a.Dtor_hasBody():
				x.handed = true
				go x.run(acts[i+1:])
			}
			r := ev.Companion_Default___.Perform(Crypto{}, x, x.session, a)
			if r.Is_Stop() {
				return
			}
			if r.Is_Got() {
				events = append(events, r.Dtor_e())
			}
			if a.Is_Send() && a.Dtor_hasBody() {
				break
			}
		}
		if len(events) == 0 {
			return
		}
		acts, events = x.step(events[len(events)-1]), events[:len(events)-1]
	}
}

func (x *Http) step(e ev.Event) []ev.Action {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.load(ev.Companion_Default___.Step(x.state, e))
}

// load takes a (State, seq<Action>) pair the core returned.
func (x *Http) load(t _dafny.Tuple) []ev.Action {
	x.state = (*t.IndexInt(0)).(ev.State)
	acts := (*t.IndexInt(1)).(_dafny.Sequence)
	out := make([]ev.Action, 0, acts.Cardinality())
	for i := uint32(0); i < acts.Cardinality(); i++ {
		out = append(out, acts.Select(i).(ev.Action))
	}
	return out
}

// Feed runs the pump on one caller event: Start, DiscoverStart, CallerRead or CallerClose.
func (x *Http) Feed(e ev.Event) {
	x.run(x.step(e))
	if !x.handed {
		x.close(requestBody) // the core never asked for it
	}
}

// Resume runs the pump from a pair the core computed: DeriveStart, DecryptStart.
func (x *Http) Resume(t _dafny.Tuple) { x.run(x.load(t)) }

// State is the core's state, for KeysOf once the pump emitted Done.
func (x *Http) State() ev.State { return x.state }

// BodyReader is the decrypted body after Done: each Read drives the core with
// CallerRead until it emits plaintext, finishes or fails; Close releases it.
type BodyReader struct {
	X       *Http
	pending []byte // Plain not yet handed to Read
}

func (b *BodyReader) Read(p []byte) (int, error) {
	for len(b.pending) == 0 {
		if b.X.Failure != nil || b.X.Finished {
			return 0, cmp.Or(b.X.Failure, io.EOF)
		}
		b.X.Feed(ev.Companion_Event_.Create_CallerRead_())
		b.pending, b.X.Plain = b.X.Plain, nil
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	return n, nil
}

func (b *BodyReader) Close() error {
	b.X.Feed(ev.Companion_Event_.Create_CallerClose_())
	return nil
}

// conversions: the runtime boundary only.

func Seq(b []byte) _dafny.Sequence    { return _dafny.SeqOfBytes(b) }
func Bytes(s _dafny.Sequence) []byte  { return appendBytes(make([]byte, 0, s.Cardinality()), s) }
func Str(s string) _dafny.Sequence    { return _dafny.UnicodeSeqOfUtf8Bytes(s) }
func String(s _dafny.Sequence) string { return s.VerbatimString(false) }

// appendBytes copies a sequence leaf by leaf: the runtime's ToByteArray would
// first flatten a lazy concatenation of a boxed leaf (a frame header) and a
// byte-backed one (ciphertext) into a boxed []interface{} Vector, 16 bytes
// per byte. A byte-backed leaf (patch-runtime.py) is one append.
func appendBytes(out []byte, s _dafny.Sequence) []byte {
	switch v := s.(type) {
	case *_dafny.LazySequence:
		return appendBytes(out, v.Box().Get().(_dafny.Sequence))
	case *_dafny.ConcatSequence:
		return appendBytes(appendBytes(out, v.Left()), v.Right())
	}
	arr := s.ToArray()
	if b, ok := arr.(_dafny.GoByteArray); ok {
		return append(out, b.Bytes()...)
	}
	for i, n := uint32(0), arr.Length(); i < n; i++ {
		out = append(out, arr.Select(i).(byte))
	}
	return out
}

// HeaderSeq converts headers to the core's seq<(string, string)>, one entry
// per value.
func HeaderSeq(h http.Header) _dafny.Sequence {
	var pairs []interface{}
	for name, values := range h {
		for _, v := range values {
			pairs = append(pairs, _dafny.TupleOf(Str(name), Str(v)))
		}
	}
	return _dafny.SeqOf(pairs...)
}

// HeaderPairs converts the core's header list to a native Header, one Add per entry.
func HeaderPairs(s _dafny.Sequence) http.Header {
	out := make(http.Header)
	for i := uint32(0); i < s.Cardinality(); i++ {
		t := s.Select(i).(_dafny.Tuple)
		out.Add(String((*t.IndexInt(0)).(_dafny.Sequence)), String((*t.IndexInt(1)).(_dafny.Sequence)))
	}
	return out
}

// mapping: from the core's CodeString; no table of strings.

// Code maps a core code to the canonical protocol code; Transport has none.
func Code(c core.Code) protocol.Code {
	return protocol.Code(String(core.Companion_Default___.CodeString(c)))
}

// Error turns a core failure into a Go error: a coded protocol error, or the
// native cause for a Transport failure.
func Error(c core.Code, message string, native error) error {
	switch code := Code(c); {
	case code != "" && native != nil:
		return protocol.Errorf(code, "%s: %w", message, native)
	case code != "":
		return protocol.Errorf(code, "%s", message)
	case native != nil:
		return native
	}
	return errors.New(message)
}

// Self-check: the core's primitive vectors through this port's Crypto.

func SelfCheck() []string {
	actions := ev.Companion_Default___.SelfCheckActions()
	var results []interface{}
	for i := uint32(0); i < actions.Cardinality(); i++ {
		results = append(results, ev.Companion_Default___.PerformCrypto(Crypto{}, actions.Select(i).(ev.Action)).Dtor_e())
	}
	failures := ev.Companion_Default___.SelfCheckJudge(_dafny.SeqOf(results...))
	var out []string
	for i := uint32(0); i < failures.Cardinality(); i++ {
		out = append(out, String(failures.Select(i).(_dafny.Sequence)))
	}
	return out
}
