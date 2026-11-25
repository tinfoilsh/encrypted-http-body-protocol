package native

import (
	"sync"

	core "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/EHBP"
	ev "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/EHBPEvents"
	_dafny "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/dafny"
)

// session: a mutex around one SessionStore value; every rule is SessionApply.

// Session is the core's Session trait; the methods take what the core hands them.
type Session struct {
	mu    sync.Mutex
	once  sync.Once // NewSession on first use
	store ev.SessionStore
}

func (s *Session) apply(a ev.SessionAction) ev.SessionStore {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.once.Do(func() { s.store = ev.Companion_Default___.NewSession() })
	s.store = ev.Companion_Default___.SessionApply(s.store, a)
	return s.store
}

func (s *Session) String() string { return "Session" }

func (s *Session) BeginSession() uint64 {
	return s.apply(ev.Companion_SessionAction_.Create_Begin_()).Dtor_generation()
}

func (s *Session) PublishToken(generation uint64, exportedSecret, requestEnc _dafny.Sequence) {
	s.apply(ev.Companion_SessionAction_.Create_Publish_(generation, core.Companion_Token_.Create_Token_(exportedSecret, requestEnc)))
}

func (s *Session) ClearToken(generation uint64) {
	s.apply(ev.Companion_SessionAction_.Create_Clear_(generation))
}

// Token returns the stored token, or nil.
func (s *Session) Token() *core.Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.once.Do(func() { s.store = ev.Companion_Default___.NewSession() })
	if !s.store.Dtor_token().Is_Some() {
		return nil
	}
	tok := s.store.Dtor_token().Dtor_value().(core.Token)
	return &tok
}
