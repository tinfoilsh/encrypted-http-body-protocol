// Package EHBPEvents
// Dafny module EHBPEvents compiled into Go

package EHBPEvents

import (
	os "os"

	m_EHBP "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/EHBP"
	m_Kit_Bytes "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Kit_Bytes"
	m_Kit_Hex "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Kit_Hex"
	m_Kit_Hkdf "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Kit_Hkdf"
	m_Kit_Json "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Kit_Json"
	m_Kit_Utf8 "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Kit_Utf8"
	m_Std_BoundedInts "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Std_BoundedInts"
	m_Std_Collections_Seq "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Std_Collections_Seq"
	m_Std_Math "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Std_Math"
	m_Std_Wrappers "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Std_Wrappers"
	m__System "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/System_"
	_dafny "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/dafny"
)

var _ = os.Args
var _ _dafny.Dummy__
var _ m__System.Dummy__
var _ m_Std_Math.Dummy__
var _ m_Std_BoundedInts.Dummy__
var _ m_Std_Wrappers.Dummy__
var _ m_Std_Collections_Seq.Dummy__
var _ m_Kit_Hkdf.Dummy__
var _ m_Kit_Hex.Dummy__
var _ m_Kit_Json.Dummy__
var _ m_Kit_Utf8.Dummy__
var _ m_Kit_Bytes.Dummy__
var _ m_EHBP.Dummy__

type Dummy__ struct{}

// Definition of class Default__
type Default__ struct {
	dummy byte
}

func New_Default___() *Default__ {
	_this := Default__{}

	return &_this
}

type CompanionStruct_Default___ struct {
}

var Companion_Default___ = CompanionStruct_Default___{}

func (_this *Default__) Equals(other *Default__) bool {
	return _this == other
}

func (_this *Default__) EqualsGeneric(x interface{}) bool {
	other, ok := x.(*Default__)
	return ok && _this.Equals(other)
}

func (*Default__) String() string {
	return "EHBPEvents.Default__"
}
func (_this *Default__) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = &Default__{}

func (_static *CompanionStruct_Default___) EndsExchange(a Action) bool {
	return (((((a).Is_Fail()) || ((a).Is_Finished())) || ((a).Is_Passthrough())) || ((a).Is_Discovered())) || ((a).Is_Close())
}
func (_static *CompanionStruct_Default___) Ends(acts _dafny.Sequence) bool {
	return _dafny.Quantifier(_dafny.IntegerRange(_dafny.Zero, _dafny.IntOfUint32((acts).Cardinality())), false, func(_exists_var_0 _dafny.Int) bool {
		var _0_i _dafny.Int
		_0_i = interface{}(_exists_var_0).(_dafny.Int)
		return (((_0_i).Sign() != -1) && ((_0_i).Cmp(_dafny.IntOfUint32((acts).Cardinality())) < 0)) && (Companion_Default___.EndsExchange((acts).Select((_0_i).Uint32()).(Action)))
	})
}
func (_static *CompanionStruct_Default___) NoClear(acts _dafny.Sequence) bool {
	return _dafny.Quantifier(_dafny.IntegerRange(_dafny.Zero, _dafny.IntOfUint32((acts).Cardinality())), true, func(_forall_var_0 _dafny.Int) bool {
		var _0_i _dafny.Int
		_0_i = interface{}(_forall_var_0).(_dafny.Int)
		return !(((_0_i).Sign() != -1) && ((_0_i).Cmp(_dafny.IntOfUint32((acts).Cardinality())) < 0)) || (!(((acts).Select((_0_i).Uint32()).(Action)).Is_ClearToken()))
	})
}
func (_static *CompanionStruct_Default___) ClearsOnce(acts _dafny.Sequence, g uint64) bool {
	return _dafny.Quantifier(_dafny.IntegerRange(_dafny.Zero, _dafny.IntOfUint32((acts).Cardinality())), false, func(_exists_var_0 _dafny.Int) bool {
		var _0_i _dafny.Int
		_0_i = interface{}(_exists_var_0).(_dafny.Int)
		return ((((_0_i).Sign() != -1) && ((_0_i).Cmp(_dafny.IntOfUint32((acts).Cardinality())) < 0)) && (((acts).Select((_0_i).Uint32()).(Action)).Equals(Companion_Action_.Create_ClearToken_(g)))) && (_dafny.Quantifier(_dafny.IntegerRange(_dafny.Zero, _dafny.IntOfUint32((acts).Cardinality())), true, func(_forall_var_0 _dafny.Int) bool {
			var _1_j _dafny.Int
			_1_j = interface{}(_forall_var_0).(_dafny.Int)
			return !((((_1_j).Sign() != -1) && ((_1_j).Cmp(_dafny.IntOfUint32((acts).Cardinality())) < 0)) && ((_1_j).Cmp(_0_i) != 0)) || (!(((acts).Select((_1_j).Uint32()).(Action)).Is_ClearToken()))
		}))
	})
}
func (_static *CompanionStruct_Default___) NoEmit(acts _dafny.Sequence) bool {
	return _dafny.Quantifier(_dafny.IntegerRange(_dafny.Zero, _dafny.IntOfUint32((acts).Cardinality())), true, func(_forall_var_0 _dafny.Int) bool {
		var _0_i _dafny.Int
		_0_i = interface{}(_forall_var_0).(_dafny.Int)
		return !(((_0_i).Sign() != -1) && ((_0_i).Cmp(_dafny.IntOfUint32((acts).Cardinality())) < 0)) || (!(((acts).Select((_0_i).Uint32()).(Action)).Is_EmitPlaintext()))
	})
}
func (_static *CompanionStruct_Default___) KindOf(a Action) Kind {
	var _source0 Action = a
	_ = _source0
	{
		if _source0.Is_X25519() {
			return Companion_Kind_.Create_KCrypto_()
		}
	}
	{
		if _source0.Is_HmacSha256() {
			return Companion_Kind_.Create_KCrypto_()
		}
	}
	{
		if _source0.Is_AeadSeal() {
			return Companion_Kind_.Create_KCrypto_()
		}
	}
	{
		if _source0.Is_AeadOpen() {
			return Companion_Kind_.Create_KCrypto_()
		}
	}
	{
		if _source0.Is_RandomBytes() {
			return Companion_Kind_.Create_KCrypto_()
		}
	}
	{
		if _source0.Is_Send() {
			return Companion_Kind_.Create_KHttp_()
		}
	}
	{
		if _source0.Is_Write() {
			return Companion_Kind_.Create_KHttp_()
		}
	}
	{
		if _source0.Is_Read() {
			return Companion_Kind_.Create_KHttp_()
		}
	}
	{
		if _source0.Is_Close() {
			return Companion_Kind_.Create_KHttp_()
		}
	}
	{
		if _source0.Is_EmitPlaintext() {
			return Companion_Kind_.Create_KHttp_()
		}
	}
	{
		if _source0.Is_BeginSession() {
			return Companion_Kind_.Create_KSession_()
		}
	}
	{
		if _source0.Is_PublishToken() {
			return Companion_Kind_.Create_KSession_()
		}
	}
	{
		if _source0.Is_ClearToken() {
			return Companion_Kind_.Create_KSession_()
		}
	}
	{
		if _source0.Is_Passthrough() {
			return Companion_Kind_.Create_KTerminal_()
		}
	}
	{
		if _source0.Is_Done() {
			return Companion_Kind_.Create_KTerminal_()
		}
	}
	{
		if _source0.Is_Finished() {
			return Companion_Kind_.Create_KTerminal_()
		}
	}
	{
		if _source0.Is_Discovered() {
			return Companion_Kind_.Create_KTerminal_()
		}
	}
	{
		return Companion_Kind_.Create_KTerminal_()
	}
}
func (_static *CompanionStruct_Default___) PerformCrypto(c Crypto, a Action) Performed {
	var r Performed = Companion_Performed_.Default()
	_ = r
	var _source0 Action = a
	_ = _source0
	{
		{
			if _source0.Is_X25519() {
				var _0_scalar _dafny.Sequence = _source0.Get_().(Action_X25519).Scalar
				_ = _0_scalar
				var _1_point _dafny.Sequence = _source0.Get_().(Action_X25519).Point
				_ = _1_point
				var _2_shared _dafny.Sequence
				_ = _2_shared
				var _out0 _dafny.Sequence
				_ = _out0
				_out0 = (c).X25519(_0_scalar, _1_point)
				_2_shared = _out0
				r = Companion_Performed_.Create_Got_(Companion_Event_.Create_X25519Result_(_2_shared))
				return r
				goto Lmatch0
			}
		}
		{
			if _source0.Is_HmacSha256() {
				var _3_key _dafny.Sequence = _source0.Get_().(Action_HmacSha256).Key
				_ = _3_key
				var _4_data _dafny.Sequence = _source0.Get_().(Action_HmacSha256).Data
				_ = _4_data
				var _5_mac _dafny.Sequence
				_ = _5_mac
				var _out1 _dafny.Sequence
				_ = _out1
				_out1 = (c).HmacSha256(_3_key, _4_data)
				_5_mac = _out1
				r = Companion_Performed_.Create_Got_(Companion_Event_.Create_HmacResult_(_5_mac))
				return r
				goto Lmatch0
			}
		}
		{
			if _source0.Is_AeadSeal() {
				var _6_key _dafny.Sequence = _source0.Get_().(Action_AeadSeal).Key
				_ = _6_key
				var _7_nonce _dafny.Sequence = _source0.Get_().(Action_AeadSeal).Nonce
				_ = _7_nonce
				var _8_plaintext _dafny.Sequence = _source0.Get_().(Action_AeadSeal).Plaintext
				_ = _8_plaintext
				var _9_ciphertext _dafny.Sequence
				_ = _9_ciphertext
				var _out2 _dafny.Sequence
				_ = _out2
				_out2 = (c).AeadSeal(_6_key, _7_nonce, _8_plaintext)
				_9_ciphertext = _out2
				r = Companion_Performed_.Create_Got_(Companion_Event_.Create_AeadSealResult_(_9_ciphertext))
				return r
				goto Lmatch0
			}
		}
		{
			if _source0.Is_AeadOpen() {
				var _10_key _dafny.Sequence = _source0.Get_().(Action_AeadOpen).Key
				_ = _10_key
				var _11_nonce _dafny.Sequence = _source0.Get_().(Action_AeadOpen).Nonce
				_ = _11_nonce
				var _12_ciphertext _dafny.Sequence = _source0.Get_().(Action_AeadOpen).Ciphertext
				_ = _12_ciphertext
				var _13_ok bool
				_ = _13_ok
				var _14_plaintext _dafny.Sequence
				_ = _14_plaintext
				var _out3 bool
				_ = _out3
				var _out4 _dafny.Sequence
				_ = _out4
				_out3, _out4 = (c).AeadOpen(_10_key, _11_nonce, _12_ciphertext)
				_13_ok = _out3
				_14_plaintext = _out4
				r = Companion_Performed_.Create_Got_(Companion_Event_.Create_AeadOpenResult_(_13_ok, _14_plaintext))
				return r
				goto Lmatch0
			}
		}
		{
			var _15_length _dafny.Int = _source0.Get_().(Action_RandomBytes).Length
			_ = _15_length
			var _16_data _dafny.Sequence
			_ = _16_data
			var _out5 _dafny.Sequence
			_ = _out5
			_out5 = (c).RandomBytes(_15_length)
			_16_data = _out5
			r = Companion_Performed_.Create_Got_(Companion_Event_.Create_RandomResult_(_16_data))
			return r
		}
		goto Lmatch0
	}
Lmatch0:
	return r
}
func (_static *CompanionStruct_Default___) PerformHttp(h Http, a Action) Performed {
	var r Performed = Companion_Performed_.Default()
	_ = r
	var _source0 Action = a
	_ = _source0
	{
		{
			if _source0.Is_Send() {
				var _0_verb _dafny.Sequence = _source0.Get_().(Action_Send).Verb
				_ = _0_verb
				var _1_url _dafny.Sequence = _source0.Get_().(Action_Send).Url
				_ = _1_url
				var _2_headers _dafny.Sequence = _source0.Get_().(Action_Send).Headers
				_ = _2_headers
				var _3_hasBody bool = _source0.Get_().(Action_Send).HasBody
				_ = _3_hasBody
				var _4_ok bool
				_ = _4_ok
				var _5_status _dafny.Int
				_ = _5_status
				var _6_head _dafny.Sequence
				_ = _6_head
				var _7_redirected bool
				_ = _7_redirected
				var _out0 bool
				_ = _out0
				var _out1 _dafny.Int
				_ = _out1
				var _out2 _dafny.Sequence
				_ = _out2
				var _out3 bool
				_ = _out3
				_out0, _out1, _out2, _out3 = (h).Send(_0_verb, _1_url, _2_headers, _3_hasBody)
				_4_ok = _out0
				_5_status = _out1
				_6_head = _out2
				_7_redirected = _out3
				r = Companion_Performed_.Create_Got_((func() Event {
					if _4_ok {
						return Companion_Event_.Create_ResponseHead_(_5_status, _6_head, _7_redirected)
					}
					return Companion_Event_.Create_StreamFailed_(Companion_Stream_.Create_ResponseBody_())
				})())
				return r
				goto Lmatch0
			}
		}
		{
			if _source0.Is_Write() {
				var _8_data _dafny.Sequence = _source0.Get_().(Action_Write).Data
				_ = _8_data
				var _9_end BodyEnd = _source0.Get_().(Action_Write).End
				_ = _9_end
				var _10_ok bool
				_ = _10_ok
				var _out4 bool
				_ = _out4
				_out4 = (h).Write(_8_data, _9_end)
				_10_ok = _out4
				if _10_ok {
					r = Companion_Performed_.Create_Quiet_()
				} else {
					r = Companion_Performed_.Create_Stop_()
				}
				return r
				goto Lmatch0
			}
		}
		{
			if _source0.Is_Read() {
				var _11_stream Stream = _source0.Get_().(Action_Read).Stream
				_ = _11_stream
				var _12_ok bool
				_ = _12_ok
				var _13_data _dafny.Sequence
				_ = _13_data
				var _14_eof bool
				_ = _14_eof
				var _out5 bool
				_ = _out5
				var _out6 _dafny.Sequence
				_ = _out6
				var _out7 bool
				_ = _out7
				_out5, _out6, _out7 = (h).Read(_11_stream)
				_12_ok = _out5
				_13_data = _out6
				_14_eof = _out7
				r = Companion_Performed_.Create_Got_((func() Event {
					if _12_ok {
						return Companion_Event_.Create_Chunk_(_11_stream, _13_data, _14_eof)
					}
					return Companion_Event_.Create_StreamFailed_(_11_stream)
				})())
				return r
				goto Lmatch0
			}
		}
		{
			if _source0.Is_Close() {
				var _15_stream Stream = _source0.Get_().(Action_Close).Stream
				_ = _15_stream
				(h).Close(_15_stream)
				r = Companion_Performed_.Create_Quiet_()
				return r
				goto Lmatch0
			}
		}
		{
			var _16_data _dafny.Sequence = _source0.Get_().(Action_EmitPlaintext).Data
			_ = _16_data
			(h).EmitPlaintext(_16_data)
			r = Companion_Performed_.Create_Quiet_()
			return r
		}
		goto Lmatch0
	}
Lmatch0:
	return r
}
func (_static *CompanionStruct_Default___) PerformSession(s Session, a Action) Performed {
	var r Performed = Companion_Performed_.Default()
	_ = r
	var _source0 Action = a
	_ = _source0
	{
		{
			if _source0.Is_BeginSession() {
				var _0_generation uint64
				_ = _0_generation
				var _out0 uint64
				_ = _out0
				_out0 = (s).BeginSession()
				_0_generation = _out0
				r = Companion_Performed_.Create_Got_(Companion_Event_.Create_SessionBegun_(_0_generation))
				return r
				goto Lmatch0
			}
		}
		{
			if _source0.Is_PublishToken() {
				var _1_generation uint64 = _source0.Get_().(Action_PublishToken).Generation
				_ = _1_generation
				var _2_exportedSecret _dafny.Sequence = _source0.Get_().(Action_PublishToken).ExportedSecret
				_ = _2_exportedSecret
				var _3_requestEnc _dafny.Sequence = _source0.Get_().(Action_PublishToken).RequestEnc
				_ = _3_requestEnc
				(s).PublishToken(_1_generation, _2_exportedSecret, _3_requestEnc)
				r = Companion_Performed_.Create_Quiet_()
				return r
				goto Lmatch0
			}
		}
		{
			var _4_generation uint64 = _source0.Get_().(Action_ClearToken).Generation
			_ = _4_generation
			(s).ClearToken(_4_generation)
			r = Companion_Performed_.Create_Quiet_()
			return r
		}
		goto Lmatch0
	}
Lmatch0:
	return r
}
func (_static *CompanionStruct_Default___) Perform(c Crypto, h Http, s Session, a Action) Performed {
	var r Performed = Companion_Performed_.Default()
	_ = r
	var _source0 Kind = Companion_Default___.KindOf(a)
	_ = _source0
	{
		{
			if _source0.Is_KCrypto() {
				var _out0 Performed
				_ = _out0
				_out0 = Companion_Default___.PerformCrypto(c, a)
				r = _out0
				goto Lmatch0
			}
		}
		{
			if _source0.Is_KHttp() {
				var _out1 Performed
				_ = _out1
				_out1 = Companion_Default___.PerformHttp(h, a)
				r = _out1
				goto Lmatch0
			}
		}
		{
			if _source0.Is_KSession() {
				var _out2 Performed
				_ = _out2
				_out2 = Companion_Default___.PerformSession(s, a)
				r = _out2
				goto Lmatch0
			}
		}
		{
			r = Companion_Performed_.Create_Quiet_()
		}
		goto Lmatch0
	}
Lmatch0:
	return r
}
func (_static *CompanionStruct_Default___) JobAction(j m_Kit_Hkdf.Job) Action {
	var _let_tmp_rhs0 _dafny.Tuple = m_Kit_Hkdf.Companion_Default___.JobHmac(j)
	_ = _let_tmp_rhs0
	var _0_key _dafny.Sequence = (*(_let_tmp_rhs0).IndexInt(0)).(_dafny.Sequence)
	_ = _0_key
	var _1_data _dafny.Sequence = (*(_let_tmp_rhs0).IndexInt(1)).(_dafny.Sequence)
	_ = _1_data
	return Companion_Action_.Create_HmacSha256_(_0_key, _1_data)
}
func (_static *CompanionStruct_Default___) AllZero(b _dafny.Sequence) bool {
	return _dafny.Quantifier(_dafny.IntegerRange(_dafny.Zero, _dafny.IntOfUint32((b).Cardinality())), true, func(_forall_var_0 _dafny.Int) bool {
		var _0_i _dafny.Int
		_0_i = interface{}(_forall_var_0).(_dafny.Int)
		return !(((_0_i).Sign() != -1) && ((_0_i).Cmp(_dafny.IntOfUint32((b).Cardinality())) < 0)) || (((b).Select((_0_i).Uint32()).(uint8)) == (uint8(0)))
	})
}
func (_static *CompanionStruct_Default___) LabeledExtract(suite _dafny.Sequence, salt _dafny.Sequence, tag _dafny.Sequence, ikm _dafny.Sequence) m_Kit_Hkdf.Job {
	return m_Kit_Hkdf.Companion_Default___.Extract(salt, _dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(Companion_Default___.HpkeVersion(), suite), m_Kit_Bytes.Companion_Default___.Ascii(tag)), ikm))
}
func (_static *CompanionStruct_Default___) LabeledExpand(suite _dafny.Sequence, prk _dafny.Sequence, tag _dafny.Sequence, info _dafny.Sequence, length _dafny.Int) m_Kit_Hkdf.Job {
	return m_Kit_Hkdf.Companion_Default___.Expand(prk, _dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(m_Kit_Bytes.Companion_Default___.BE16((length).Uint16()), Companion_Default___.HpkeVersion()), suite), m_Kit_Bytes.Companion_Default___.Ascii(tag)), info), length)
}
func (_static *CompanionStruct_Default___) SenderStart(pkR _dafny.Sequence, info _dafny.Sequence) _dafny.Tuple {
	return _dafny.TupleOf(Companion_Hpke_.Create_HRandom_(pkR, info), Companion_Action_.Create_RandomBytes_(_dafny.IntOfInt64(32)))
}
func (_static *CompanionStruct_Default___) RecipientStart(skR _dafny.Sequence, pkR _dafny.Sequence, enc _dafny.Sequence, info _dafny.Sequence) _dafny.Tuple {
	return _dafny.TupleOf(Companion_Hpke_.Create_HDh_(enc, pkR, info), Companion_Action_.Create_X25519_(skR, enc))
}
func (_static *CompanionStruct_Default___) Schedule(h Hpke, job m_Kit_Hkdf.Job) HpkeOut {
	var _pat_let_tv0 = job
	_ = _pat_let_tv0
	return Companion_HpkeOut_.Create_HContinue_(func(_pat_let1_0 Hpke) Hpke {
		return func(_0_dt__update__tmp_h0 Hpke) Hpke {
			return func(_pat_let2_0 m_Kit_Hkdf.Job) Hpke {
				return func(_1_dt__update_hjob_h0 m_Kit_Hkdf.Job) Hpke {
					return Companion_Hpke_.Create_HSchedule_((_0_dt__update__tmp_h0).Dtor_stage(), _1_dt__update_hjob_h0, (_0_dt__update__tmp_h0).Dtor_enc(), (_0_dt__update__tmp_h0).Dtor_pkR(), (_0_dt__update__tmp_h0).Dtor_info(), (_0_dt__update__tmp_h0).Dtor_shared(), (_0_dt__update__tmp_h0).Dtor_pskIdHash(), (_0_dt__update__tmp_h0).Dtor_infoHash(), (_0_dt__update__tmp_h0).Dtor_secret(), (_0_dt__update__tmp_h0).Dtor_key(), (_0_dt__update__tmp_h0).Dtor_baseNonce())
				}(_pat_let2_0)
			}(_pat_let_tv0)
		}(_pat_let1_0)
	}(h), Companion_Default___.JobAction(job))
}
func (_static *CompanionStruct_Default___) HpkeStep(h Hpke, e Event) HpkeOut {
	var _source0 Hpke = h
	_ = _source0
	{
		if _source0.Is_HRandom() {
			var _0_pkR _dafny.Sequence = _source0.Get_().(Hpke_HRandom).PkR
			_ = _0_pkR
			var _1_info _dafny.Sequence = _source0.Get_().(Hpke_HRandom).Info
			_ = _1_info
			if !((e).Is_RandomResult()) {
				return Companion_HpkeOut_.Create_HFailed_(m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("unexpected event"))
			} else if (_dafny.IntOfUint32(((e).Dtor_data()).Cardinality())).Cmp(_dafny.IntOfInt64(32)) != 0 {
				return Companion_HpkeOut_.Create_HFailed_(m_EHBP.Companion_Code_.Create_HpkeSetupFailed_(), _dafny.UnicodeSeqOfUtf8Bytes("random bytes have the wrong length"))
			} else {
				return Companion_HpkeOut_.Create_HContinue_(Companion_Hpke_.Create_HEnc_((e).Dtor_data(), _0_pkR, _1_info), Companion_Action_.Create_X25519_((e).Dtor_data(), Companion_Default___.BasePoint()))
			}
		}
	}
	{
		if _source0.Is_HEnc() {
			var _2_skE _dafny.Sequence = _source0.Get_().(Hpke_HEnc).SkE
			_ = _2_skE
			var _3_pkR _dafny.Sequence = _source0.Get_().(Hpke_HEnc).PkR
			_ = _3_pkR
			var _4_info _dafny.Sequence = _source0.Get_().(Hpke_HEnc).Info
			_ = _4_info
			if !((e).Is_X25519Result()) {
				return Companion_HpkeOut_.Create_HFailed_(m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("unexpected event"))
			} else if ((_dafny.IntOfUint32(((e).Dtor_point()).Cardinality())).Cmp(_dafny.IntOfInt64(32)) != 0) || (Companion_Default___.AllZero((e).Dtor_point())) {
				return Companion_HpkeOut_.Create_HFailed_(m_EHBP.Companion_Code_.Create_HpkeSetupFailed_(), _dafny.UnicodeSeqOfUtf8Bytes("X25519 failed"))
			} else {
				return Companion_HpkeOut_.Create_HContinue_(Companion_Hpke_.Create_HDh_((e).Dtor_point(), _3_pkR, _4_info), Companion_Action_.Create_X25519_(_2_skE, _3_pkR))
			}
		}
	}
	{
		if _source0.Is_HDh() {
			var _5_enc _dafny.Sequence = _source0.Get_().(Hpke_HDh).Enc
			_ = _5_enc
			var _6_pkR _dafny.Sequence = _source0.Get_().(Hpke_HDh).PkR
			_ = _6_pkR
			var _7_info _dafny.Sequence = _source0.Get_().(Hpke_HDh).Info
			_ = _7_info
			if !((e).Is_X25519Result()) {
				return Companion_HpkeOut_.Create_HFailed_(m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("unexpected event"))
			} else if ((_dafny.IntOfUint32(((e).Dtor_point()).Cardinality())).Cmp(_dafny.IntOfInt64(32)) != 0) || (Companion_Default___.AllZero((e).Dtor_point())) {
				return Companion_HpkeOut_.Create_HFailed_(m_EHBP.Companion_Code_.Create_HpkeSetupFailed_(), _dafny.UnicodeSeqOfUtf8Bytes("X25519 failed"))
			} else {
				return Companion_Default___.Schedule(Companion_Hpke_.Create_HSchedule_(_dafny.Zero, m_Kit_Hkdf.Companion_Default___.Extract(_dafny.SeqOf(), _dafny.SeqOf()), _5_enc, _6_pkR, _7_info, _dafny.SeqOf(), _dafny.SeqOf(), _dafny.SeqOf(), _dafny.SeqOf(), _dafny.SeqOf(), _dafny.SeqOf()), Companion_Default___.LabeledExtract(Companion_Default___.KemSuiteId(), _dafny.SeqOf(), _dafny.UnicodeSeqOfUtf8Bytes("eae_prk"), (e).Dtor_point()))
			}
		}
	}
	{
		var _8_stage _dafny.Int = _source0.Get_().(Hpke_HSchedule).Stage
		_ = _8_stage
		var _9_job m_Kit_Hkdf.Job = _source0.Get_().(Hpke_HSchedule).Job
		_ = _9_job
		var _10_enc _dafny.Sequence = _source0.Get_().(Hpke_HSchedule).Enc
		_ = _10_enc
		var _11_pkR _dafny.Sequence = _source0.Get_().(Hpke_HSchedule).PkR
		_ = _11_pkR
		var _12_info _dafny.Sequence = _source0.Get_().(Hpke_HSchedule).Info
		_ = _12_info
		var _13_shared _dafny.Sequence = _source0.Get_().(Hpke_HSchedule).Shared
		_ = _13_shared
		var _14_pskIdHash _dafny.Sequence = _source0.Get_().(Hpke_HSchedule).PskIdHash
		_ = _14_pskIdHash
		var _15_infoHash _dafny.Sequence = _source0.Get_().(Hpke_HSchedule).InfoHash
		_ = _15_infoHash
		var _16_secret _dafny.Sequence = _source0.Get_().(Hpke_HSchedule).Secret
		_ = _16_secret
		var _17_key _dafny.Sequence = _source0.Get_().(Hpke_HSchedule).Key
		_ = _17_key
		var _18_baseNonce _dafny.Sequence = _source0.Get_().(Hpke_HSchedule).BaseNonce
		_ = _18_baseNonce
		if !((e).Is_HmacResult()) {
			return Companion_HpkeOut_.Create_HFailed_(m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("unexpected event"))
		} else {
			var _source1 m_Kit_Hkdf.JobOut = m_Kit_Hkdf.Companion_Default___.JobStep(_9_job, (e).Dtor_mac())
			_ = _source1
			{
				if _source1.Is_JobFailed() {
					var _19_message _dafny.Sequence = _source1.Get_().(m_Kit_Hkdf.JobOut_JobFailed).Message
					_ = _19_message
					return Companion_HpkeOut_.Create_HFailed_(m_EHBP.Companion_Code_.Create_HpkeSetupFailed_(), _19_message)
				}
			}
			{
				if _source1.Is_Pending() {
					var _20_next m_Kit_Hkdf.Job = _source1.Get_().(m_Kit_Hkdf.JobOut_Pending).Job
					_ = _20_next
					return Companion_HpkeOut_.Create_HContinue_(func(_pat_let3_0 Hpke) Hpke {
						return func(_21_dt__update__tmp_h0 Hpke) Hpke {
							return func(_pat_let4_0 m_Kit_Hkdf.Job) Hpke {
								return func(_22_dt__update_hjob_h0 m_Kit_Hkdf.Job) Hpke {
									return Companion_Hpke_.Create_HSchedule_((_21_dt__update__tmp_h0).Dtor_stage(), _22_dt__update_hjob_h0, (_21_dt__update__tmp_h0).Dtor_enc(), (_21_dt__update__tmp_h0).Dtor_pkR(), (_21_dt__update__tmp_h0).Dtor_info(), (_21_dt__update__tmp_h0).Dtor_shared(), (_21_dt__update__tmp_h0).Dtor_pskIdHash(), (_21_dt__update__tmp_h0).Dtor_infoHash(), (_21_dt__update__tmp_h0).Dtor_secret(), (_21_dt__update__tmp_h0).Dtor_key(), (_21_dt__update__tmp_h0).Dtor_baseNonce())
								}(_pat_let4_0)
							}(_20_next)
						}(_pat_let3_0)
					}(h), Companion_Default___.JobAction(_20_next))
				}
			}
			{
				var _23_out _dafny.Sequence = _source1.Get_().(m_Kit_Hkdf.JobOut_Output).Data
				_ = _23_out
				var _24_ksc _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.SeqOf(uint8(0)), _14_pskIdHash), _15_infoHash)
				_ = _24_ksc
				if (_8_stage).Sign() == 0 {
					return Companion_Default___.Schedule(func(_pat_let5_0 Hpke) Hpke {
						return func(_25_dt__update__tmp_h1 Hpke) Hpke {
							return func(_pat_let6_0 _dafny.Int) Hpke {
								return func(_26_dt__update_hstage_h0 _dafny.Int) Hpke {
									return Companion_Hpke_.Create_HSchedule_(_26_dt__update_hstage_h0, (_25_dt__update__tmp_h1).Dtor_job(), (_25_dt__update__tmp_h1).Dtor_enc(), (_25_dt__update__tmp_h1).Dtor_pkR(), (_25_dt__update__tmp_h1).Dtor_info(), (_25_dt__update__tmp_h1).Dtor_shared(), (_25_dt__update__tmp_h1).Dtor_pskIdHash(), (_25_dt__update__tmp_h1).Dtor_infoHash(), (_25_dt__update__tmp_h1).Dtor_secret(), (_25_dt__update__tmp_h1).Dtor_key(), (_25_dt__update__tmp_h1).Dtor_baseNonce())
								}(_pat_let6_0)
							}(_dafny.One)
						}(_pat_let5_0)
					}(h), Companion_Default___.LabeledExpand(Companion_Default___.KemSuiteId(), _23_out, _dafny.UnicodeSeqOfUtf8Bytes("shared_secret"), _dafny.Companion_Sequence_.Concatenate(_10_enc, _11_pkR), m_Kit_Hkdf.Companion_Default___.HashLength()))
				} else if (_8_stage).Cmp(_dafny.One) == 0 {
					return Companion_Default___.Schedule(func(_pat_let7_0 Hpke) Hpke {
						return func(_27_dt__update__tmp_h2 Hpke) Hpke {
							return func(_pat_let8_0 _dafny.Sequence) Hpke {
								return func(_28_dt__update_hshared_h0 _dafny.Sequence) Hpke {
									return func(_pat_let9_0 _dafny.Int) Hpke {
										return func(_29_dt__update_hstage_h1 _dafny.Int) Hpke {
											return Companion_Hpke_.Create_HSchedule_(_29_dt__update_hstage_h1, (_27_dt__update__tmp_h2).Dtor_job(), (_27_dt__update__tmp_h2).Dtor_enc(), (_27_dt__update__tmp_h2).Dtor_pkR(), (_27_dt__update__tmp_h2).Dtor_info(), _28_dt__update_hshared_h0, (_27_dt__update__tmp_h2).Dtor_pskIdHash(), (_27_dt__update__tmp_h2).Dtor_infoHash(), (_27_dt__update__tmp_h2).Dtor_secret(), (_27_dt__update__tmp_h2).Dtor_key(), (_27_dt__update__tmp_h2).Dtor_baseNonce())
										}(_pat_let9_0)
									}(_dafny.IntOfInt64(2))
								}(_pat_let8_0)
							}(_23_out)
						}(_pat_let7_0)
					}(h), Companion_Default___.LabeledExtract(Companion_Default___.HpkeSuiteId(), _dafny.SeqOf(), _dafny.UnicodeSeqOfUtf8Bytes("psk_id_hash"), _dafny.SeqOf()))
				} else if (_8_stage).Cmp(_dafny.IntOfInt64(2)) == 0 {
					return Companion_Default___.Schedule(func(_pat_let10_0 Hpke) Hpke {
						return func(_30_dt__update__tmp_h3 Hpke) Hpke {
							return func(_pat_let11_0 _dafny.Sequence) Hpke {
								return func(_31_dt__update_hpskIdHash_h0 _dafny.Sequence) Hpke {
									return func(_pat_let12_0 _dafny.Int) Hpke {
										return func(_32_dt__update_hstage_h2 _dafny.Int) Hpke {
											return Companion_Hpke_.Create_HSchedule_(_32_dt__update_hstage_h2, (_30_dt__update__tmp_h3).Dtor_job(), (_30_dt__update__tmp_h3).Dtor_enc(), (_30_dt__update__tmp_h3).Dtor_pkR(), (_30_dt__update__tmp_h3).Dtor_info(), (_30_dt__update__tmp_h3).Dtor_shared(), _31_dt__update_hpskIdHash_h0, (_30_dt__update__tmp_h3).Dtor_infoHash(), (_30_dt__update__tmp_h3).Dtor_secret(), (_30_dt__update__tmp_h3).Dtor_key(), (_30_dt__update__tmp_h3).Dtor_baseNonce())
										}(_pat_let12_0)
									}(_dafny.IntOfInt64(3))
								}(_pat_let11_0)
							}(_23_out)
						}(_pat_let10_0)
					}(h), Companion_Default___.LabeledExtract(Companion_Default___.HpkeSuiteId(), _dafny.SeqOf(), _dafny.UnicodeSeqOfUtf8Bytes("info_hash"), _12_info))
				} else if (_8_stage).Cmp(_dafny.IntOfInt64(3)) == 0 {
					return Companion_Default___.Schedule(func(_pat_let13_0 Hpke) Hpke {
						return func(_33_dt__update__tmp_h4 Hpke) Hpke {
							return func(_pat_let14_0 _dafny.Sequence) Hpke {
								return func(_34_dt__update_hinfoHash_h0 _dafny.Sequence) Hpke {
									return func(_pat_let15_0 _dafny.Int) Hpke {
										return func(_35_dt__update_hstage_h3 _dafny.Int) Hpke {
											return Companion_Hpke_.Create_HSchedule_(_35_dt__update_hstage_h3, (_33_dt__update__tmp_h4).Dtor_job(), (_33_dt__update__tmp_h4).Dtor_enc(), (_33_dt__update__tmp_h4).Dtor_pkR(), (_33_dt__update__tmp_h4).Dtor_info(), (_33_dt__update__tmp_h4).Dtor_shared(), (_33_dt__update__tmp_h4).Dtor_pskIdHash(), _34_dt__update_hinfoHash_h0, (_33_dt__update__tmp_h4).Dtor_secret(), (_33_dt__update__tmp_h4).Dtor_key(), (_33_dt__update__tmp_h4).Dtor_baseNonce())
										}(_pat_let15_0)
									}(_dafny.IntOfInt64(4))
								}(_pat_let14_0)
							}(_23_out)
						}(_pat_let13_0)
					}(h), Companion_Default___.LabeledExtract(Companion_Default___.HpkeSuiteId(), _13_shared, _dafny.UnicodeSeqOfUtf8Bytes("secret"), _dafny.SeqOf()))
				} else if (_8_stage).Cmp(_dafny.IntOfInt64(4)) == 0 {
					return Companion_Default___.Schedule(func(_pat_let16_0 Hpke) Hpke {
						return func(_36_dt__update__tmp_h5 Hpke) Hpke {
							return func(_pat_let17_0 _dafny.Sequence) Hpke {
								return func(_37_dt__update_hsecret_h0 _dafny.Sequence) Hpke {
									return func(_pat_let18_0 _dafny.Int) Hpke {
										return func(_38_dt__update_hstage_h4 _dafny.Int) Hpke {
											return Companion_Hpke_.Create_HSchedule_(_38_dt__update_hstage_h4, (_36_dt__update__tmp_h5).Dtor_job(), (_36_dt__update__tmp_h5).Dtor_enc(), (_36_dt__update__tmp_h5).Dtor_pkR(), (_36_dt__update__tmp_h5).Dtor_info(), (_36_dt__update__tmp_h5).Dtor_shared(), (_36_dt__update__tmp_h5).Dtor_pskIdHash(), (_36_dt__update__tmp_h5).Dtor_infoHash(), _37_dt__update_hsecret_h0, (_36_dt__update__tmp_h5).Dtor_key(), (_36_dt__update__tmp_h5).Dtor_baseNonce())
										}(_pat_let18_0)
									}(_dafny.IntOfInt64(5))
								}(_pat_let17_0)
							}(_23_out)
						}(_pat_let16_0)
					}(h), Companion_Default___.LabeledExpand(Companion_Default___.HpkeSuiteId(), _23_out, _dafny.UnicodeSeqOfUtf8Bytes("key"), _24_ksc, m_EHBP.Companion_Default___.KeyLength()))
				} else if (_8_stage).Cmp(_dafny.IntOfInt64(5)) == 0 {
					return Companion_Default___.Schedule(func(_pat_let19_0 Hpke) Hpke {
						return func(_39_dt__update__tmp_h6 Hpke) Hpke {
							return func(_pat_let20_0 _dafny.Sequence) Hpke {
								return func(_40_dt__update_hkey_h0 _dafny.Sequence) Hpke {
									return func(_pat_let21_0 _dafny.Int) Hpke {
										return func(_41_dt__update_hstage_h5 _dafny.Int) Hpke {
											return Companion_Hpke_.Create_HSchedule_(_41_dt__update_hstage_h5, (_39_dt__update__tmp_h6).Dtor_job(), (_39_dt__update__tmp_h6).Dtor_enc(), (_39_dt__update__tmp_h6).Dtor_pkR(), (_39_dt__update__tmp_h6).Dtor_info(), (_39_dt__update__tmp_h6).Dtor_shared(), (_39_dt__update__tmp_h6).Dtor_pskIdHash(), (_39_dt__update__tmp_h6).Dtor_infoHash(), (_39_dt__update__tmp_h6).Dtor_secret(), _40_dt__update_hkey_h0, (_39_dt__update__tmp_h6).Dtor_baseNonce())
										}(_pat_let21_0)
									}(_dafny.IntOfInt64(6))
								}(_pat_let20_0)
							}(_23_out)
						}(_pat_let19_0)
					}(h), Companion_Default___.LabeledExpand(Companion_Default___.HpkeSuiteId(), _16_secret, _dafny.UnicodeSeqOfUtf8Bytes("base_nonce"), _24_ksc, m_EHBP.Companion_Default___.NonceLength()))
				} else if (_8_stage).Cmp(_dafny.IntOfInt64(6)) == 0 {
					return Companion_Default___.Schedule(func(_pat_let22_0 Hpke) Hpke {
						return func(_42_dt__update__tmp_h7 Hpke) Hpke {
							return func(_pat_let23_0 _dafny.Sequence) Hpke {
								return func(_43_dt__update_hbaseNonce_h0 _dafny.Sequence) Hpke {
									return func(_pat_let24_0 _dafny.Int) Hpke {
										return func(_44_dt__update_hstage_h6 _dafny.Int) Hpke {
											return Companion_Hpke_.Create_HSchedule_(_44_dt__update_hstage_h6, (_42_dt__update__tmp_h7).Dtor_job(), (_42_dt__update__tmp_h7).Dtor_enc(), (_42_dt__update__tmp_h7).Dtor_pkR(), (_42_dt__update__tmp_h7).Dtor_info(), (_42_dt__update__tmp_h7).Dtor_shared(), (_42_dt__update__tmp_h7).Dtor_pskIdHash(), (_42_dt__update__tmp_h7).Dtor_infoHash(), (_42_dt__update__tmp_h7).Dtor_secret(), (_42_dt__update__tmp_h7).Dtor_key(), _43_dt__update_hbaseNonce_h0)
										}(_pat_let24_0)
									}(_dafny.IntOfInt64(7))
								}(_pat_let23_0)
							}(_23_out)
						}(_pat_let22_0)
					}(h), Companion_Default___.LabeledExpand(Companion_Default___.HpkeSuiteId(), _16_secret, _dafny.UnicodeSeqOfUtf8Bytes("exp"), _24_ksc, m_Kit_Hkdf.Companion_Default___.HashLength()))
				} else if (((_8_stage).Cmp(_dafny.IntOfInt64(7)) == 0) && ((_dafny.IntOfUint32((_17_key).Cardinality())).Cmp(m_EHBP.Companion_Default___.KeyLength()) == 0)) && ((_dafny.IntOfUint32((_18_baseNonce).Cardinality())).Cmp(m_EHBP.Companion_Default___.NonceLength()) == 0) {
					var _45_k _dafny.Sequence = _17_key
					_ = _45_k
					var _46_n _dafny.Sequence = _18_baseNonce
					_ = _46_n
					return Companion_HpkeOut_.Create_HReady_(Companion_Ctx_.Create_Ctx_(_45_k, _46_n, _23_out, uint64(0)), _10_enc)
				} else {
					return Companion_HpkeOut_.Create_HFailed_(m_EHBP.Companion_Code_.Create_HpkeSetupFailed_(), _dafny.UnicodeSeqOfUtf8Bytes("key schedule produced the wrong lengths"))
				}
			}
		}
	}
}
func (_static *CompanionStruct_Default___) SealAction(ctx Ctx, plaintext _dafny.Sequence) Action {
	return Companion_Action_.Create_AeadSeal_((ctx).Dtor_key(), m_EHBP.Companion_Default___.ComputeNonce((ctx).Dtor_baseNonce(), (ctx).Dtor_seqNo()), plaintext)
}
func (_static *CompanionStruct_Default___) OpenAction(ctx Ctx, ciphertext _dafny.Sequence) Action {
	return Companion_Action_.Create_AeadOpen_((ctx).Dtor_key(), m_EHBP.Companion_Default___.ComputeNonce((ctx).Dtor_baseNonce(), (ctx).Dtor_seqNo()), ciphertext)
}
func (_static *CompanionStruct_Default___) Bump(ctx Ctx) Ctx {
	var _0_dt__update__tmp_h0 Ctx = ctx
	_ = _0_dt__update__tmp_h0
	var _1_dt__update_hseqNo_h0 uint64 = ((ctx).Dtor_seqNo()) + (uint64(1))
	_ = _1_dt__update_hseqNo_h0
	return Companion_Ctx_.Create_Ctx_((_0_dt__update__tmp_h0).Dtor_key(), (_0_dt__update__tmp_h0).Dtor_baseNonce(), (_0_dt__update__tmp_h0).Dtor_exporterSecret(), _1_dt__update_hseqNo_h0)
}
func (_static *CompanionStruct_Default___) ExportJob(ctx Ctx, context _dafny.Sequence, length _dafny.Int) m_Kit_Hkdf.Job {
	return Companion_Default___.LabeledExpand(Companion_Default___.HpkeSuiteId(), (ctx).Dtor_exporterSecret(), _dafny.UnicodeSeqOfUtf8Bytes("sec"), context, length)
}
func (_static *CompanionStruct_Default___) RespKdfStart(enc _dafny.Sequence, nonce _dafny.Sequence, secret _dafny.Sequence) _dafny.Tuple {
	var _0_job m_Kit_Hkdf.Job = m_Kit_Hkdf.Companion_Default___.Extract(_dafny.Companion_Sequence_.Concatenate(enc, nonce), secret)
	_ = _0_job
	return _dafny.TupleOf(Companion_RespKdf_.Create_RespKdf_(_dafny.Zero, _0_job, _dafny.SeqOf(), _dafny.SeqOf()), Companion_Default___.JobAction(_0_job))
}
func (_static *CompanionStruct_Default___) RespKdfStep(k RespKdf, mac _dafny.Sequence) RespKdfOut {
	var _source0 m_Kit_Hkdf.JobOut = m_Kit_Hkdf.Companion_Default___.JobStep((k).Dtor_job(), mac)
	_ = _source0
	{
		if _source0.Is_JobFailed() {
			var _0_message _dafny.Sequence = _source0.Get_().(m_Kit_Hkdf.JobOut_JobFailed).Message
			_ = _0_message
			return Companion_RespKdfOut_.Create_KFailed_(_0_message)
		}
	}
	{
		if _source0.Is_Pending() {
			var _1_next m_Kit_Hkdf.Job = _source0.Get_().(m_Kit_Hkdf.JobOut_Pending).Job
			_ = _1_next
			return Companion_RespKdfOut_.Create_KContinue_(func(_pat_let25_0 RespKdf) RespKdf {
				return func(_2_dt__update__tmp_h0 RespKdf) RespKdf {
					return func(_pat_let26_0 m_Kit_Hkdf.Job) RespKdf {
						return func(_3_dt__update_hjob_h0 m_Kit_Hkdf.Job) RespKdf {
							return Companion_RespKdf_.Create_RespKdf_((_2_dt__update__tmp_h0).Dtor_stage(), _3_dt__update_hjob_h0, (_2_dt__update__tmp_h0).Dtor_prk(), (_2_dt__update__tmp_h0).Dtor_key())
						}(_pat_let26_0)
					}(_1_next)
				}(_pat_let25_0)
			}(k), Companion_Default___.JobAction(_1_next))
		}
	}
	{
		var _4_out _dafny.Sequence = _source0.Get_().(m_Kit_Hkdf.JobOut_Output).Data
		_ = _4_out
		if ((k).Dtor_stage()).Sign() == 0 {
			var _5_next m_Kit_Hkdf.Job = m_Kit_Hkdf.Companion_Default___.Expand(_4_out, m_Kit_Bytes.Companion_Default___.Ascii(m_EHBP.Companion_Default___.ResponseKeyLabel()), m_EHBP.Companion_Default___.KeyLength())
			_ = _5_next
			return Companion_RespKdfOut_.Create_KContinue_(Companion_RespKdf_.Create_RespKdf_(_dafny.One, _5_next, _4_out, _dafny.SeqOf()), Companion_Default___.JobAction(_5_next))
		} else if ((k).Dtor_stage()).Cmp(_dafny.One) == 0 {
			var _6_next m_Kit_Hkdf.Job = m_Kit_Hkdf.Companion_Default___.Expand((k).Dtor_prk(), m_Kit_Bytes.Companion_Default___.Ascii(m_EHBP.Companion_Default___.ResponseNonceLabel()), m_EHBP.Companion_Default___.NonceLength())
			_ = _6_next
			return Companion_RespKdfOut_.Create_KContinue_(Companion_RespKdf_.Create_RespKdf_(_dafny.IntOfInt64(2), _6_next, (k).Dtor_prk(), _4_out), Companion_Default___.JobAction(_6_next))
		} else if ((_dafny.IntOfUint32(((k).Dtor_key()).Cardinality())).Cmp(m_EHBP.Companion_Default___.KeyLength()) == 0) && ((_dafny.IntOfUint32((_4_out).Cardinality())).Cmp(m_EHBP.Companion_Default___.NonceLength()) == 0) {
			var _7_key _dafny.Sequence = (k).Dtor_key()
			_ = _7_key
			var _8_n _dafny.Sequence = _4_out
			_ = _8_n
			return Companion_RespKdfOut_.Create_KReady_(Companion_Ctx_.Create_Ctx_(_7_key, _8_n, _dafny.SeqOf(), uint64(0)))
		} else {
			return Companion_RespKdfOut_.Create_KFailed_(_dafny.UnicodeSeqOfUtf8Bytes("HKDF expand returned the wrong length"))
		}
	}
}
func (_static *CompanionStruct_Default___) ParseProblem(body _dafny.Sequence) _dafny.Tuple {
	var _source0 m_Std_Wrappers.Option = m_Kit_Json.Companion_Default___.ParseJson(m_Kit_Utf8.Companion_Default___.Decode(body))
	_ = _source0
	{
		if _source0.Is_Some() {
			var value0 m_Kit_Json.Value = _source0.Get_().(m_Std_Wrappers.Option_Some).Value.(m_Kit_Json.Value)
			_ = value0
			if value0.Is_JObject() {
				var _0_members _dafny.Sequence = value0.Get_().(m_Kit_Json.Value_JObject).Members
				_ = _0_members
				return _dafny.TupleOf(true, m_Kit_Json.Companion_Default___.StringMember(_0_members, _dafny.UnicodeSeqOfUtf8Bytes("type")), m_Kit_Json.Companion_Default___.StringMember(_0_members, _dafny.UnicodeSeqOfUtf8Bytes("title")))
			}
		}
	}
	{
		return _dafny.TupleOf(false, m_Std_Wrappers.Companion_Option_.Create_None_(), m_Std_Wrappers.Companion_Option_.Create_None_())
	}
}
func (_static *CompanionStruct_Default___) ParseToken(json _dafny.Sequence) _dafny.Tuple {
	var _source0 m_Std_Wrappers.Option = m_Kit_Json.Companion_Default___.ParseJson(json)
	_ = _source0
	{
		if _source0.Is_Some() {
			var value0 m_Kit_Json.Value = _source0.Get_().(m_Std_Wrappers.Option_Some).Value.(m_Kit_Json.Value)
			_ = value0
			if value0.Is_JObject() {
				var _0_members _dafny.Sequence = value0.Get_().(m_Kit_Json.Value_JObject).Members
				_ = _0_members
				return _dafny.TupleOf(m_Kit_Json.Companion_Default___.StringMember(_0_members, _dafny.UnicodeSeqOfUtf8Bytes("exportedSecret")), m_Kit_Json.Companion_Default___.StringMember(_0_members, _dafny.UnicodeSeqOfUtf8Bytes("requestEnc")))
			}
		}
	}
	{
		return _dafny.TupleOf(m_Std_Wrappers.Companion_Option_.Create_None_(), m_Std_Wrappers.Companion_Option_.Create_None_())
	}
}
func (_static *CompanionStruct_Default___) FormatToken(exportedSecretHex _dafny.Sequence, requestEncHex _dafny.Sequence) _dafny.Sequence {
	return _dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.UnicodeSeqOfUtf8Bytes("{\"exportedSecret\":\""), m_Kit_Json.Companion_Default___.Escape(exportedSecretHex)), _dafny.UnicodeSeqOfUtf8Bytes("\",\"requestEnc\":\"")), m_Kit_Json.Companion_Default___.Escape(requestEncHex)), _dafny.UnicodeSeqOfUtf8Bytes("\"}"))
}
func (_static *CompanionStruct_Default___) SessionApply(store SessionStore, action SessionAction) SessionStore {
	var _source0 SessionAction = action
	_ = _source0
	{
		if _source0.Is_Begin() {
			return Companion_SessionStore_.Create_SessionStore_((func() uint64 {
				if ((store).Dtor_generation()) == (Companion_Default___.MaxSeq()) {
					return uint64(0)
				}
				return ((store).Dtor_generation()) + (uint64(1))
			})(), m_Std_Wrappers.Companion_Option_.Create_None_())
		}
	}
	{
		if _source0.Is_Publish() {
			var _0_generation uint64 = _source0.Get_().(SessionAction_Publish).Generation
			_ = _0_generation
			var _1_token m_EHBP.Token = _source0.Get_().(SessionAction_Publish).Token
			_ = _1_token
			if (_0_generation) == ((store).Dtor_generation()) {
				var _2_dt__update__tmp_h0 SessionStore = store
				_ = _2_dt__update__tmp_h0
				var _3_dt__update_htoken_h0 m_Std_Wrappers.Option = m_Std_Wrappers.Companion_Option_.Create_Some_(_1_token)
				_ = _3_dt__update_htoken_h0
				return Companion_SessionStore_.Create_SessionStore_((_2_dt__update__tmp_h0).Dtor_generation(), _3_dt__update_htoken_h0)
			} else {
				return store
			}
		}
	}
	{
		var _4_generation uint64 = _source0.Get_().(SessionAction_Clear).Generation
		_ = _4_generation
		if (_4_generation) == ((store).Dtor_generation()) {
			var _5_dt__update__tmp_h1 SessionStore = store
			_ = _5_dt__update__tmp_h1
			var _6_dt__update_htoken_h1 m_Std_Wrappers.Option = m_Std_Wrappers.Companion_Option_.Create_None_()
			_ = _6_dt__update_htoken_h1
			return Companion_SessionStore_.Create_SessionStore_((_5_dt__update__tmp_h1).Dtor_generation(), _6_dt__update_htoken_h1)
		} else {
			return store
		}
	}
}
func (_static *CompanionStruct_Default___) Frames(d Dec, buf _dafny.Sequence, i _dafny.Int, acc _dafny.Sequence) _dafny.Tuple {
	goto TAIL_CALL_START
TAIL_CALL_START:
	var _pat_let_tv0 = buf
	_ = _pat_let_tv0
	var _pat_let_tv1 = i
	_ = _pat_let_tv1
	var _pat_let_tv2 = buf
	_ = _pat_let_tv2
	var _pat_let_tv3 = i
	_ = _pat_let_tv3
	if ((_dafny.IntOfUint32((buf).Cardinality())).Minus(i)).Cmp(_dafny.IntOfInt64(4)) < 0 {
		return _dafny.TupleOf(acc, func(_pat_let27_0 Dec) Dec {
			return func(_0_dt__update__tmp_h0 Dec) Dec {
				return func(_pat_let28_0 _dafny.Sequence) Dec {
					return func(_1_dt__update_hpending_h0 _dafny.Sequence) Dec {
						return Companion_Dec_.Create_Dec_(_1_dt__update_hpending_h0, (_0_dt__update__tmp_h0).Dtor_next(), (_0_dt__update__tmp_h0).Dtor_framed(), (_0_dt__update__tmp_h0).Dtor_requireFrame())
					}(_pat_let28_0)
				}((_pat_let_tv0).Drop((_pat_let_tv1).Uint32()))
			}(_pat_let27_0)
		}(d), m_Std_Wrappers.Companion_Option_.Create_None_())
	} else {
		var _2_length uint32 = m_Kit_Bytes.Companion_Default___.U32(buf, i)
		_ = _2_length
		if (_2_length) == (uint32(0)) {
			var _in0 Dec = d
			_ = _in0
			var _in1 _dafny.Sequence = buf
			_ = _in1
			var _in2 _dafny.Int = (i).Plus(_dafny.IntOfInt64(4))
			_ = _in2
			var _in3 _dafny.Sequence = acc
			_ = _in3
			d = _in0
			buf = _in1
			i = _in2
			acc = _in3
			goto TAIL_CALL_START
		} else if (_2_length) > (m_EHBP.Companion_Default___.MaxChunkBytes()) {
			return _dafny.TupleOf(acc, d, m_Std_Wrappers.Companion_Option_.Create_Some_(m_EHBP.Companion_Code_.Create_ChunkTooLarge_()))
		} else if ((_dafny.IntOfUint32((buf).Cardinality())).Minus(i)).Cmp((_dafny.IntOfInt64(4)).Plus(_dafny.IntOfUint32(_2_length))) < 0 {
			return _dafny.TupleOf(acc, func(_pat_let29_0 Dec) Dec {
				return func(_3_dt__update__tmp_h1 Dec) Dec {
					return func(_pat_let30_0 _dafny.Sequence) Dec {
						return func(_4_dt__update_hpending_h1 _dafny.Sequence) Dec {
							return Companion_Dec_.Create_Dec_(_4_dt__update_hpending_h1, (_3_dt__update__tmp_h1).Dtor_next(), (_3_dt__update__tmp_h1).Dtor_framed(), (_3_dt__update__tmp_h1).Dtor_requireFrame())
						}(_pat_let30_0)
					}((_pat_let_tv2).Drop((_pat_let_tv3).Uint32()))
				}(_pat_let29_0)
			}(d), m_Std_Wrappers.Companion_Option_.Create_None_())
		} else if ((d).Dtor_next()) == (Companion_Default___.MaxSeq()) {
			return _dafny.TupleOf(acc, d, m_Std_Wrappers.Companion_Option_.Create_Some_(m_EHBP.Companion_Code_.Create_SequenceOverflow_()))
		} else {
			var _in4 Dec = Companion_Dec_.Create_Dec_(_dafny.SeqOf(), ((d).Dtor_next())+(uint64(1)), true, (d).Dtor_requireFrame())
			_ = _in4
			var _in5 _dafny.Sequence = buf
			_ = _in5
			var _in6 _dafny.Int = ((i).Plus(_dafny.IntOfInt64(4))).Plus(_dafny.IntOfUint32(_2_length))
			_ = _in6
			var _in7 _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(m_EHBP.Companion_Framed_.Create_Framed_((d).Dtor_next(), (buf).Subsequence(((i).Plus(_dafny.IntOfInt64(4))).Uint32(), (((i).Plus(_dafny.IntOfInt64(4))).Plus(_dafny.IntOfUint32(_2_length))).Uint32()))))
			_ = _in7
			d = _in4
			buf = _in5
			i = _in6
			acc = _in7
			goto TAIL_CALL_START
		}
	}
}
func (_static *CompanionStruct_Default___) FrameNeed(pending _dafny.Sequence) _dafny.Int {
	if (_dafny.IntOfUint32((pending).Cardinality())).Cmp(_dafny.IntOfInt64(4)) < 0 {
		return (_dafny.IntOfInt64(4)).Minus(_dafny.IntOfUint32((pending).Cardinality()))
	} else {
		var _0_whole _dafny.Int = (_dafny.IntOfInt64(4)).Plus(_dafny.IntOfUint32(m_Kit_Bytes.Companion_Default___.U32(pending, _dafny.Zero)))
		_ = _0_whole
		if (_0_whole).Cmp(_dafny.IntOfUint32((pending).Cardinality())) > 0 {
			return (_0_whole).Minus(_dafny.IntOfUint32((pending).Cardinality()))
		} else {
			return _dafny.One
		}
	}
}
func (_static *CompanionStruct_Default___) Push(d Dec, data _dafny.Sequence) _dafny.Tuple {
	return Companion_Default___.PushFrom(d, data, _dafny.Zero, _dafny.SeqOf())
}
func (_static *CompanionStruct_Default___) PushFrom(d Dec, data _dafny.Sequence, i _dafny.Int, acc _dafny.Sequence) _dafny.Tuple {
	goto TAIL_CALL_START
TAIL_CALL_START:
	if (_dafny.IntOfUint32(((d).Dtor_pending()).Cardinality())).Sign() == 0 {
		return Companion_Default___.Frames(d, data, i, acc)
	} else if (i).Cmp(_dafny.IntOfUint32((data).Cardinality())) == 0 {
		return _dafny.TupleOf(acc, d, m_Std_Wrappers.Companion_Option_.Create_None_())
	} else {
		var _0_take _dafny.Int = m_Std_Math.Companion_Default___.Min((_dafny.IntOfUint32((data).Cardinality())).Minus(i), Companion_Default___.FrameNeed((d).Dtor_pending()))
		_ = _0_take
		var _let_tmp_rhs0 _dafny.Tuple = Companion_Default___.Frames(d, _dafny.Companion_Sequence_.Concatenate((d).Dtor_pending(), (data).Subsequence((i).Uint32(), ((i).Plus(_0_take)).Uint32())), _dafny.Zero, acc)
		_ = _let_tmp_rhs0
		var _1_frames _dafny.Sequence = (*(_let_tmp_rhs0).IndexInt(0)).(_dafny.Sequence)
		_ = _1_frames
		var _2_next Dec = (*(_let_tmp_rhs0).IndexInt(1)).(Dec)
		_ = _2_next
		var _3_err m_Std_Wrappers.Option = (*(_let_tmp_rhs0).IndexInt(2)).(m_Std_Wrappers.Option)
		_ = _3_err
		if (_3_err).Is_Some() {
			return _dafny.TupleOf(_1_frames, _2_next, _3_err)
		} else {
			var _in0 Dec = _2_next
			_ = _in0
			var _in1 _dafny.Sequence = data
			_ = _in1
			var _in2 _dafny.Int = (i).Plus(_0_take)
			_ = _in2
			var _in3 _dafny.Sequence = _1_frames
			_ = _in3
			d = _in0
			data = _in1
			i = _in2
			acc = _in3
			goto TAIL_CALL_START
		}
	}
}
func (_static *CompanionStruct_Default___) Finish(d Dec) m_Std_Wrappers.Option {
	if ((_dafny.IntOfUint32(((d).Dtor_pending()).Cardinality())).Sign() != 0) || (((d).Dtor_requireFrame()) && (!((d).Dtor_framed()))) {
		return m_Std_Wrappers.Companion_Option_.Create_Some_(m_EHBP.Companion_Code_.Create_FramingTruncated_())
	} else {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	}
}
func (_static *CompanionStruct_Default___) Initial(origin m_EHBP.Origin, publicKey _dafny.Sequence) State {
	return Companion_State_.Create_State_(Companion_Phase_.Create_Idle_(), origin, publicKey, _dafny.UnicodeSeqOfUtf8Bytes(""), _dafny.UnicodeSeqOfUtf8Bytes(""), _dafny.SeqOf(), uint64(0), false, m_EHBP.Companion_Token_.Create_Token_(_dafny.SeqOf(), _dafny.SeqOf()), Companion_Default___.NoCtx())
}
func (_static *CompanionStruct_Default___) ResponseOnly(origin m_EHBP.Origin, token m_EHBP.Token) State {
	return Companion_State_.Create_State_(Companion_Phase_.Create_Exchanging_(Companion_Upload_.Create_UpDone_(), Companion_Response_.Create_AwaitHead_(true)), origin, _dafny.SeqOf(), _dafny.UnicodeSeqOfUtf8Bytes(""), _dafny.UnicodeSeqOfUtf8Bytes(""), _dafny.SeqOf(), uint64(0), false, token, Companion_Default___.NoCtx())
}
func (_static *CompanionStruct_Default___) DecryptStart(token m_EHBP.Token, status _dafny.Int, headers _dafny.Sequence) _dafny.Tuple {
	return Companion_Default___.Step(Companion_Default___.ResponseOnly(Companion_Default___.NoOrigin(), token), Companion_Event_.Create_ResponseHead_(status, headers, false))
}
func (_static *CompanionStruct_Default___) DeriveStart(token m_EHBP.Token, responseNonce _dafny.Sequence) _dafny.Tuple {
	return Companion_Default___.Step(Companion_Default___.ResponseOnly(Companion_Default___.NoOrigin(), token), Companion_Event_.Create_ResponseHead_(_dafny.IntOfInt64(200), _dafny.SeqOf(_dafny.TupleOf(m_EHBP.Companion_Default___.ResponseNonceHeader(), m_Kit_Hex.Companion_Default___.EncodeHex(responseNonce))), false))
}
func (_static *CompanionStruct_Default___) KeysOf(s State) m_Std_Wrappers.Option {
	if (((s).Dtor_phase()).Is_Exchanging()) && ((((s).Dtor_phase()).Dtor_response()).Is_Body()) {
		return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(((((s).Dtor_phase()).Dtor_response()).Dtor_keys()).Dtor_key(), ((((s).Dtor_phase()).Dtor_response()).Dtor_keys()).Dtor_baseNonce()))
	} else {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	}
}
func (_static *CompanionStruct_Default___) EmitsOpened(s State, e Event, acts _dafny.Sequence) bool {
	return _dafny.Quantifier(_dafny.IntegerRange(_dafny.Zero, _dafny.IntOfUint32((acts).Cardinality())), true, func(_forall_var_0 _dafny.Int) bool {
		var _0_i _dafny.Int
		_0_i = interface{}(_forall_var_0).(_dafny.Int)
		return !((((_0_i).Sign() != -1) && ((_0_i).Cmp(_dafny.IntOfUint32((acts).Cardinality())) < 0)) && (((acts).Select((_0_i).Uint32()).(Action)).Is_EmitPlaintext())) || ((((((e).Is_AeadOpenResult()) && ((e).Dtor_ok())) && (((s).Dtor_phase()).Is_Exchanging())) && ((((s).Dtor_phase()).Dtor_response()).Is_Opening())) && ((_dafny.Companion_Sequence_.Equal(((acts).Select((_0_i).Uint32()).(Action)).Dtor_data(), (e).Dtor_plaintext())) || (_dafny.Companion_Sequence_.Contains((((s).Dtor_phase()).Dtor_response()).Dtor_chunks(), ((acts).Select((_0_i).Uint32()).(Action)).Dtor_data()))))
	})
}
func (_static *CompanionStruct_Default___) ChunksFromOpens(s State, e Event, r State) bool {
	return !((((r).Dtor_phase()).Is_Exchanging()) && ((((r).Dtor_phase()).Dtor_response()).Is_Opening())) || ((_dafny.Companion_Sequence_.Equal((((r).Dtor_phase()).Dtor_response()).Dtor_chunks(), _dafny.SeqOf())) || (((((s).Dtor_phase()).Is_Exchanging()) && ((((s).Dtor_phase()).Dtor_response()).Is_Opening())) && ((_dafny.Companion_Sequence_.Equal((((r).Dtor_phase()).Dtor_response()).Dtor_chunks(), (((s).Dtor_phase()).Dtor_response()).Dtor_chunks())) || ((((e).Is_AeadOpenResult()) && ((e).Dtor_ok())) && (_dafny.Companion_Sequence_.Equal((((r).Dtor_phase()).Dtor_response()).Dtor_chunks(), _dafny.Companion_Sequence_.Concatenate((((s).Dtor_phase()).Dtor_response()).Dtor_chunks(), _dafny.SeqOf((e).Dtor_plaintext()))))))))
}
func (_static *CompanionStruct_Default___) Contract(s State, e Event, r _dafny.Tuple) bool {
	return (((!(Companion_Default___.Ends((*(r).IndexInt(1)).(_dafny.Sequence))) || ((!(((*(r).IndexInt(0)).(State)).Dtor_published())) && ((func() bool {
		if (s).Dtor_published() {
			return Companion_Default___.ClearsOnce((*(r).IndexInt(1)).(_dafny.Sequence), (s).Dtor_generation())
		}
		return Companion_Default___.NoClear((*(r).IndexInt(1)).(_dafny.Sequence))
	})()))) && (!(!(Companion_Default___.Ends((*(r).IndexInt(1)).(_dafny.Sequence)))) || (Companion_Default___.NoClear((*(r).IndexInt(1)).(_dafny.Sequence))))) && (Companion_Default___.EmitsOpened(s, e, (*(r).IndexInt(1)).(_dafny.Sequence)))) && (Companion_Default___.ChunksFromOpens(s, e, (*(r).IndexInt(0)).(State)))
}
func (_static *CompanionStruct_Default___) Ending(s State, r _dafny.Tuple) bool {
	return (((((_dafny.IntOfUint32(((*(r).IndexInt(1)).(_dafny.Sequence)).Cardinality())).Sign() == 1) && (Companion_Default___.EndsExchange(((*(r).IndexInt(1)).(_dafny.Sequence)).Select(((_dafny.IntOfUint32(((*(r).IndexInt(1)).(_dafny.Sequence)).Cardinality())).Minus(_dafny.One)).Uint32()).(Action)))) && (!(((*(r).IndexInt(0)).(State)).Dtor_published()))) && (Companion_Default___.NoEmit((*(r).IndexInt(1)).(_dafny.Sequence)))) && ((func() bool {
		if (s).Dtor_published() {
			return (((_dafny.IntOfUint32(((*(r).IndexInt(1)).(_dafny.Sequence)).Cardinality())).Cmp(_dafny.IntOfInt64(2)) >= 0) && ((((*(r).IndexInt(1)).(_dafny.Sequence)).Select(((_dafny.IntOfUint32(((*(r).IndexInt(1)).(_dafny.Sequence)).Cardinality())).Minus(_dafny.IntOfInt64(2))).Uint32()).(Action)).Equals(Companion_Action_.Create_ClearToken_((s).Dtor_generation())))) && (Companion_Default___.ClearsOnce((*(r).IndexInt(1)).(_dafny.Sequence), (s).Dtor_generation()))
		}
		return Companion_Default___.NoClear((*(r).IndexInt(1)).(_dafny.Sequence))
	})())
}
func (_static *CompanionStruct_Default___) End(s State, close_ bool, last Action) _dafny.Tuple {
	var _0_phase Phase = func() Phase {
		var _source0 Phase = (s).Dtor_phase()
		_ = _source0
		{
			if _source0.Is_Exchanging() {
				var _1_up Upload = _source0.Get_().(Phase_Exchanging).Upload
				_ = _1_up
				return Companion_Phase_.Create_Exchanging_(_1_up, Companion_Response_.Create_RespEnded_())
			}
		}
		{
			return Companion_Phase_.Create_Ended_()
		}
	}()
	_ = _0_phase
	var _2_g uint64 = (s).Dtor_generation()
	_ = _2_g
	var _3_acts _dafny.Sequence = (func() _dafny.Sequence {
		if (close_) && ((s).Dtor_published()) {
			return _dafny.SeqOf(Companion_Action_.Create_Close_(Companion_Stream_.Create_ResponseBody_()), Companion_Action_.Create_ClearToken_(_2_g), last)
		}
		return (func() _dafny.Sequence {
			if close_ {
				return _dafny.SeqOf(Companion_Action_.Create_Close_(Companion_Stream_.Create_ResponseBody_()), last)
			}
			return (func() _dafny.Sequence {
				if (s).Dtor_published() {
					return _dafny.SeqOf(Companion_Action_.Create_ClearToken_(_2_g), last)
				}
				return _dafny.SeqOf(last)
			})()
		})()
	})()
	_ = _3_acts
	return _dafny.TupleOf(func(_pat_let31_0 State) State {
		return func(_4_dt__update__tmp_h0 State) State {
			return func(_pat_let32_0 bool) State {
				return func(_5_dt__update_hpublished_h0 bool) State {
					return func(_pat_let33_0 Phase) State {
						return func(_6_dt__update_hphase_h0 Phase) State {
							return Companion_State_.Create_State_(_6_dt__update_hphase_h0, (_4_dt__update__tmp_h0).Dtor_origin(), (_4_dt__update__tmp_h0).Dtor_publicKey(), (_4_dt__update__tmp_h0).Dtor_verb(), (_4_dt__update__tmp_h0).Dtor_url(), (_4_dt__update__tmp_h0).Dtor_headers(), (_4_dt__update__tmp_h0).Dtor_generation(), _5_dt__update_hpublished_h0, (_4_dt__update__tmp_h0).Dtor_token(), (_4_dt__update__tmp_h0).Dtor_ctx())
						}(_pat_let33_0)
					}(_0_phase)
				}(_pat_let32_0)
			}(false)
		}(_pat_let31_0)
	}(s), _3_acts)
}
func (_static *CompanionStruct_Default___) Abort(s State, close_ bool, code m_EHBP.Code, message _dafny.Sequence) _dafny.Tuple {
	return Companion_Default___.End(s, close_, Companion_Action_.Create_Fail_(code, message))
}
func (_static *CompanionStruct_Default___) Unexpected(s State) _dafny.Tuple {
	return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("unexpected event"))
}
func (_static *CompanionStruct_Default___) Piece(chunk _dafny.Sequence, at uint32, n uint32) _dafny.Sequence {
	if ((at) == (uint32(0))) && ((_dafny.IntOfUint32(n)).Cmp(_dafny.IntOfUint32((chunk).Cardinality())) == 0) {
		return chunk
	} else {
		return (chunk).Subsequence(uint32(at), uint32((at)+(n)))
	}
}
func (_static *CompanionStruct_Default___) FrameWrites(ciphertext _dafny.Sequence, end BodyEnd) _dafny.Sequence {
	return _dafny.SeqOf(Companion_Action_.Create_Write_(m_Kit_Bytes.Companion_Default___.BE32(uint32((ciphertext).Cardinality())), Companion_BodyEnd_.Create_More_()), Companion_Action_.Create_Write_(ciphertext, end))
}
func (_static *CompanionStruct_Default___) WithUpload(s State, up Upload) State {
	var _0_dt__update__tmp_h0 State = s
	_ = _0_dt__update__tmp_h0
	var _1_dt__update_hphase_h0 Phase = Companion_Phase_.Create_Exchanging_(up, ((s).Dtor_phase()).Dtor_response())
	_ = _1_dt__update_hphase_h0
	return Companion_State_.Create_State_(_1_dt__update_hphase_h0, (_0_dt__update__tmp_h0).Dtor_origin(), (_0_dt__update__tmp_h0).Dtor_publicKey(), (_0_dt__update__tmp_h0).Dtor_verb(), (_0_dt__update__tmp_h0).Dtor_url(), (_0_dt__update__tmp_h0).Dtor_headers(), (_0_dt__update__tmp_h0).Dtor_generation(), (_0_dt__update__tmp_h0).Dtor_published(), (_0_dt__update__tmp_h0).Dtor_token(), (_0_dt__update__tmp_h0).Dtor_ctx())
}
func (_static *CompanionStruct_Default___) WithResponse(s State, rs Response) State {
	var _0_dt__update__tmp_h0 State = s
	_ = _0_dt__update__tmp_h0
	var _1_dt__update_hphase_h0 Phase = Companion_Phase_.Create_Exchanging_(((s).Dtor_phase()).Dtor_upload(), rs)
	_ = _1_dt__update_hphase_h0
	return Companion_State_.Create_State_(_1_dt__update_hphase_h0, (_0_dt__update__tmp_h0).Dtor_origin(), (_0_dt__update__tmp_h0).Dtor_publicKey(), (_0_dt__update__tmp_h0).Dtor_verb(), (_0_dt__update__tmp_h0).Dtor_url(), (_0_dt__update__tmp_h0).Dtor_headers(), (_0_dt__update__tmp_h0).Dtor_generation(), (_0_dt__update__tmp_h0).Dtor_published(), (_0_dt__update__tmp_h0).Dtor_token(), (_0_dt__update__tmp_h0).Dtor_ctx())
}
func (_static *CompanionStruct_Default___) SendPlain(s State) _dafny.Tuple {
	return _dafny.TupleOf(func(_pat_let34_0 State) State {
		return func(_0_dt__update__tmp_h0 State) State {
			return func(_pat_let35_0 Phase) State {
				return func(_1_dt__update_hphase_h0 Phase) State {
					return Companion_State_.Create_State_(_1_dt__update_hphase_h0, (_0_dt__update__tmp_h0).Dtor_origin(), (_0_dt__update__tmp_h0).Dtor_publicKey(), (_0_dt__update__tmp_h0).Dtor_verb(), (_0_dt__update__tmp_h0).Dtor_url(), (_0_dt__update__tmp_h0).Dtor_headers(), (_0_dt__update__tmp_h0).Dtor_generation(), (_0_dt__update__tmp_h0).Dtor_published(), (_0_dt__update__tmp_h0).Dtor_token(), (_0_dt__update__tmp_h0).Dtor_ctx())
				}(_pat_let35_0)
			}(Companion_Phase_.Create_Exchanging_(Companion_Upload_.Create_NoUpload_(), Companion_Response_.Create_AwaitHead_(false)))
		}(_pat_let34_0)
	}(s), _dafny.SeqOf(Companion_Action_.Create_Send_((s).Dtor_verb(), (s).Dtor_url(), (s).Dtor_headers(), false)))
}
func (_static *CompanionStruct_Default___) ForUpload(e Event) bool {
	return ((((e).Is_Chunk()) || ((e).Is_StreamFailed())) && (((e).Dtor_stream()).Is_RequestBody())) || ((e).Is_AeadSealResult())
}
func (_static *CompanionStruct_Default___) AbortUpload(s State, code m_EHBP.Code) _dafny.Tuple {
	return _dafny.TupleOf(Companion_Default___.WithUpload(s, Companion_Upload_.Create_UpDone_()), _dafny.SeqOf(Companion_Action_.Create_Write_(_dafny.SeqOf(), Companion_BodyEnd_.Create_Aborted_(code))))
}
func (_static *CompanionStruct_Default___) Step(s State, e Event) _dafny.Tuple {
	var _pat_let_tv0 = e
	_ = _pat_let_tv0
	if (e).Is_CallerClose() {
		return Companion_Default___.End(s, false, Companion_Action_.Create_Close_(Companion_Stream_.Create_ResponseBody_()))
	} else {
		var _source0 Phase = (s).Dtor_phase()
		_ = _source0
		{
			if _source0.Is_Idle() {
				if (e).Is_Start() {
					return Companion_Default___.StepStart(s, e)
				} else if (e).Is_DiscoverStart() {
					return _dafny.TupleOf(func(_pat_let36_0 State) State {
						return func(_0_dt__update__tmp_h0 State) State {
							return func(_pat_let37_0 Phase) State {
								return func(_1_dt__update_hphase_h0 Phase) State {
									return Companion_State_.Create_State_(_1_dt__update_hphase_h0, (_0_dt__update__tmp_h0).Dtor_origin(), (_0_dt__update__tmp_h0).Dtor_publicKey(), (_0_dt__update__tmp_h0).Dtor_verb(), (_0_dt__update__tmp_h0).Dtor_url(), (_0_dt__update__tmp_h0).Dtor_headers(), (_0_dt__update__tmp_h0).Dtor_generation(), (_0_dt__update__tmp_h0).Dtor_published(), (_0_dt__update__tmp_h0).Dtor_token(), (_0_dt__update__tmp_h0).Dtor_ctx())
								}(_pat_let37_0)
							}(Companion_Phase_.Create_DiscAwaitHead_())
						}(_pat_let36_0)
					}(s), _dafny.SeqOf(Companion_Action_.Create_Send_(_dafny.UnicodeSeqOfUtf8Bytes("GET"), _dafny.Companion_Sequence_.Concatenate(m_EHBP.Companion_Default___.OriginUrl((s).Dtor_origin()), m_EHBP.Companion_Default___.KeysPath()), _dafny.SeqOf(), false)))
				} else {
					return Companion_Default___.Unexpected(s)
				}
			}
		}
		{
			if _source0.Is_AwaitSession() {
				var _2_hasBody bool = _source0.Get_().(Phase_AwaitSession).HasBody
				_ = _2_hasBody
				if !((e).Is_SessionBegun()) {
					return Companion_Default___.Unexpected(s)
				} else {
					var _3_begun State = func(_pat_let38_0 State) State {
						return func(_4_dt__update__tmp_h1 State) State {
							return func(_pat_let39_0 uint64) State {
								return func(_5_dt__update_hgeneration_h0 uint64) State {
									return Companion_State_.Create_State_((_4_dt__update__tmp_h1).Dtor_phase(), (_4_dt__update__tmp_h1).Dtor_origin(), (_4_dt__update__tmp_h1).Dtor_publicKey(), (_4_dt__update__tmp_h1).Dtor_verb(), (_4_dt__update__tmp_h1).Dtor_url(), (_4_dt__update__tmp_h1).Dtor_headers(), _5_dt__update_hgeneration_h0, (_4_dt__update__tmp_h1).Dtor_published(), (_4_dt__update__tmp_h1).Dtor_token(), (_4_dt__update__tmp_h1).Dtor_ctx())
								}(_pat_let39_0)
							}((_pat_let_tv0).Dtor_generation())
						}(_pat_let38_0)
					}(s)
					_ = _3_begun
					if _2_hasBody {
						return _dafny.TupleOf(func(_pat_let40_0 State) State {
							return func(_6_dt__update__tmp_h2 State) State {
								return func(_pat_let41_0 Phase) State {
									return func(_7_dt__update_hphase_h1 Phase) State {
										return Companion_State_.Create_State_(_7_dt__update_hphase_h1, (_6_dt__update__tmp_h2).Dtor_origin(), (_6_dt__update__tmp_h2).Dtor_publicKey(), (_6_dt__update__tmp_h2).Dtor_verb(), (_6_dt__update__tmp_h2).Dtor_url(), (_6_dt__update__tmp_h2).Dtor_headers(), (_6_dt__update__tmp_h2).Dtor_generation(), (_6_dt__update__tmp_h2).Dtor_published(), (_6_dt__update__tmp_h2).Dtor_token(), (_6_dt__update__tmp_h2).Dtor_ctx())
									}(_pat_let41_0)
								}(Companion_Phase_.Create_Peeking_(_dafny.Zero))
							}(_pat_let40_0)
						}(_3_begun), _dafny.SeqOf(Companion_Action_.Create_Read_(Companion_Stream_.Create_RequestBody_())))
					} else {
						return Companion_Default___.SendPlain(_3_begun)
					}
				}
			}
		}
		{
			if _source0.Is_Peeking() {
				var _8_empty _dafny.Int = _source0.Get_().(Phase_Peeking).Empty
				_ = _8_empty
				var _source1 Event = e
				_ = _source1
				{
					if _source1.Is_StreamFailed() {
						var stream0 Stream = _source1.Get_().(Event_StreamFailed).Stream
						_ = stream0
						if stream0.Is_RequestBody() {
							return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("failed to read request body"))
						}
					}
				}
				{
					if _source1.Is_Chunk() {
						var stream1 Stream = _source1.Get_().(Event_Chunk).Stream
						_ = stream1
						if stream1.Is_RequestBody() {
							var _9_data _dafny.Sequence = _source1.Get_().(Event_Chunk).Data
							_ = _9_data
							var _10_eof bool = _source1.Get_().(Event_Chunk).Eof
							_ = _10_eof
							if (_dafny.IntOfUint32((_9_data).Cardinality())).Cmp(Companion_Default___.MaxReadBytes()) > 0 {
								return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("request body chunk too large"))
							} else if (_dafny.IntOfUint32((_9_data).Cardinality())).Sign() == 1 {
								var _let_tmp_rhs0 _dafny.Tuple = Companion_Default___.SenderStart((s).Dtor_publicKey(), m_Kit_Bytes.Companion_Default___.Ascii(m_EHBP.Companion_Default___.HpkeRequestInfo()))
								_ = _let_tmp_rhs0
								var _11_h Hpke = (*(_let_tmp_rhs0).IndexInt(0)).(Hpke)
								_ = _11_h
								var _12_a Action = (*(_let_tmp_rhs0).IndexInt(1)).(Action)
								_ = _12_a
								return _dafny.TupleOf(func(_pat_let42_0 State) State {
									return func(_13_dt__update__tmp_h3 State) State {
										return func(_pat_let43_0 Phase) State {
											return func(_14_dt__update_hphase_h2 Phase) State {
												return Companion_State_.Create_State_(_14_dt__update_hphase_h2, (_13_dt__update__tmp_h3).Dtor_origin(), (_13_dt__update__tmp_h3).Dtor_publicKey(), (_13_dt__update__tmp_h3).Dtor_verb(), (_13_dt__update__tmp_h3).Dtor_url(), (_13_dt__update__tmp_h3).Dtor_headers(), (_13_dt__update__tmp_h3).Dtor_generation(), (_13_dt__update__tmp_h3).Dtor_published(), (_13_dt__update__tmp_h3).Dtor_token(), (_13_dt__update__tmp_h3).Dtor_ctx())
											}(_pat_let43_0)
										}(Companion_Phase_.Create_AwaitSetup_(_9_data, _10_eof, _11_h))
									}(_pat_let42_0)
								}(s), _dafny.SeqOf(_12_a))
							} else if _10_eof {
								return Companion_Default___.SendPlain(s)
							} else if ((_8_empty).Plus(_dafny.One)).Cmp(m_EHBP.Companion_Default___.MaxEmptyReads()) == 0 {
								return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("request body made no progress"))
							} else {
								return _dafny.TupleOf(func(_pat_let44_0 State) State {
									return func(_15_dt__update__tmp_h4 State) State {
										return func(_pat_let45_0 Phase) State {
											return func(_16_dt__update_hphase_h3 Phase) State {
												return Companion_State_.Create_State_(_16_dt__update_hphase_h3, (_15_dt__update__tmp_h4).Dtor_origin(), (_15_dt__update__tmp_h4).Dtor_publicKey(), (_15_dt__update__tmp_h4).Dtor_verb(), (_15_dt__update__tmp_h4).Dtor_url(), (_15_dt__update__tmp_h4).Dtor_headers(), (_15_dt__update__tmp_h4).Dtor_generation(), (_15_dt__update__tmp_h4).Dtor_published(), (_15_dt__update__tmp_h4).Dtor_token(), (_15_dt__update__tmp_h4).Dtor_ctx())
											}(_pat_let45_0)
										}(Companion_Phase_.Create_Peeking_((_8_empty).Plus(_dafny.One)))
									}(_pat_let44_0)
								}(s), _dafny.SeqOf(Companion_Action_.Create_Read_(Companion_Stream_.Create_RequestBody_())))
							}
						}
					}
				}
				{
					return Companion_Default___.Unexpected(s)
				}
			}
		}
		{
			if _source0.Is_AwaitSetup() {
				var _17_first _dafny.Sequence = _source0.Get_().(Phase_AwaitSetup).First
				_ = _17_first
				var _18_firstEof bool = _source0.Get_().(Phase_AwaitSetup).FirstEof
				_ = _18_firstEof
				var _19_h Hpke = _source0.Get_().(Phase_AwaitSetup).Hpke
				_ = _19_h
				var _source2 HpkeOut = Companion_Default___.HpkeStep(_19_h, e)
				_ = _source2
				{
					if _source2.Is_HFailed() {
						var _20_code m_EHBP.Code = _source2.Get_().(HpkeOut_HFailed).Code
						_ = _20_code
						var _21_message _dafny.Sequence = _source2.Get_().(HpkeOut_HFailed).Message
						_ = _21_message
						return Companion_Default___.Abort(s, false, _20_code, _21_message)
					}
				}
				{
					if _source2.Is_HContinue() {
						var _22_next Hpke = _source2.Get_().(HpkeOut_HContinue).H
						_ = _22_next
						var _23_a Action = _source2.Get_().(HpkeOut_HContinue).Action
						_ = _23_a
						return _dafny.TupleOf(func(_pat_let46_0 State) State {
							return func(_24_dt__update__tmp_h5 State) State {
								return func(_pat_let47_0 Phase) State {
									return func(_25_dt__update_hphase_h4 Phase) State {
										return Companion_State_.Create_State_(_25_dt__update_hphase_h4, (_24_dt__update__tmp_h5).Dtor_origin(), (_24_dt__update__tmp_h5).Dtor_publicKey(), (_24_dt__update__tmp_h5).Dtor_verb(), (_24_dt__update__tmp_h5).Dtor_url(), (_24_dt__update__tmp_h5).Dtor_headers(), (_24_dt__update__tmp_h5).Dtor_generation(), (_24_dt__update__tmp_h5).Dtor_published(), (_24_dt__update__tmp_h5).Dtor_token(), (_24_dt__update__tmp_h5).Dtor_ctx())
									}(_pat_let47_0)
								}(Companion_Phase_.Create_AwaitSetup_(_17_first, _18_firstEof, _22_next))
							}(_pat_let46_0)
						}(s), _dafny.SeqOf(_23_a))
					}
				}
				{
					var _26_ctx Ctx = _source2.Get_().(HpkeOut_HReady).Ctx
					_ = _26_ctx
					var _27_enc _dafny.Sequence = _source2.Get_().(HpkeOut_HReady).Enc
					_ = _27_enc
					var _28_job m_Kit_Hkdf.Job = Companion_Default___.ExportJob(_26_ctx, m_Kit_Bytes.Companion_Default___.Ascii(m_EHBP.Companion_Default___.ExportLabel()), m_EHBP.Companion_Default___.ExportLength())
					_ = _28_job
					return _dafny.TupleOf(func(_pat_let48_0 State) State {
						return func(_29_dt__update__tmp_h6 State) State {
							return func(_pat_let49_0 Ctx) State {
								return func(_30_dt__update_hctx_h0 Ctx) State {
									return func(_pat_let50_0 Phase) State {
										return func(_31_dt__update_hphase_h5 Phase) State {
											return Companion_State_.Create_State_(_31_dt__update_hphase_h5, (_29_dt__update__tmp_h6).Dtor_origin(), (_29_dt__update__tmp_h6).Dtor_publicKey(), (_29_dt__update__tmp_h6).Dtor_verb(), (_29_dt__update__tmp_h6).Dtor_url(), (_29_dt__update__tmp_h6).Dtor_headers(), (_29_dt__update__tmp_h6).Dtor_generation(), (_29_dt__update__tmp_h6).Dtor_published(), (_29_dt__update__tmp_h6).Dtor_token(), _30_dt__update_hctx_h0)
										}(_pat_let50_0)
									}(Companion_Phase_.Create_AwaitExport_(_17_first, _18_firstEof, _27_enc, _28_job))
								}(_pat_let49_0)
							}(_26_ctx)
						}(_pat_let48_0)
					}(s), _dafny.SeqOf(Companion_Default___.JobAction(_28_job)))
				}
			}
		}
		{
			if _source0.Is_AwaitExport() {
				var _32_first _dafny.Sequence = _source0.Get_().(Phase_AwaitExport).First
				_ = _32_first
				var _33_firstEof bool = _source0.Get_().(Phase_AwaitExport).FirstEof
				_ = _33_firstEof
				var _34_enc _dafny.Sequence = _source0.Get_().(Phase_AwaitExport).Enc
				_ = _34_enc
				var _35_job m_Kit_Hkdf.Job = _source0.Get_().(Phase_AwaitExport).Job
				_ = _35_job
				if !((e).Is_HmacResult()) {
					return Companion_Default___.Unexpected(s)
				} else {
					var _source3 m_Kit_Hkdf.JobOut = m_Kit_Hkdf.Companion_Default___.JobStep(_35_job, (e).Dtor_mac())
					_ = _source3
					{
						if _source3.Is_JobFailed() {
							var _36_message _dafny.Sequence = _source3.Get_().(m_Kit_Hkdf.JobOut_JobFailed).Message
							_ = _36_message
							return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_HpkeSetupFailed_(), _36_message)
						}
					}
					{
						if _source3.Is_Pending() {
							var _37_next m_Kit_Hkdf.Job = _source3.Get_().(m_Kit_Hkdf.JobOut_Pending).Job
							_ = _37_next
							return _dafny.TupleOf(func(_pat_let51_0 State) State {
								return func(_38_dt__update__tmp_h7 State) State {
									return func(_pat_let52_0 Phase) State {
										return func(_39_dt__update_hphase_h6 Phase) State {
											return Companion_State_.Create_State_(_39_dt__update_hphase_h6, (_38_dt__update__tmp_h7).Dtor_origin(), (_38_dt__update__tmp_h7).Dtor_publicKey(), (_38_dt__update__tmp_h7).Dtor_verb(), (_38_dt__update__tmp_h7).Dtor_url(), (_38_dt__update__tmp_h7).Dtor_headers(), (_38_dt__update__tmp_h7).Dtor_generation(), (_38_dt__update__tmp_h7).Dtor_published(), (_38_dt__update__tmp_h7).Dtor_token(), (_38_dt__update__tmp_h7).Dtor_ctx())
										}(_pat_let52_0)
									}(Companion_Phase_.Create_AwaitExport_(_32_first, _33_firstEof, _34_enc, _37_next))
								}(_pat_let51_0)
							}(s), _dafny.SeqOf(Companion_Default___.JobAction(_37_next)))
						}
					}
					{
						var _40_secret _dafny.Sequence = _source3.Get_().(m_Kit_Hkdf.JobOut_Output).Data
						_ = _40_secret
						if (_dafny.IntOfUint32((_34_enc).Cardinality())).Cmp(m_EHBP.Companion_Default___.RequestEncLength()) != 0 {
							return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_HpkeSetupFailed_(), _dafny.UnicodeSeqOfUtf8Bytes("HPKE sender setup failed"))
						} else if (_dafny.IntOfUint32((_40_secret).Cardinality())).Cmp(m_EHBP.Companion_Default___.ExportLength()) != 0 {
							return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_HpkeSetupFailed_(), _dafny.UnicodeSeqOfUtf8Bytes("HPKE export failed"))
						} else {
							var _41_token m_EHBP.Token = m_EHBP.Companion_Token_.Create_Token_(_40_secret, _34_enc)
							_ = _41_token
							var _42_headers _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate((s).Dtor_headers(), _dafny.SeqOf(_dafny.TupleOf(m_EHBP.Companion_Default___.EncapsulatedKeyHeader(), m_Kit_Hex.Companion_Default___.EncodeHex(_34_enc))))
							_ = _42_headers
							return _dafny.TupleOf(func(_pat_let53_0 State) State {
								return func(_43_dt__update__tmp_h8 State) State {
									return func(_pat_let54_0 m_EHBP.Token) State {
										return func(_44_dt__update_htoken_h0 m_EHBP.Token) State {
											return func(_pat_let55_0 bool) State {
												return func(_45_dt__update_hpublished_h0 bool) State {
													return func(_pat_let56_0 Phase) State {
														return func(_46_dt__update_hphase_h7 Phase) State {
															return Companion_State_.Create_State_(_46_dt__update_hphase_h7, (_43_dt__update__tmp_h8).Dtor_origin(), (_43_dt__update__tmp_h8).Dtor_publicKey(), (_43_dt__update__tmp_h8).Dtor_verb(), (_43_dt__update__tmp_h8).Dtor_url(), (_43_dt__update__tmp_h8).Dtor_headers(), (_43_dt__update__tmp_h8).Dtor_generation(), _45_dt__update_hpublished_h0, _44_dt__update_htoken_h0, (_43_dt__update__tmp_h8).Dtor_ctx())
														}(_pat_let56_0)
													}(Companion_Phase_.Create_Exchanging_(Companion_Upload_.Create_Sealing_(_32_first, uint32(0), _33_firstEof), Companion_Response_.Create_AwaitHead_(true)))
												}(_pat_let55_0)
											}(true)
										}(_pat_let54_0)
									}(_41_token)
								}(_pat_let53_0)
							}(s), _dafny.SeqOf(Companion_Action_.Create_PublishToken_((s).Dtor_generation(), _40_secret, _34_enc), Companion_Action_.Create_Send_((s).Dtor_verb(), (s).Dtor_url(), _42_headers, true), Companion_Default___.SealAction((s).Dtor_ctx(), Companion_Default___.Piece(_32_first, uint32(0), m_Kit_Bytes.Companion_Default___.Min32(uint32((_32_first).Cardinality()), m_EHBP.Companion_Default___.RequestFrameBytes())))))
						}
					}
				}
			}
		}
		{
			if _source0.Is_Exchanging() {
				var _47_up Upload = _source0.Get_().(Phase_Exchanging).Upload
				_ = _47_up
				var _48_rs Response = _source0.Get_().(Phase_Exchanging).Response
				_ = _48_rs
				if Companion_Default___.ForUpload(e) {
					return Companion_Default___.StepUpload(s, _47_up, e)
				} else {
					return Companion_Default___.StepResponse(s, _48_rs, e)
				}
			}
		}
		{
			if _source0.Is_DiscAwaitHead() {
				var _source4 Event = e
				_ = _source4
				{
					if _source4.Is_StreamFailed() {
						var stream2 Stream = _source4.Get_().(Event_StreamFailed).Stream
						_ = stream2
						if stream2.Is_ResponseBody() {
							return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("failed to get server public key"))
						}
					}
				}
				{
					if _source4.Is_ResponseHead() {
						var _49_status _dafny.Int = _source4.Get_().(Event_ResponseHead).Status
						_ = _49_status
						var _50_headers _dafny.Sequence = _source4.Get_().(Event_ResponseHead).Headers
						_ = _50_headers
						var _51_redirected bool = _source4.Get_().(Event_ResponseHead).Redirected
						_ = _51_redirected
						if ((_49_status).Cmp(_dafny.IntOfInt64(100)) < 0) || ((_49_status).Cmp(_dafny.IntOfInt64(599)) > 0) {
							return Companion_Default___.Abort(s, true, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("failed to get server public key"))
						} else {
							var _source5 m_Std_Wrappers.Result = m_EHBP.Companion_Default___.ClassifyDiscovery(m_EHBP.Companion_Head_.Create_Head_(_49_status, _50_headers, _51_redirected))
							_ = _source5
							{
								if _source5.Is_Failure() {
									var error0 m_EHBP.Fault = _source5.Get_().(m_Std_Wrappers.Result_Failure).Error.(m_EHBP.Fault)
									_ = error0
									var _52_code m_EHBP.Code = error0.Get_().(m_EHBP.Fault_Fault).Code
									_ = _52_code
									var _53_message _dafny.Sequence = error0.Get_().(m_EHBP.Fault_Fault).Message
									_ = _53_message
									return Companion_Default___.Abort(s, true, _52_code, _53_message)
								}
							}
							{
								return _dafny.TupleOf(func(_pat_let57_0 State) State {
									return func(_54_dt__update__tmp_h9 State) State {
										return func(_pat_let58_0 Phase) State {
											return func(_55_dt__update_hphase_h8 Phase) State {
												return Companion_State_.Create_State_(_55_dt__update_hphase_h8, (_54_dt__update__tmp_h9).Dtor_origin(), (_54_dt__update__tmp_h9).Dtor_publicKey(), (_54_dt__update__tmp_h9).Dtor_verb(), (_54_dt__update__tmp_h9).Dtor_url(), (_54_dt__update__tmp_h9).Dtor_headers(), (_54_dt__update__tmp_h9).Dtor_generation(), (_54_dt__update__tmp_h9).Dtor_published(), (_54_dt__update__tmp_h9).Dtor_token(), (_54_dt__update__tmp_h9).Dtor_ctx())
											}(_pat_let58_0)
										}(Companion_Phase_.Create_DiscReading_(_dafny.SeqOf()))
									}(_pat_let57_0)
								}(s), _dafny.SeqOf(Companion_Action_.Create_Read_(Companion_Stream_.Create_ResponseBody_())))
							}
						}
					}
				}
				{
					return Companion_Default___.Unexpected(s)
				}
			}
		}
		{
			if _source0.Is_DiscReading() {
				var _56_data _dafny.Sequence = _source0.Get_().(Phase_DiscReading).Data
				_ = _56_data
				var _source6 Event = e
				_ = _source6
				{
					if _source6.Is_StreamFailed() {
						var stream3 Stream = _source6.Get_().(Event_StreamFailed).Stream
						_ = stream3
						if stream3.Is_ResponseBody() {
							return Companion_Default___.Abort(s, true, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("failed to read key configuration"))
						}
					}
				}
				{
					if _source6.Is_Chunk() {
						var stream4 Stream = _source6.Get_().(Event_Chunk).Stream
						_ = stream4
						if stream4.Is_ResponseBody() {
							var _57_chunk _dafny.Sequence = _source6.Get_().(Event_Chunk).Data
							_ = _57_chunk
							var _58_eof bool = _source6.Get_().(Event_Chunk).Eof
							_ = _58_eof
							var _59_grown _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(_56_data, _57_chunk)
							_ = _59_grown
							if ((_dafny.IntOfUint32((_59_grown).Cardinality())).Cmp(m_EHBP.Companion_Default___.MaxKeyConfigBytes()) <= 0) && (!(_58_eof)) {
								return _dafny.TupleOf(func(_pat_let59_0 State) State {
									return func(_60_dt__update__tmp_h10 State) State {
										return func(_pat_let60_0 Phase) State {
											return func(_61_dt__update_hphase_h9 Phase) State {
												return Companion_State_.Create_State_(_61_dt__update_hphase_h9, (_60_dt__update__tmp_h10).Dtor_origin(), (_60_dt__update__tmp_h10).Dtor_publicKey(), (_60_dt__update__tmp_h10).Dtor_verb(), (_60_dt__update__tmp_h10).Dtor_url(), (_60_dt__update__tmp_h10).Dtor_headers(), (_60_dt__update__tmp_h10).Dtor_generation(), (_60_dt__update__tmp_h10).Dtor_published(), (_60_dt__update__tmp_h10).Dtor_token(), (_60_dt__update__tmp_h10).Dtor_ctx())
											}(_pat_let60_0)
										}(Companion_Phase_.Create_DiscReading_(_59_grown))
									}(_pat_let59_0)
								}(s), _dafny.SeqOf(Companion_Action_.Create_Read_(Companion_Stream_.Create_ResponseBody_())))
							} else {
								var _source7 m_Std_Wrappers.Result = m_EHBP.Companion_Default___.ParseConfig(_59_grown)
								_ = _source7
								{
									if _source7.Is_Success() {
										var _62_pk _dafny.Sequence = _source7.Get_().(m_Std_Wrappers.Result_Success).Value.(_dafny.Sequence)
										_ = _62_pk
										return Companion_Default___.End(s, true, Companion_Action_.Create_Discovered_(_62_pk))
									}
								}
								{
									var error1 m_EHBP.Fault = _source7.Get_().(m_Std_Wrappers.Result_Failure).Error.(m_EHBP.Fault)
									_ = error1
									var _63_code m_EHBP.Code = error1.Get_().(m_EHBP.Fault_Fault).Code
									_ = _63_code
									var _64_message _dafny.Sequence = error1.Get_().(m_EHBP.Fault_Fault).Message
									_ = _64_message
									return Companion_Default___.Abort(s, true, _63_code, _64_message)
								}
							}
						}
					}
				}
				{
					return Companion_Default___.Unexpected(s)
				}
			}
		}
		{
			return Companion_Default___.Unexpected(s)
		}
	}
}
func (_static *CompanionStruct_Default___) StepStart(s State, e Event) _dafny.Tuple {
	var _pat_let_tv0 = e
	_ = _pat_let_tv0
	var _pat_let_tv1 = e
	_ = _pat_let_tv1
	var _pat_let_tv2 = e
	_ = _pat_let_tv2
	var _pat_let_tv3 = e
	_ = _pat_let_tv3
	var _0_target m_Std_Wrappers.Result = m_EHBP.Companion_Default___.MakeOrigin((e).Dtor_scheme(), (e).Dtor_host(), (func() m_Std_Wrappers.Option {
		if (e).Dtor_hasPort() {
			return m_Std_Wrappers.Companion_Option_.Create_Some_((e).Dtor_port())
		}
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	})(), (e).Dtor_hasUserinfo())
	_ = _0_target
	var _source0 m_Std_Wrappers.Result = m_EHBP.Companion_Default___.ValidateRequest((s).Dtor_origin(), _0_target, (e).Dtor_headers())
	_ = _source0
	{
		if _source0.Is_Failure() {
			var error0 m_EHBP.Fault = _source0.Get_().(m_Std_Wrappers.Result_Failure).Error.(m_EHBP.Fault)
			_ = error0
			var _1_code m_EHBP.Code = error0.Get_().(m_EHBP.Fault_Fault).Code
			_ = _1_code
			var _2_message _dafny.Sequence = error0.Get_().(m_EHBP.Fault_Fault).Message
			_ = _2_message
			return Companion_Default___.Abort(s, false, _1_code, _2_message)
		}
	}
	{
		return _dafny.TupleOf(func(_pat_let61_0 State) State {
			return func(_3_dt__update__tmp_h0 State) State {
				return func(_pat_let62_0 _dafny.Sequence) State {
					return func(_4_dt__update_hheaders_h0 _dafny.Sequence) State {
						return func(_pat_let63_0 _dafny.Sequence) State {
							return func(_5_dt__update_hurl_h0 _dafny.Sequence) State {
								return func(_pat_let64_0 _dafny.Sequence) State {
									return func(_6_dt__update_hverb_h0 _dafny.Sequence) State {
										return func(_pat_let65_0 Phase) State {
											return func(_7_dt__update_hphase_h0 Phase) State {
												return Companion_State_.Create_State_(_7_dt__update_hphase_h0, (_3_dt__update__tmp_h0).Dtor_origin(), (_3_dt__update__tmp_h0).Dtor_publicKey(), _6_dt__update_hverb_h0, _5_dt__update_hurl_h0, _4_dt__update_hheaders_h0, (_3_dt__update__tmp_h0).Dtor_generation(), (_3_dt__update__tmp_h0).Dtor_published(), (_3_dt__update__tmp_h0).Dtor_token(), (_3_dt__update__tmp_h0).Dtor_ctx())
											}(_pat_let65_0)
										}(Companion_Phase_.Create_AwaitSession_((_pat_let_tv3).Dtor_hasBody()))
									}(_pat_let64_0)
								}((_pat_let_tv2).Dtor_verb())
							}(_pat_let63_0)
						}((_pat_let_tv1).Dtor_url())
					}(_pat_let62_0)
				}(m_EHBP.Companion_Default___.DropFraming((_pat_let_tv0).Dtor_headers()))
			}(_pat_let61_0)
		}(s), _dafny.SeqOf(Companion_Action_.Create_BeginSession_()))
	}
}
func (_static *CompanionStruct_Default___) StepUpload(s State, up Upload, e Event) _dafny.Tuple {
	var _pat_let_tv0 = s
	_ = _pat_let_tv0
	var _source0 Upload = up
	_ = _source0
	{
		if _source0.Is_Sealing() {
			var _0_plaintext _dafny.Sequence = _source0.Get_().(Upload_Sealing).Plaintext
			_ = _0_plaintext
			var _1_offset uint32 = _source0.Get_().(Upload_Sealing).Offset
			_ = _1_offset
			var _2_eof bool = _source0.Get_().(Upload_Sealing).Eof
			_ = _2_eof
			var _3_size uint32 = uint32((_0_plaintext).Cardinality())
			_ = _3_size
			var _4_at uint32 = m_Kit_Bytes.Companion_Default___.Min32(_1_offset, _3_size)
			_ = _4_at
			var _5_n uint32 = m_Kit_Bytes.Companion_Default___.Min32((_3_size)-(func() uint32 { return (_4_at) })(), m_EHBP.Companion_Default___.RequestFrameBytes())
			_ = _5_n
			if !((e).Is_AeadSealResult()) {
				return Companion_Default___.AbortUpload(s, m_EHBP.Companion_Code_.Create_Transport_())
			} else if (_dafny.IntOfUint32(((e).Dtor_ciphertext()).Cardinality())).Cmp((_dafny.IntOfUint32(_5_n)).Plus(m_EHBP.Companion_Default___.AeadTagLength())) != 0 {
				return Companion_Default___.AbortUpload(s, m_EHBP.Companion_Code_.Create_HpkeSetupFailed_())
			} else if (((s).Dtor_ctx()).Dtor_seqNo()) == (Companion_Default___.MaxSeq()) {
				return Companion_Default___.AbortUpload(s, m_EHBP.Companion_Code_.Create_SequenceOverflow_())
			} else {
				var _6_bumped State = func(_pat_let66_0 State) State {
					return func(_7_dt__update__tmp_h0 State) State {
						return func(_pat_let67_0 Ctx) State {
							return func(_8_dt__update_hctx_h0 Ctx) State {
								return Companion_State_.Create_State_((_7_dt__update__tmp_h0).Dtor_phase(), (_7_dt__update__tmp_h0).Dtor_origin(), (_7_dt__update__tmp_h0).Dtor_publicKey(), (_7_dt__update__tmp_h0).Dtor_verb(), (_7_dt__update__tmp_h0).Dtor_url(), (_7_dt__update__tmp_h0).Dtor_headers(), (_7_dt__update__tmp_h0).Dtor_generation(), (_7_dt__update__tmp_h0).Dtor_published(), (_7_dt__update__tmp_h0).Dtor_token(), _8_dt__update_hctx_h0)
							}(_pat_let67_0)
						}(Companion_Default___.Bump((_pat_let_tv0).Dtor_ctx()))
					}(_pat_let66_0)
				}(s)
				_ = _6_bumped
				var _9_next uint32 = (_4_at) + (_5_n)
				_ = _9_next
				if (_9_next) < (_3_size) {
					return _dafny.TupleOf(Companion_Default___.WithUpload(_6_bumped, Companion_Upload_.Create_Sealing_(_0_plaintext, _9_next, _2_eof)), _dafny.Companion_Sequence_.Concatenate(Companion_Default___.FrameWrites((e).Dtor_ciphertext(), Companion_BodyEnd_.Create_More_()), _dafny.SeqOf(Companion_Default___.SealAction((_6_bumped).Dtor_ctx(), Companion_Default___.Piece(_0_plaintext, _9_next, m_Kit_Bytes.Companion_Default___.Min32((_3_size)-(func() uint32 { return (_9_next) })(), m_EHBP.Companion_Default___.RequestFrameBytes()))))))
				} else if _2_eof {
					return _dafny.TupleOf(Companion_Default___.WithUpload(_6_bumped, Companion_Upload_.Create_UpDone_()), Companion_Default___.FrameWrites((e).Dtor_ciphertext(), Companion_BodyEnd_.Create_Last_()))
				} else {
					return _dafny.TupleOf(Companion_Default___.WithUpload(_6_bumped, Companion_Upload_.Create_UpReading_(_dafny.Zero)), _dafny.Companion_Sequence_.Concatenate(Companion_Default___.FrameWrites((e).Dtor_ciphertext(), Companion_BodyEnd_.Create_More_()), _dafny.SeqOf(Companion_Action_.Create_Read_(Companion_Stream_.Create_RequestBody_()))))
				}
			}
		}
	}
	{
		if _source0.Is_UpReading() {
			var _10_empty _dafny.Int = _source0.Get_().(Upload_UpReading).Empty
			_ = _10_empty
			var _source1 Event = e
			_ = _source1
			{
				if _source1.Is_StreamFailed() {
					var stream0 Stream = _source1.Get_().(Event_StreamFailed).Stream
					_ = stream0
					if stream0.Is_RequestBody() {
						return Companion_Default___.AbortUpload(s, m_EHBP.Companion_Code_.Create_Transport_())
					}
				}
			}
			{
				if _source1.Is_Chunk() {
					var stream1 Stream = _source1.Get_().(Event_Chunk).Stream
					_ = stream1
					if stream1.Is_RequestBody() {
						var _11_data _dafny.Sequence = _source1.Get_().(Event_Chunk).Data
						_ = _11_data
						var _12_eof bool = _source1.Get_().(Event_Chunk).Eof
						_ = _12_eof
						if (_dafny.IntOfUint32((_11_data).Cardinality())).Cmp(Companion_Default___.MaxReadBytes()) > 0 {
							return Companion_Default___.AbortUpload(s, m_EHBP.Companion_Code_.Create_Transport_())
						} else if (_dafny.IntOfUint32((_11_data).Cardinality())).Sign() == 1 {
							return _dafny.TupleOf(Companion_Default___.WithUpload(s, Companion_Upload_.Create_Sealing_(_11_data, uint32(0), _12_eof)), _dafny.SeqOf(Companion_Default___.SealAction((s).Dtor_ctx(), Companion_Default___.Piece(_11_data, uint32(0), m_Kit_Bytes.Companion_Default___.Min32(uint32((_11_data).Cardinality()), m_EHBP.Companion_Default___.RequestFrameBytes())))))
						} else if _12_eof {
							return _dafny.TupleOf(Companion_Default___.WithUpload(s, Companion_Upload_.Create_UpDone_()), _dafny.SeqOf(Companion_Action_.Create_Write_(_dafny.SeqOf(), Companion_BodyEnd_.Create_Last_())))
						} else if ((_10_empty).Plus(_dafny.One)).Cmp(m_EHBP.Companion_Default___.MaxEmptyReads()) == 0 {
							return Companion_Default___.AbortUpload(s, m_EHBP.Companion_Code_.Create_Transport_())
						} else {
							return _dafny.TupleOf(Companion_Default___.WithUpload(s, Companion_Upload_.Create_UpReading_((_10_empty).Plus(_dafny.One))), _dafny.SeqOf(Companion_Action_.Create_Read_(Companion_Stream_.Create_RequestBody_())))
						}
					}
				}
			}
			{
				return Companion_Default___.AbortUpload(s, m_EHBP.Companion_Code_.Create_Transport_())
			}
		}
	}
	{
		return Companion_Default___.AbortUpload(s, m_EHBP.Companion_Code_.Create_Transport_())
	}
}
func (_static *CompanionStruct_Default___) StepResponse(s State, rs Response, e Event) _dafny.Tuple {
	var _source0 Response = rs
	_ = _source0
	{
		if _source0.Is_AwaitHead() {
			var _0_encrypted bool = _source0.Get_().(Response_AwaitHead).Encrypted
			_ = _0_encrypted
			var _source1 Event = e
			_ = _source1
			{
				if _source1.Is_StreamFailed() {
					var stream0 Stream = _source1.Get_().(Event_StreamFailed).Stream
					_ = stream0
					if stream0.Is_ResponseBody() {
						return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("failed to make request"))
					}
				}
			}
			{
				if _source1.Is_ResponseHead() {
					var _1_status _dafny.Int = _source1.Get_().(Event_ResponseHead).Status
					_ = _1_status
					var _2_headers _dafny.Sequence = _source1.Get_().(Event_ResponseHead).Headers
					_ = _2_headers
					var _3_redirected bool = _source1.Get_().(Event_ResponseHead).Redirected
					_ = _3_redirected
					if (!(_3_redirected)) && (((_1_status).Cmp(_dafny.IntOfInt64(100)) < 0) || ((_1_status).Cmp(_dafny.IntOfInt64(599)) > 0)) {
						return Companion_Default___.Abort(s, true, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("transport reported an impossible status"))
					} else {
						var _source2 m_EHBP.Disposition = m_EHBP.Companion_Default___.Classify(_0_encrypted, m_EHBP.Companion_Head_.Create_Head_(_1_status, _2_headers, _3_redirected))
						_ = _source2
						{
							if _source2.Is_Passthrough() {
								return Companion_Default___.End(s, false, Companion_Action_.Create_Passthrough_(_1_status, _2_headers, _dafny.SeqOf()))
							}
						}
						{
							if _source2.Is_Refuse() {
								var _4_code m_EHBP.Code = _source2.Get_().(m_EHBP.Disposition_Refuse).Code
								_ = _4_code
								var _5_message _dafny.Sequence = _source2.Get_().(m_EHBP.Disposition_Refuse).Message
								_ = _5_message
								return Companion_Default___.Abort(s, true, _4_code, _5_message)
							}
						}
						{
							if _source2.Is_NeedProblemBody() {
								return _dafny.TupleOf(Companion_Default___.WithResponse(s, Companion_Response_.Create_ProblemReading_(_1_status, _2_headers, _dafny.SeqOf())), _dafny.SeqOf(Companion_Action_.Create_Read_(Companion_Stream_.Create_ResponseBody_())))
							}
						}
						{
							var _6_nonce _dafny.Sequence = _source2.Get_().(m_EHBP.Disposition_Decrypt).Nonce
							_ = _6_nonce
							var _7_requireFrame bool = _source2.Get_().(m_EHBP.Disposition_Decrypt).RequireFrame
							_ = _7_requireFrame
							if !(m_EHBP.Companion_Default___.ValidToken((s).Dtor_token())) {
								return Companion_Default___.Abort(s, true, m_EHBP.Companion_Code_.Create_InvalidInput_(), _dafny.UnicodeSeqOfUtf8Bytes("token fields must be 32 bytes"))
							} else {
								var _let_tmp_rhs0 _dafny.Tuple = Companion_Default___.RespKdfStart(((s).Dtor_token()).Dtor_requestEnc(), _6_nonce, ((s).Dtor_token()).Dtor_exportedSecret())
								_ = _let_tmp_rhs0
								var _8_k RespKdf = (*(_let_tmp_rhs0).IndexInt(0)).(RespKdf)
								_ = _8_k
								var _9_a Action = (*(_let_tmp_rhs0).IndexInt(1)).(Action)
								_ = _9_a
								return _dafny.TupleOf(Companion_Default___.WithResponse(s, Companion_Response_.Create_AwaitKeys_(_1_status, _2_headers, _7_requireFrame, _8_k)), _dafny.SeqOf(_9_a))
							}
						}
					}
				}
			}
			{
				return Companion_Default___.Unexpected(s)
			}
		}
	}
	{
		if _source0.Is_ProblemReading() {
			var _10_status _dafny.Int = _source0.Get_().(Response_ProblemReading).Status
			_ = _10_status
			var _11_headers _dafny.Sequence = _source0.Get_().(Response_ProblemReading).Headers
			_ = _11_headers
			var _12_data _dafny.Sequence = _source0.Get_().(Response_ProblemReading).Data
			_ = _12_data
			var _source3 Event = e
			_ = _source3
			{
				if _source3.Is_StreamFailed() {
					var stream1 Stream = _source3.Get_().(Event_StreamFailed).Stream
					_ = stream1
					if stream1.Is_ResponseBody() {
						return Companion_Default___.Abort(s, true, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("failed to read problem response"))
					}
				}
			}
			{
				if _source3.Is_Chunk() {
					var stream2 Stream = _source3.Get_().(Event_Chunk).Stream
					_ = stream2
					if stream2.Is_ResponseBody() {
						var _13_chunk _dafny.Sequence = _source3.Get_().(Event_Chunk).Data
						_ = _13_chunk
						var _14_eof bool = _source3.Get_().(Event_Chunk).Eof
						_ = _14_eof
						var _15_grown _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(_12_data, _13_chunk)
						_ = _15_grown
						if ((_dafny.IntOfUint32((_15_grown).Cardinality())).Cmp((m_EHBP.Companion_Default___.MaxProblemBytes()).Plus(_dafny.One)) <= 0) && (!(_14_eof)) {
							return _dafny.TupleOf(Companion_Default___.WithResponse(s, Companion_Response_.Create_ProblemReading_(_10_status, _11_headers, _15_grown)), _dafny.SeqOf(Companion_Action_.Create_Read_(Companion_Stream_.Create_ResponseBody_())))
						} else {
							var _16_oversized bool = (_dafny.IntOfUint32((_15_grown).Cardinality())).Cmp(m_EHBP.Companion_Default___.MaxProblemBytes()) > 0
							_ = _16_oversized
							var _let_tmp_rhs1 _dafny.Tuple = (func() _dafny.Tuple {
								if _16_oversized {
									return _dafny.TupleOf(false, m_Std_Wrappers.Companion_Option_.Create_None_(), m_Std_Wrappers.Companion_Option_.Create_None_())
								}
								return Companion_Default___.ParseProblem(_15_grown)
							})()
							_ = _let_tmp_rhs1
							var _17_isObject bool = (*(_let_tmp_rhs1).IndexInt(0)).(bool)
							_ = _17_isObject
							var _18_typeValue m_Std_Wrappers.Option = (*(_let_tmp_rhs1).IndexInt(1)).(m_Std_Wrappers.Option)
							_ = _18_typeValue
							var _19_title m_Std_Wrappers.Option = (*(_let_tmp_rhs1).IndexInt(2)).(m_Std_Wrappers.Option)
							_ = _19_title
							var _20_d m_EHBP.Disposition = m_EHBP.Companion_Default___.ClassifyProblem(_16_oversized, _17_isObject, _18_typeValue, _19_title)
							_ = _20_d
							if (_20_d).Is_Refuse() {
								return Companion_Default___.Abort(s, true, (_20_d).Dtor_code(), (_20_d).Dtor_message())
							} else {
								return Companion_Default___.End(s, false, Companion_Action_.Create_Passthrough_(_10_status, _11_headers, _15_grown))
							}
						}
					}
				}
			}
			{
				return Companion_Default___.Unexpected(s)
			}
		}
	}
	{
		if _source0.Is_AwaitKeys() {
			var _21_status _dafny.Int = _source0.Get_().(Response_AwaitKeys).Status
			_ = _21_status
			var _22_headers _dafny.Sequence = _source0.Get_().(Response_AwaitKeys).Headers
			_ = _22_headers
			var _23_requireFrame bool = _source0.Get_().(Response_AwaitKeys).RequireFrame
			_ = _23_requireFrame
			var _24_kdf RespKdf = _source0.Get_().(Response_AwaitKeys).Kdf
			_ = _24_kdf
			if !((e).Is_HmacResult()) {
				return Companion_Default___.Abort(s, true, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("unexpected event"))
			} else {
				var _source4 RespKdfOut = Companion_Default___.RespKdfStep(_24_kdf, (e).Dtor_mac())
				_ = _source4
				{
					if _source4.Is_KFailed() {
						var _25_message _dafny.Sequence = _source4.Get_().(RespKdfOut_KFailed).Message
						_ = _25_message
						return Companion_Default___.Abort(s, true, m_EHBP.Companion_Code_.Create_HpkeSetupFailed_(), _25_message)
					}
				}
				{
					if _source4.Is_KContinue() {
						var _26_next RespKdf = _source4.Get_().(RespKdfOut_KContinue).K
						_ = _26_next
						var _27_a Action = _source4.Get_().(RespKdfOut_KContinue).Action
						_ = _27_a
						return _dafny.TupleOf(Companion_Default___.WithResponse(s, Companion_Response_.Create_AwaitKeys_(_21_status, _22_headers, _23_requireFrame, _26_next)), _dafny.SeqOf(_27_a))
					}
				}
				{
					var _28_ctx Ctx = _source4.Get_().(RespKdfOut_KReady).Ctx
					_ = _28_ctx
					return _dafny.TupleOf(Companion_Default___.WithResponse(s, Companion_Response_.Create_Body_(_28_ctx, Companion_Dec_.Create_Dec_(_dafny.SeqOf(), uint64(0), false, _23_requireFrame), false)), _dafny.SeqOf(Companion_Action_.Create_Done_(_21_status, m_EHBP.Companion_Default___.DropFraming(_22_headers))))
				}
			}
		}
	}
	{
		if _source0.Is_Body() {
			var _29_keys Ctx = _source0.Get_().(Response_Body).Keys
			_ = _29_keys
			var _30_dec Dec = _source0.Get_().(Response_Body).Dec
			_ = _30_dec
			var _31_done bool = _source0.Get_().(Response_Body).Done
			_ = _31_done
			if !((e).Is_CallerRead()) {
				return Companion_Default___.Unexpected(s)
			} else if _31_done {
				return Companion_Default___.End(s, false, Companion_Action_.Create_Finished_())
			} else {
				return _dafny.TupleOf(Companion_Default___.WithResponse(s, Companion_Response_.Create_BodyReading_(_29_keys, _30_dec)), _dafny.SeqOf(Companion_Action_.Create_Read_(Companion_Stream_.Create_ResponseBody_())))
			}
		}
	}
	{
		if _source0.Is_BodyReading() {
			var _32_keys Ctx = _source0.Get_().(Response_BodyReading).Keys
			_ = _32_keys
			var _33_dec Dec = _source0.Get_().(Response_BodyReading).Dec
			_ = _33_dec
			var _source5 Event = e
			_ = _source5
			{
				if _source5.Is_StreamFailed() {
					var stream3 Stream = _source5.Get_().(Event_StreamFailed).Stream
					_ = stream3
					if stream3.Is_ResponseBody() {
						return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_FramingTruncated_(), _dafny.UnicodeSeqOfUtf8Bytes("response body failed"))
					}
				}
			}
			{
				if _source5.Is_Chunk() {
					var stream4 Stream = _source5.Get_().(Event_Chunk).Stream
					_ = stream4
					if stream4.Is_ResponseBody() {
						var _34_data _dafny.Sequence = _source5.Get_().(Event_Chunk).Data
						_ = _34_data
						var _35_eof bool = _source5.Get_().(Event_Chunk).Eof
						_ = _35_eof
						if (_dafny.IntOfUint32((_34_data).Cardinality())).Cmp(Companion_Default___.MaxReadBytes()) > 0 {
							return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_Transport_(), _dafny.UnicodeSeqOfUtf8Bytes("response body chunk too large"))
						} else {
							var _let_tmp_rhs2 _dafny.Tuple = Companion_Default___.Push(_33_dec, _34_data)
							_ = _let_tmp_rhs2
							var _36_frames _dafny.Sequence = (*(_let_tmp_rhs2).IndexInt(0)).(_dafny.Sequence)
							_ = _36_frames
							var _37_next Dec = (*(_let_tmp_rhs2).IndexInt(1)).(Dec)
							_ = _37_next
							var _38_err m_Std_Wrappers.Option = (*(_let_tmp_rhs2).IndexInt(2)).(m_Std_Wrappers.Option)
							_ = _38_err
							if (_38_err).Is_Some() {
								return Companion_Default___.Abort(s, false, (_38_err).Dtor_value().(m_EHBP.Code), _dafny.UnicodeSeqOfUtf8Bytes("invalid response framing"))
							} else {
								return Companion_Default___.OpenNext(s, _32_keys, _37_next, _36_frames, _dafny.SeqOf(), _35_eof)
							}
						}
					}
				}
			}
			{
				return Companion_Default___.Unexpected(s)
			}
		}
	}
	{
		if _source0.Is_Opening() {
			var _39_keys Ctx = _source0.Get_().(Response_Opening).Keys
			_ = _39_keys
			var _40_dec Dec = _source0.Get_().(Response_Opening).Dec
			_ = _40_dec
			var _41_frames _dafny.Sequence = _source0.Get_().(Response_Opening).Frames
			_ = _41_frames
			var _42_chunks _dafny.Sequence = _source0.Get_().(Response_Opening).Chunks
			_ = _42_chunks
			var _43_eof bool = _source0.Get_().(Response_Opening).Eof
			_ = _43_eof
			if (!((e).Is_AeadOpenResult())) || ((_dafny.IntOfUint32((_41_frames).Cardinality())).Sign() == 0) {
				return Companion_Default___.Unexpected(s)
			} else if !((e).Dtor_ok()) {
				return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_AeadDecryptFailed_(), _dafny.UnicodeSeqOfUtf8Bytes("frame failed to authenticate"))
			} else if ((_dafny.IntOfUint32(((e).Dtor_plaintext()).Cardinality())).Plus(m_EHBP.Companion_Default___.AeadTagLength())).Cmp(_dafny.IntOfUint32((((_41_frames).Select(0).(m_EHBP.Framed)).Dtor_ciphertext()).Cardinality())) != 0 {
				return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_AeadDecryptFailed_(), _dafny.UnicodeSeqOfUtf8Bytes("AEAD returned the wrong length"))
			} else {
				return Companion_Default___.OpenNext(s, _39_keys, _40_dec, (_41_frames).Drop(1), (func() _dafny.Sequence {
					if (_dafny.IntOfUint32(((e).Dtor_plaintext()).Cardinality())).Sign() == 1 {
						return _dafny.Companion_Sequence_.Concatenate(_42_chunks, _dafny.SeqOf((e).Dtor_plaintext()))
					}
					return _42_chunks
				})(), _43_eof)
			}
		}
	}
	{
		return Companion_Default___.Unexpected(s)
	}
}
func (_static *CompanionStruct_Default___) Emits(chunks _dafny.Sequence) _dafny.Sequence {
	return _dafny.SeqCreate((_dafny.IntOfUint32((chunks).Cardinality())).Uint32(), func(coer7 func(_dafny.Int) Action) func(_dafny.Int) interface{} {
		return func(arg7 _dafny.Int) interface{} {
			return coer7(arg7)
		}
	}((func(_0_chunks _dafny.Sequence) func(_dafny.Int) Action {
		return func(_1_i _dafny.Int) Action {
			return Companion_Action_.Create_EmitPlaintext_((_0_chunks).Select((_1_i).Uint32()).(_dafny.Sequence))
		}
	})(chunks)))
}
func (_static *CompanionStruct_Default___) OpenNext(s State, keys Ctx, dec Dec, frames _dafny.Sequence, chunks _dafny.Sequence, eof bool) _dafny.Tuple {
	if (_dafny.IntOfUint32((frames).Cardinality())).Sign() == 1 {
		if (_dafny.IntOfUint32((((frames).Select(0).(m_EHBP.Framed)).Dtor_ciphertext()).Cardinality())).Cmp(m_EHBP.Companion_Default___.AeadTagLength()) < 0 {
			return Companion_Default___.Abort(s, false, m_EHBP.Companion_Code_.Create_AeadDecryptFailed_(), _dafny.UnicodeSeqOfUtf8Bytes("frame shorter than the AEAD tag"))
		} else {
			return _dafny.TupleOf(Companion_Default___.WithResponse(s, Companion_Response_.Create_Opening_(keys, dec, frames, chunks, eof)), _dafny.SeqOf(Companion_Action_.Create_AeadOpen_((keys).Dtor_key(), m_EHBP.Companion_Default___.ComputeNonce((keys).Dtor_baseNonce(), ((frames).Select(0).(m_EHBP.Framed)).Dtor_seqNo()), ((frames).Select(0).(m_EHBP.Framed)).Dtor_ciphertext())))
		}
	} else if eof {
		var _source0 m_Std_Wrappers.Option = Companion_Default___.Finish(dec)
		_ = _source0
		{
			if _source0.Is_Some() {
				var _0_code m_EHBP.Code = _source0.Get_().(m_Std_Wrappers.Option_Some).Value.(m_EHBP.Code)
				_ = _0_code
				return Companion_Default___.Abort(s, false, _0_code, _dafny.UnicodeSeqOfUtf8Bytes("truncated response frame"))
			}
		}
		{
			if (_dafny.IntOfUint32((chunks).Cardinality())).Sign() == 1 {
				return _dafny.TupleOf(Companion_Default___.WithResponse(s, Companion_Response_.Create_Body_(keys, dec, true)), Companion_Default___.Emits(chunks))
			} else {
				return Companion_Default___.End(s, false, Companion_Action_.Create_Finished_())
			}
		}
	} else if (_dafny.IntOfUint32((chunks).Cardinality())).Sign() == 1 {
		return _dafny.TupleOf(Companion_Default___.WithResponse(s, Companion_Response_.Create_Body_(keys, dec, false)), Companion_Default___.Emits(chunks))
	} else {
		return _dafny.TupleOf(Companion_Default___.WithResponse(s, Companion_Response_.Create_BodyReading_(keys, dec)), _dafny.SeqOf(Companion_Action_.Create_Read_(Companion_Stream_.Create_ResponseBody_())))
	}
}
func (_static *CompanionStruct_Default___) FromHex(s _dafny.Sequence) _dafny.Sequence {
	var _source0 m_Std_Wrappers.Option = m_Kit_Hex.Companion_Default___.DecodeHex(s)
	_ = _source0
	{
		if _source0.Is_Some() {
			var _0_b _dafny.Sequence = _source0.Get_().(m_Std_Wrappers.Option_Some).Value.(_dafny.Sequence)
			_ = _0_b
			return _0_b
		}
	}
	{
		return _dafny.SeqOf()
	}
}
func (_static *CompanionStruct_Default___) SelfCheckJudge(results _dafny.Sequence) _dafny.Sequence {
	if (_dafny.IntOfUint32((results).Cardinality())).Cmp(_dafny.IntOfUint32((Companion_Default___.SelfCheckActions()).Cardinality())) != 0 {
		return _dafny.SeqOf(_dafny.UnicodeSeqOfUtf8Bytes("self-check: wrong number of results"))
	} else {
		return _dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate((func() _dafny.Sequence {
			if !((results).Select(0).(Event)).Equals(Companion_Event_.Create_HmacResult_(Companion_Default___.HmacTag())) {
				return _dafny.SeqOf(_dafny.UnicodeSeqOfUtf8Bytes("HmacSha256: RFC 4231 test case 1"))
			}
			return _dafny.SeqOf()
		})(), (func() _dafny.Sequence {
			if !((results).Select(1).(Event)).Equals(Companion_Event_.Create_X25519Result_(Companion_Default___.AlicePk())) {
				return _dafny.SeqOf(_dafny.UnicodeSeqOfUtf8Bytes("X25519: RFC 7748 base point"))
			}
			return _dafny.SeqOf()
		})()), (func() _dafny.Sequence {
			if !((results).Select(2).(Event)).Equals(Companion_Event_.Create_X25519Result_(Companion_Default___.AliceBobShared())) {
				return _dafny.SeqOf(_dafny.UnicodeSeqOfUtf8Bytes("X25519: RFC 7748 shared secret"))
			}
			return _dafny.SeqOf()
		})()), (func() _dafny.Sequence {
			if !((results).Select(3).(Event)).Equals(Companion_Event_.Create_AeadSealResult_(Companion_Default___.GcmCt())) {
				return _dafny.SeqOf(_dafny.UnicodeSeqOfUtf8Bytes("AeadSeal: known answer"))
			}
			return _dafny.SeqOf()
		})()), (func() _dafny.Sequence {
			if !((results).Select(4).(Event)).Equals(Companion_Event_.Create_AeadOpenResult_(true, m_Kit_Bytes.Companion_Default___.Ascii(_dafny.UnicodeSeqOfUtf8Bytes("ehbp")))) {
				return _dafny.SeqOf(_dafny.UnicodeSeqOfUtf8Bytes("AeadOpen: known answer"))
			}
			return _dafny.SeqOf()
		})()), (func() _dafny.Sequence {
			if (!(((results).Select(5).(Event)).Is_AeadOpenResult())) || (((results).Select(5).(Event)).Dtor_ok()) {
				return _dafny.SeqOf(_dafny.UnicodeSeqOfUtf8Bytes("AeadOpen: accepted a tampered tag"))
			}
			return _dafny.SeqOf()
		})()), (func() _dafny.Sequence {
			if (!(((results).Select(6).(Event)).Is_AeadOpenResult())) || (((results).Select(6).(Event)).Dtor_ok()) {
				return _dafny.SeqOf(_dafny.UnicodeSeqOfUtf8Bytes("AeadOpen: accepted a frame shorter than the tag"))
			}
			return _dafny.SeqOf()
		})()), (func() _dafny.Sequence {
			if (((!(((results).Select(7).(Event)).Is_RandomResult())) || (!(((results).Select(8).(Event)).Is_RandomResult()))) || ((_dafny.IntOfUint32((((results).Select(7).(Event)).Dtor_data()).Cardinality())).Cmp(_dafny.IntOfInt64(32)) != 0)) || ((_dafny.IntOfUint32((((results).Select(8).(Event)).Dtor_data()).Cardinality())).Cmp(_dafny.IntOfInt64(32)) != 0) {
				return _dafny.SeqOf(_dafny.UnicodeSeqOfUtf8Bytes("RandomBytes: length"))
			}
			return _dafny.SeqOf()
		})()), (func() _dafny.Sequence {
			if ((results).Select(7).(Event)).Equals((results).Select(8).(Event)) {
				return _dafny.SeqOf(_dafny.UnicodeSeqOfUtf8Bytes("RandomBytes: repeated output"))
			}
			return _dafny.SeqOf()
		})())
	}
}
func (_static *CompanionStruct_Default___) HpkeVersion() _dafny.Sequence {
	return m_Kit_Bytes.Companion_Default___.Ascii(_dafny.UnicodeSeqOfUtf8Bytes("HPKE-v1"))
}
func (_static *CompanionStruct_Default___) BasePoint() _dafny.Sequence {
	return _dafny.Companion_Sequence_.Concatenate(_dafny.SeqOf(uint8(9)), m_Std_Collections_Seq.Companion_Default___.Repeat(uint8(0), _dafny.IntOfInt64(31)))
}
func (_static *CompanionStruct_Default___) KemSuiteId() _dafny.Sequence {
	return _dafny.Companion_Sequence_.Concatenate(m_Kit_Bytes.Companion_Default___.Ascii(_dafny.UnicodeSeqOfUtf8Bytes("KEM")), m_Kit_Bytes.Companion_Default___.BE16(m_EHBP.Companion_Default___.KemX25519()))
}
func (_static *CompanionStruct_Default___) HpkeSuiteId() _dafny.Sequence {
	return _dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(m_Kit_Bytes.Companion_Default___.Ascii(_dafny.UnicodeSeqOfUtf8Bytes("HPKE")), m_Kit_Bytes.Companion_Default___.BE16(m_EHBP.Companion_Default___.KemX25519())), m_Kit_Bytes.Companion_Default___.BE16(m_EHBP.Companion_Default___.KdfHkdfSha256())), m_Kit_Bytes.Companion_Default___.BE16(m_EHBP.Companion_Default___.AeadAes256Gcm()))
}
func (_static *CompanionStruct_Default___) MaxSeq() uint64 {
	return uint64(18446744073709551615)
}
func (_static *CompanionStruct_Default___) NewSession() SessionStore {
	return Companion_SessionStore_.Create_SessionStore_(uint64(0), m_Std_Wrappers.Companion_Option_.Create_None_())
}
func (_static *CompanionStruct_Default___) NoCtx() Ctx {
	return Companion_Ctx_.Create_Ctx_(m_Std_Collections_Seq.Companion_Default___.Repeat(uint8(0), _dafny.IntOfInt64(32)), m_Std_Collections_Seq.Companion_Default___.Repeat(uint8(0), _dafny.IntOfInt64(12)), _dafny.SeqOf(), uint64(0))
}
func (_static *CompanionStruct_Default___) MaxReadBytes() _dafny.Int {
	return _dafny.IntOfInt64(4294967295)
}
func (_static *CompanionStruct_Default___) NoOrigin() m_EHBP.Origin {
	return m_EHBP.Companion_Origin_.Create_Origin_(_dafny.UnicodeSeqOfUtf8Bytes("https"), _dafny.UnicodeSeqOfUtf8Bytes(""), _dafny.IntOfInt64(443))
}
func (_static *CompanionStruct_Default___) GcmCt() _dafny.Sequence {
	return Companion_Default___.FromHex(_dafny.UnicodeSeqOfUtf8Bytes("226ab46b72d4be2b87fabbe9dbe0bfc2adbce017"))
}
func (_static *CompanionStruct_Default___) AliceSk() _dafny.Sequence {
	return Companion_Default___.FromHex(_dafny.UnicodeSeqOfUtf8Bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
}
func (_static *CompanionStruct_Default___) AlicePk() _dafny.Sequence {
	return Companion_Default___.FromHex(_dafny.UnicodeSeqOfUtf8Bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
}
func (_static *CompanionStruct_Default___) BobPk() _dafny.Sequence {
	return Companion_Default___.FromHex(_dafny.UnicodeSeqOfUtf8Bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
}
func (_static *CompanionStruct_Default___) AliceBobShared() _dafny.Sequence {
	return Companion_Default___.FromHex(_dafny.UnicodeSeqOfUtf8Bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"))
}
func (_static *CompanionStruct_Default___) HmacTag() _dafny.Sequence {
	return Companion_Default___.FromHex(_dafny.UnicodeSeqOfUtf8Bytes("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"))
}
func (_static *CompanionStruct_Default___) HmacKey() _dafny.Sequence {
	return m_Std_Collections_Seq.Companion_Default___.Repeat(uint8(11), _dafny.IntOfInt64(20))
}
func (_static *CompanionStruct_Default___) GcmKey() _dafny.Sequence {
	return m_Kit_Bytes.Companion_Default___.Iota(_dafny.IntOfInt64(32))
}
func (_static *CompanionStruct_Default___) GcmNonce() _dafny.Sequence {
	return m_Kit_Bytes.Companion_Default___.Iota(_dafny.IntOfInt64(12))
}
func (_static *CompanionStruct_Default___) SelfCheckActions() _dafny.Sequence {
	return _dafny.SeqOf(Companion_Action_.Create_HmacSha256_(Companion_Default___.HmacKey(), m_Kit_Bytes.Companion_Default___.Ascii(_dafny.UnicodeSeqOfUtf8Bytes("Hi There"))), Companion_Action_.Create_X25519_(Companion_Default___.AliceSk(), Companion_Default___.BasePoint()), Companion_Action_.Create_X25519_(Companion_Default___.AliceSk(), Companion_Default___.BobPk()), Companion_Action_.Create_AeadSeal_(Companion_Default___.GcmKey(), Companion_Default___.GcmNonce(), m_Kit_Bytes.Companion_Default___.Ascii(_dafny.UnicodeSeqOfUtf8Bytes("ehbp"))), Companion_Action_.Create_AeadOpen_(Companion_Default___.GcmKey(), Companion_Default___.GcmNonce(), Companion_Default___.GcmCt()), Companion_Action_.Create_AeadOpen_(Companion_Default___.GcmKey(), Companion_Default___.GcmNonce(), _dafny.Companion_Sequence_.Concatenate((Companion_Default___.GcmCt()).Take(((_dafny.IntOfUint32((Companion_Default___.GcmCt()).Cardinality())).Minus(_dafny.One)).Uint32()), _dafny.SeqOf(uint8((uint8((Companion_Default___.GcmCt()).Select(((_dafny.IntOfUint32((Companion_Default___.GcmCt()).Cardinality())).Minus(_dafny.One)).Uint32()).(uint8)))^(uint8(1)))))), Companion_Action_.Create_AeadOpen_(Companion_Default___.GcmKey(), Companion_Default___.GcmNonce(), (Companion_Default___.GcmCt()).Take(8)), Companion_Action_.Create_RandomBytes_(_dafny.IntOfInt64(32)), Companion_Action_.Create_RandomBytes_(_dafny.IntOfInt64(32)))
}

// End of class Default__

// Definition of datatype Stream
type Stream struct {
	Data_Stream_
}

func (_this Stream) Get_() Data_Stream_ {
	return _this.Data_Stream_
}

type Data_Stream_ interface {
	isStream()
}

type CompanionStruct_Stream_ struct {
}

var Companion_Stream_ = CompanionStruct_Stream_{}

type Stream_RequestBody struct {
}

func (Stream_RequestBody) isStream() {}

func (CompanionStruct_Stream_) Create_RequestBody_() Stream {
	return Stream{Stream_RequestBody{}}
}

func (_this Stream) Is_RequestBody() bool {
	_, ok := _this.Get_().(Stream_RequestBody)
	return ok
}

type Stream_ResponseBody struct {
}

func (Stream_ResponseBody) isStream() {}

func (CompanionStruct_Stream_) Create_ResponseBody_() Stream {
	return Stream{Stream_ResponseBody{}}
}

func (_this Stream) Is_ResponseBody() bool {
	_, ok := _this.Get_().(Stream_ResponseBody)
	return ok
}

func (CompanionStruct_Stream_) Default() Stream {
	return Companion_Stream_.Create_RequestBody_()
}

func (_ CompanionStruct_Stream_) AllSingletonConstructors() _dafny.Iterator {
	i := -1
	return func() (interface{}, bool) {
		i++
		switch i {
		case 0:
			return Companion_Stream_.Create_RequestBody_(), true
		case 1:
			return Companion_Stream_.Create_ResponseBody_(), true
		default:
			return Stream{}, false
		}
	}
}

func (_this Stream) String() string {
	switch _this.Get_().(type) {
	case nil:
		return "null"
	case Stream_RequestBody:
		{
			return "EHBPEvents.Stream.RequestBody"
		}
	case Stream_ResponseBody:
		{
			return "EHBPEvents.Stream.ResponseBody"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Stream) Equals(other Stream) bool {
	switch _this.Get_().(type) {
	case Stream_RequestBody:
		{
			_, ok := other.Get_().(Stream_RequestBody)
			return ok
		}
	case Stream_ResponseBody:
		{
			_, ok := other.Get_().(Stream_ResponseBody)
			return ok
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Stream) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Stream)
	return ok && _this.Equals(typed)
}

func Type_Stream_() _dafny.TypeDescriptor {
	return type_Stream_{}
}

type type_Stream_ struct {
}

func (_this type_Stream_) Default() interface{} {
	return Companion_Stream_.Default()
}

func (_this type_Stream_) String() string {
	return "EHBPEvents.Stream"
}
func (_this Stream) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Stream{}

// End of datatype Stream

// Definition of datatype BodyEnd
type BodyEnd struct {
	Data_BodyEnd_
}

func (_this BodyEnd) Get_() Data_BodyEnd_ {
	return _this.Data_BodyEnd_
}

type Data_BodyEnd_ interface {
	isBodyEnd()
}

type CompanionStruct_BodyEnd_ struct {
}

var Companion_BodyEnd_ = CompanionStruct_BodyEnd_{}

type BodyEnd_More struct {
}

func (BodyEnd_More) isBodyEnd() {}

func (CompanionStruct_BodyEnd_) Create_More_() BodyEnd {
	return BodyEnd{BodyEnd_More{}}
}

func (_this BodyEnd) Is_More() bool {
	_, ok := _this.Get_().(BodyEnd_More)
	return ok
}

type BodyEnd_Last struct {
}

func (BodyEnd_Last) isBodyEnd() {}

func (CompanionStruct_BodyEnd_) Create_Last_() BodyEnd {
	return BodyEnd{BodyEnd_Last{}}
}

func (_this BodyEnd) Is_Last() bool {
	_, ok := _this.Get_().(BodyEnd_Last)
	return ok
}

type BodyEnd_Aborted struct {
	Code m_EHBP.Code
}

func (BodyEnd_Aborted) isBodyEnd() {}

func (CompanionStruct_BodyEnd_) Create_Aborted_(Code m_EHBP.Code) BodyEnd {
	return BodyEnd{BodyEnd_Aborted{Code}}
}

func (_this BodyEnd) Is_Aborted() bool {
	_, ok := _this.Get_().(BodyEnd_Aborted)
	return ok
}

func (CompanionStruct_BodyEnd_) Default() BodyEnd {
	return Companion_BodyEnd_.Create_More_()
}

func (_this BodyEnd) Dtor_code() m_EHBP.Code {
	return _this.Get_().(BodyEnd_Aborted).Code
}

func (_this BodyEnd) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case BodyEnd_More:
		{
			return "EHBPEvents.BodyEnd.More"
		}
	case BodyEnd_Last:
		{
			return "EHBPEvents.BodyEnd.Last"
		}
	case BodyEnd_Aborted:
		{
			return "EHBPEvents.BodyEnd.Aborted" + "(" + _dafny.String(data.Code) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this BodyEnd) Equals(other BodyEnd) bool {
	switch data1 := _this.Get_().(type) {
	case BodyEnd_More:
		{
			_, ok := other.Get_().(BodyEnd_More)
			return ok
		}
	case BodyEnd_Last:
		{
			_, ok := other.Get_().(BodyEnd_Last)
			return ok
		}
	case BodyEnd_Aborted:
		{
			data2, ok := other.Get_().(BodyEnd_Aborted)
			return ok && data1.Code.Equals(data2.Code)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this BodyEnd) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(BodyEnd)
	return ok && _this.Equals(typed)
}

func Type_BodyEnd_() _dafny.TypeDescriptor {
	return type_BodyEnd_{}
}

type type_BodyEnd_ struct {
}

func (_this type_BodyEnd_) Default() interface{} {
	return Companion_BodyEnd_.Default()
}

func (_this type_BodyEnd_) String() string {
	return "EHBPEvents.BodyEnd"
}
func (_this BodyEnd) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = BodyEnd{}

// End of datatype BodyEnd

// Definition of datatype Event
type Event struct {
	Data_Event_
}

func (_this Event) Get_() Data_Event_ {
	return _this.Data_Event_
}

type Data_Event_ interface {
	isEvent()
}

type CompanionStruct_Event_ struct {
}

var Companion_Event_ = CompanionStruct_Event_{}

type Event_Start struct {
	Verb        _dafny.Sequence
	Url         _dafny.Sequence
	Scheme      _dafny.Sequence
	Host        _dafny.Sequence
	Port        _dafny.Int
	HasPort     bool
	HasUserinfo bool
	Headers     _dafny.Sequence
	HasBody     bool
}

func (Event_Start) isEvent() {}

func (CompanionStruct_Event_) Create_Start_(Verb _dafny.Sequence, Url _dafny.Sequence, Scheme _dafny.Sequence, Host _dafny.Sequence, Port _dafny.Int, HasPort bool, HasUserinfo bool, Headers _dafny.Sequence, HasBody bool) Event {
	return Event{Event_Start{Verb, Url, Scheme, Host, Port, HasPort, HasUserinfo, Headers, HasBody}}
}

func (_this Event) Is_Start() bool {
	_, ok := _this.Get_().(Event_Start)
	return ok
}

type Event_DiscoverStart struct {
}

func (Event_DiscoverStart) isEvent() {}

func (CompanionStruct_Event_) Create_DiscoverStart_() Event {
	return Event{Event_DiscoverStart{}}
}

func (_this Event) Is_DiscoverStart() bool {
	_, ok := _this.Get_().(Event_DiscoverStart)
	return ok
}

type Event_SessionBegun struct {
	Generation uint64
}

func (Event_SessionBegun) isEvent() {}

func (CompanionStruct_Event_) Create_SessionBegun_(Generation uint64) Event {
	return Event{Event_SessionBegun{Generation}}
}

func (_this Event) Is_SessionBegun() bool {
	_, ok := _this.Get_().(Event_SessionBegun)
	return ok
}

type Event_RandomResult struct {
	Data _dafny.Sequence
}

func (Event_RandomResult) isEvent() {}

func (CompanionStruct_Event_) Create_RandomResult_(Data _dafny.Sequence) Event {
	return Event{Event_RandomResult{Data}}
}

func (_this Event) Is_RandomResult() bool {
	_, ok := _this.Get_().(Event_RandomResult)
	return ok
}

type Event_X25519Result struct {
	Point _dafny.Sequence
}

func (Event_X25519Result) isEvent() {}

func (CompanionStruct_Event_) Create_X25519Result_(Point _dafny.Sequence) Event {
	return Event{Event_X25519Result{Point}}
}

func (_this Event) Is_X25519Result() bool {
	_, ok := _this.Get_().(Event_X25519Result)
	return ok
}

type Event_HmacResult struct {
	Mac _dafny.Sequence
}

func (Event_HmacResult) isEvent() {}

func (CompanionStruct_Event_) Create_HmacResult_(Mac _dafny.Sequence) Event {
	return Event{Event_HmacResult{Mac}}
}

func (_this Event) Is_HmacResult() bool {
	_, ok := _this.Get_().(Event_HmacResult)
	return ok
}

type Event_AeadSealResult struct {
	Ciphertext _dafny.Sequence
}

func (Event_AeadSealResult) isEvent() {}

func (CompanionStruct_Event_) Create_AeadSealResult_(Ciphertext _dafny.Sequence) Event {
	return Event{Event_AeadSealResult{Ciphertext}}
}

func (_this Event) Is_AeadSealResult() bool {
	_, ok := _this.Get_().(Event_AeadSealResult)
	return ok
}

type Event_AeadOpenResult struct {
	Ok        bool
	Plaintext _dafny.Sequence
}

func (Event_AeadOpenResult) isEvent() {}

func (CompanionStruct_Event_) Create_AeadOpenResult_(Ok bool, Plaintext _dafny.Sequence) Event {
	return Event{Event_AeadOpenResult{Ok, Plaintext}}
}

func (_this Event) Is_AeadOpenResult() bool {
	_, ok := _this.Get_().(Event_AeadOpenResult)
	return ok
}

type Event_ResponseHead struct {
	Status     _dafny.Int
	Headers    _dafny.Sequence
	Redirected bool
}

func (Event_ResponseHead) isEvent() {}

func (CompanionStruct_Event_) Create_ResponseHead_(Status _dafny.Int, Headers _dafny.Sequence, Redirected bool) Event {
	return Event{Event_ResponseHead{Status, Headers, Redirected}}
}

func (_this Event) Is_ResponseHead() bool {
	_, ok := _this.Get_().(Event_ResponseHead)
	return ok
}

type Event_Chunk struct {
	Stream Stream
	Data   _dafny.Sequence
	Eof    bool
}

func (Event_Chunk) isEvent() {}

func (CompanionStruct_Event_) Create_Chunk_(Stream Stream, Data _dafny.Sequence, Eof bool) Event {
	return Event{Event_Chunk{Stream, Data, Eof}}
}

func (_this Event) Is_Chunk() bool {
	_, ok := _this.Get_().(Event_Chunk)
	return ok
}

type Event_StreamFailed struct {
	Stream Stream
}

func (Event_StreamFailed) isEvent() {}

func (CompanionStruct_Event_) Create_StreamFailed_(Stream Stream) Event {
	return Event{Event_StreamFailed{Stream}}
}

func (_this Event) Is_StreamFailed() bool {
	_, ok := _this.Get_().(Event_StreamFailed)
	return ok
}

type Event_CallerRead struct {
}

func (Event_CallerRead) isEvent() {}

func (CompanionStruct_Event_) Create_CallerRead_() Event {
	return Event{Event_CallerRead{}}
}

func (_this Event) Is_CallerRead() bool {
	_, ok := _this.Get_().(Event_CallerRead)
	return ok
}

type Event_CallerClose struct {
}

func (Event_CallerClose) isEvent() {}

func (CompanionStruct_Event_) Create_CallerClose_() Event {
	return Event{Event_CallerClose{}}
}

func (_this Event) Is_CallerClose() bool {
	_, ok := _this.Get_().(Event_CallerClose)
	return ok
}

func (CompanionStruct_Event_) Default() Event {
	return Companion_Event_.Create_Start_(_dafny.EmptySeq, _dafny.EmptySeq, _dafny.EmptySeq, _dafny.EmptySeq, _dafny.Zero, false, false, _dafny.EmptySeq, false)
}

func (_this Event) Dtor_verb() _dafny.Sequence {
	return _this.Get_().(Event_Start).Verb
}

func (_this Event) Dtor_url() _dafny.Sequence {
	return _this.Get_().(Event_Start).Url
}

func (_this Event) Dtor_scheme() _dafny.Sequence {
	return _this.Get_().(Event_Start).Scheme
}

func (_this Event) Dtor_host() _dafny.Sequence {
	return _this.Get_().(Event_Start).Host
}

func (_this Event) Dtor_port() _dafny.Int {
	return _this.Get_().(Event_Start).Port
}

func (_this Event) Dtor_hasPort() bool {
	return _this.Get_().(Event_Start).HasPort
}

func (_this Event) Dtor_hasUserinfo() bool {
	return _this.Get_().(Event_Start).HasUserinfo
}

func (_this Event) Dtor_headers() _dafny.Sequence {
	switch data := _this.Get_().(type) {
	case Event_Start:
		return data.Headers
	default:
		return data.(Event_ResponseHead).Headers
	}
}

func (_this Event) Dtor_hasBody() bool {
	return _this.Get_().(Event_Start).HasBody
}

func (_this Event) Dtor_generation() uint64 {
	return _this.Get_().(Event_SessionBegun).Generation
}

func (_this Event) Dtor_data() _dafny.Sequence {
	switch data := _this.Get_().(type) {
	case Event_RandomResult:
		return data.Data
	default:
		return data.(Event_Chunk).Data
	}
}

func (_this Event) Dtor_point() _dafny.Sequence {
	return _this.Get_().(Event_X25519Result).Point
}

func (_this Event) Dtor_mac() _dafny.Sequence {
	return _this.Get_().(Event_HmacResult).Mac
}

func (_this Event) Dtor_ciphertext() _dafny.Sequence {
	return _this.Get_().(Event_AeadSealResult).Ciphertext
}

func (_this Event) Dtor_ok() bool {
	return _this.Get_().(Event_AeadOpenResult).Ok
}

func (_this Event) Dtor_plaintext() _dafny.Sequence {
	return _this.Get_().(Event_AeadOpenResult).Plaintext
}

func (_this Event) Dtor_status() _dafny.Int {
	return _this.Get_().(Event_ResponseHead).Status
}

func (_this Event) Dtor_redirected() bool {
	return _this.Get_().(Event_ResponseHead).Redirected
}

func (_this Event) Dtor_stream() Stream {
	switch data := _this.Get_().(type) {
	case Event_Chunk:
		return data.Stream
	default:
		return data.(Event_StreamFailed).Stream
	}
}

func (_this Event) Dtor_eof() bool {
	return _this.Get_().(Event_Chunk).Eof
}

func (_this Event) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Event_Start:
		{
			return "EHBPEvents.Event.Start" + "(" + data.Verb.VerbatimString(true) + ", " + data.Url.VerbatimString(true) + ", " + data.Scheme.VerbatimString(true) + ", " + data.Host.VerbatimString(true) + ", " + _dafny.String(data.Port) + ", " + _dafny.String(data.HasPort) + ", " + _dafny.String(data.HasUserinfo) + ", " + _dafny.String(data.Headers) + ", " + _dafny.String(data.HasBody) + ")"
		}
	case Event_DiscoverStart:
		{
			return "EHBPEvents.Event.DiscoverStart"
		}
	case Event_SessionBegun:
		{
			return "EHBPEvents.Event.SessionBegun" + "(" + _dafny.String(data.Generation) + ")"
		}
	case Event_RandomResult:
		{
			_ = data
			return "EHBPEvents.Event.RandomResult(<redacted>)"
		}
	case Event_X25519Result:
		{
			_ = data
			return "EHBPEvents.Event.X25519Result(<redacted>)"
		}
	case Event_HmacResult:
		{
			_ = data
			return "EHBPEvents.Event.HmacResult(<redacted>)"
		}
	case Event_AeadSealResult:
		{
			return "EHBPEvents.Event.AeadSealResult" + "(" + _dafny.String(data.Ciphertext) + ")"
		}
	case Event_AeadOpenResult:
		{
			return "EHBPEvents.Event.AeadOpenResult" + "(" + _dafny.String(data.Ok) + ", " + _dafny.String(data.Plaintext) + ")"
		}
	case Event_ResponseHead:
		{
			return "EHBPEvents.Event.ResponseHead" + "(" + _dafny.String(data.Status) + ", " + _dafny.String(data.Headers) + ", " + _dafny.String(data.Redirected) + ")"
		}
	case Event_Chunk:
		{
			return "EHBPEvents.Event.Chunk" + "(" + _dafny.String(data.Stream) + ", " + _dafny.String(data.Data) + ", " + _dafny.String(data.Eof) + ")"
		}
	case Event_StreamFailed:
		{
			return "EHBPEvents.Event.StreamFailed" + "(" + _dafny.String(data.Stream) + ")"
		}
	case Event_CallerRead:
		{
			return "EHBPEvents.Event.CallerRead"
		}
	case Event_CallerClose:
		{
			return "EHBPEvents.Event.CallerClose"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Event) Equals(other Event) bool {
	switch data1 := _this.Get_().(type) {
	case Event_Start:
		{
			data2, ok := other.Get_().(Event_Start)
			return ok && data1.Verb.Equals(data2.Verb) && data1.Url.Equals(data2.Url) && data1.Scheme.Equals(data2.Scheme) && data1.Host.Equals(data2.Host) && data1.Port.Cmp(data2.Port) == 0 && data1.HasPort == data2.HasPort && data1.HasUserinfo == data2.HasUserinfo && data1.Headers.Equals(data2.Headers) && data1.HasBody == data2.HasBody
		}
	case Event_DiscoverStart:
		{
			_, ok := other.Get_().(Event_DiscoverStart)
			return ok
		}
	case Event_SessionBegun:
		{
			data2, ok := other.Get_().(Event_SessionBegun)
			return ok && data1.Generation == data2.Generation
		}
	case Event_RandomResult:
		{
			data2, ok := other.Get_().(Event_RandomResult)
			return ok && data1.Data.Equals(data2.Data)
		}
	case Event_X25519Result:
		{
			data2, ok := other.Get_().(Event_X25519Result)
			return ok && data1.Point.Equals(data2.Point)
		}
	case Event_HmacResult:
		{
			data2, ok := other.Get_().(Event_HmacResult)
			return ok && data1.Mac.Equals(data2.Mac)
		}
	case Event_AeadSealResult:
		{
			data2, ok := other.Get_().(Event_AeadSealResult)
			return ok && data1.Ciphertext.Equals(data2.Ciphertext)
		}
	case Event_AeadOpenResult:
		{
			data2, ok := other.Get_().(Event_AeadOpenResult)
			return ok && data1.Ok == data2.Ok && data1.Plaintext.Equals(data2.Plaintext)
		}
	case Event_ResponseHead:
		{
			data2, ok := other.Get_().(Event_ResponseHead)
			return ok && data1.Status.Cmp(data2.Status) == 0 && data1.Headers.Equals(data2.Headers) && data1.Redirected == data2.Redirected
		}
	case Event_Chunk:
		{
			data2, ok := other.Get_().(Event_Chunk)
			return ok && data1.Stream.Equals(data2.Stream) && data1.Data.Equals(data2.Data) && data1.Eof == data2.Eof
		}
	case Event_StreamFailed:
		{
			data2, ok := other.Get_().(Event_StreamFailed)
			return ok && data1.Stream.Equals(data2.Stream)
		}
	case Event_CallerRead:
		{
			_, ok := other.Get_().(Event_CallerRead)
			return ok
		}
	case Event_CallerClose:
		{
			_, ok := other.Get_().(Event_CallerClose)
			return ok
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Event) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Event)
	return ok && _this.Equals(typed)
}

func Type_Event_() _dafny.TypeDescriptor {
	return type_Event_{}
}

type type_Event_ struct {
}

func (_this type_Event_) Default() interface{} {
	return Companion_Event_.Default()
}

func (_this type_Event_) String() string {
	return "EHBPEvents.Event"
}
func (_this Event) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Event{}

// End of datatype Event

// Definition of datatype Action
type Action struct {
	Data_Action_
}

func (_this Action) Get_() Data_Action_ {
	return _this.Data_Action_
}

type Data_Action_ interface {
	isAction()
}

type CompanionStruct_Action_ struct {
}

var Companion_Action_ = CompanionStruct_Action_{}

type Action_BeginSession struct {
}

func (Action_BeginSession) isAction() {}

func (CompanionStruct_Action_) Create_BeginSession_() Action {
	return Action{Action_BeginSession{}}
}

func (_this Action) Is_BeginSession() bool {
	_, ok := _this.Get_().(Action_BeginSession)
	return ok
}

type Action_PublishToken struct {
	Generation     uint64
	ExportedSecret _dafny.Sequence
	RequestEnc     _dafny.Sequence
}

func (Action_PublishToken) isAction() {}

func (CompanionStruct_Action_) Create_PublishToken_(Generation uint64, ExportedSecret _dafny.Sequence, RequestEnc _dafny.Sequence) Action {
	return Action{Action_PublishToken{Generation, ExportedSecret, RequestEnc}}
}

func (_this Action) Is_PublishToken() bool {
	_, ok := _this.Get_().(Action_PublishToken)
	return ok
}

type Action_ClearToken struct {
	Generation uint64
}

func (Action_ClearToken) isAction() {}

func (CompanionStruct_Action_) Create_ClearToken_(Generation uint64) Action {
	return Action{Action_ClearToken{Generation}}
}

func (_this Action) Is_ClearToken() bool {
	_, ok := _this.Get_().(Action_ClearToken)
	return ok
}

type Action_RandomBytes struct {
	Length _dafny.Int
}

func (Action_RandomBytes) isAction() {}

func (CompanionStruct_Action_) Create_RandomBytes_(Length _dafny.Int) Action {
	return Action{Action_RandomBytes{Length}}
}

func (_this Action) Is_RandomBytes() bool {
	_, ok := _this.Get_().(Action_RandomBytes)
	return ok
}

type Action_X25519 struct {
	Scalar _dafny.Sequence
	Point  _dafny.Sequence
}

func (Action_X25519) isAction() {}

func (CompanionStruct_Action_) Create_X25519_(Scalar _dafny.Sequence, Point _dafny.Sequence) Action {
	return Action{Action_X25519{Scalar, Point}}
}

func (_this Action) Is_X25519() bool {
	_, ok := _this.Get_().(Action_X25519)
	return ok
}

type Action_HmacSha256 struct {
	Key  _dafny.Sequence
	Data _dafny.Sequence
}

func (Action_HmacSha256) isAction() {}

func (CompanionStruct_Action_) Create_HmacSha256_(Key _dafny.Sequence, Data _dafny.Sequence) Action {
	return Action{Action_HmacSha256{Key, Data}}
}

func (_this Action) Is_HmacSha256() bool {
	_, ok := _this.Get_().(Action_HmacSha256)
	return ok
}

type Action_AeadSeal struct {
	Key       _dafny.Sequence
	Nonce     _dafny.Sequence
	Plaintext _dafny.Sequence
}

func (Action_AeadSeal) isAction() {}

func (CompanionStruct_Action_) Create_AeadSeal_(Key _dafny.Sequence, Nonce _dafny.Sequence, Plaintext _dafny.Sequence) Action {
	return Action{Action_AeadSeal{Key, Nonce, Plaintext}}
}

func (_this Action) Is_AeadSeal() bool {
	_, ok := _this.Get_().(Action_AeadSeal)
	return ok
}

type Action_AeadOpen struct {
	Key        _dafny.Sequence
	Nonce      _dafny.Sequence
	Ciphertext _dafny.Sequence
}

func (Action_AeadOpen) isAction() {}

func (CompanionStruct_Action_) Create_AeadOpen_(Key _dafny.Sequence, Nonce _dafny.Sequence, Ciphertext _dafny.Sequence) Action {
	return Action{Action_AeadOpen{Key, Nonce, Ciphertext}}
}

func (_this Action) Is_AeadOpen() bool {
	_, ok := _this.Get_().(Action_AeadOpen)
	return ok
}

type Action_Send struct {
	Verb    _dafny.Sequence
	Url     _dafny.Sequence
	Headers _dafny.Sequence
	HasBody bool
}

func (Action_Send) isAction() {}

func (CompanionStruct_Action_) Create_Send_(Verb _dafny.Sequence, Url _dafny.Sequence, Headers _dafny.Sequence, HasBody bool) Action {
	return Action{Action_Send{Verb, Url, Headers, HasBody}}
}

func (_this Action) Is_Send() bool {
	_, ok := _this.Get_().(Action_Send)
	return ok
}

type Action_Write struct {
	Data _dafny.Sequence
	End  BodyEnd
}

func (Action_Write) isAction() {}

func (CompanionStruct_Action_) Create_Write_(Data _dafny.Sequence, End BodyEnd) Action {
	return Action{Action_Write{Data, End}}
}

func (_this Action) Is_Write() bool {
	_, ok := _this.Get_().(Action_Write)
	return ok
}

type Action_Read struct {
	Stream Stream
}

func (Action_Read) isAction() {}

func (CompanionStruct_Action_) Create_Read_(Stream Stream) Action {
	return Action{Action_Read{Stream}}
}

func (_this Action) Is_Read() bool {
	_, ok := _this.Get_().(Action_Read)
	return ok
}

type Action_Close struct {
	Stream Stream
}

func (Action_Close) isAction() {}

func (CompanionStruct_Action_) Create_Close_(Stream Stream) Action {
	return Action{Action_Close{Stream}}
}

func (_this Action) Is_Close() bool {
	_, ok := _this.Get_().(Action_Close)
	return ok
}

type Action_EmitPlaintext struct {
	Data _dafny.Sequence
}

func (Action_EmitPlaintext) isAction() {}

func (CompanionStruct_Action_) Create_EmitPlaintext_(Data _dafny.Sequence) Action {
	return Action{Action_EmitPlaintext{Data}}
}

func (_this Action) Is_EmitPlaintext() bool {
	_, ok := _this.Get_().(Action_EmitPlaintext)
	return ok
}

type Action_Passthrough struct {
	Status  _dafny.Int
	Headers _dafny.Sequence
	Prefix  _dafny.Sequence
}

func (Action_Passthrough) isAction() {}

func (CompanionStruct_Action_) Create_Passthrough_(Status _dafny.Int, Headers _dafny.Sequence, Prefix _dafny.Sequence) Action {
	return Action{Action_Passthrough{Status, Headers, Prefix}}
}

func (_this Action) Is_Passthrough() bool {
	_, ok := _this.Get_().(Action_Passthrough)
	return ok
}

type Action_Done struct {
	Status  _dafny.Int
	Headers _dafny.Sequence
}

func (Action_Done) isAction() {}

func (CompanionStruct_Action_) Create_Done_(Status _dafny.Int, Headers _dafny.Sequence) Action {
	return Action{Action_Done{Status, Headers}}
}

func (_this Action) Is_Done() bool {
	_, ok := _this.Get_().(Action_Done)
	return ok
}

type Action_Finished struct {
}

func (Action_Finished) isAction() {}

func (CompanionStruct_Action_) Create_Finished_() Action {
	return Action{Action_Finished{}}
}

func (_this Action) Is_Finished() bool {
	_, ok := _this.Get_().(Action_Finished)
	return ok
}

type Action_Discovered struct {
	PublicKey _dafny.Sequence
}

func (Action_Discovered) isAction() {}

func (CompanionStruct_Action_) Create_Discovered_(PublicKey _dafny.Sequence) Action {
	return Action{Action_Discovered{PublicKey}}
}

func (_this Action) Is_Discovered() bool {
	_, ok := _this.Get_().(Action_Discovered)
	return ok
}

type Action_Fail struct {
	Code    m_EHBP.Code
	Message _dafny.Sequence
}

func (Action_Fail) isAction() {}

func (CompanionStruct_Action_) Create_Fail_(Code m_EHBP.Code, Message _dafny.Sequence) Action {
	return Action{Action_Fail{Code, Message}}
}

func (_this Action) Is_Fail() bool {
	_, ok := _this.Get_().(Action_Fail)
	return ok
}

func (CompanionStruct_Action_) Default() Action {
	return Companion_Action_.Create_BeginSession_()
}

func (_this Action) Dtor_generation() uint64 {
	switch data := _this.Get_().(type) {
	case Action_PublishToken:
		return data.Generation
	default:
		return data.(Action_ClearToken).Generation
	}
}

func (_this Action) Dtor_exportedSecret() _dafny.Sequence {
	return _this.Get_().(Action_PublishToken).ExportedSecret
}

func (_this Action) Dtor_requestEnc() _dafny.Sequence {
	return _this.Get_().(Action_PublishToken).RequestEnc
}

func (_this Action) Dtor_length() _dafny.Int {
	return _this.Get_().(Action_RandomBytes).Length
}

func (_this Action) Dtor_scalar() _dafny.Sequence {
	return _this.Get_().(Action_X25519).Scalar
}

func (_this Action) Dtor_point() _dafny.Sequence {
	return _this.Get_().(Action_X25519).Point
}

func (_this Action) Dtor_key() _dafny.Sequence {
	switch data := _this.Get_().(type) {
	case Action_HmacSha256:
		return data.Key
	case Action_AeadSeal:
		return data.Key
	default:
		return data.(Action_AeadOpen).Key
	}
}

func (_this Action) Dtor_data() _dafny.Sequence {
	switch data := _this.Get_().(type) {
	case Action_HmacSha256:
		return data.Data
	case Action_Write:
		return data.Data
	default:
		return data.(Action_EmitPlaintext).Data
	}
}

func (_this Action) Dtor_nonce() _dafny.Sequence {
	switch data := _this.Get_().(type) {
	case Action_AeadSeal:
		return data.Nonce
	default:
		return data.(Action_AeadOpen).Nonce
	}
}

func (_this Action) Dtor_plaintext() _dafny.Sequence {
	return _this.Get_().(Action_AeadSeal).Plaintext
}

func (_this Action) Dtor_ciphertext() _dafny.Sequence {
	return _this.Get_().(Action_AeadOpen).Ciphertext
}

func (_this Action) Dtor_verb() _dafny.Sequence {
	return _this.Get_().(Action_Send).Verb
}

func (_this Action) Dtor_url() _dafny.Sequence {
	return _this.Get_().(Action_Send).Url
}

func (_this Action) Dtor_headers() _dafny.Sequence {
	switch data := _this.Get_().(type) {
	case Action_Send:
		return data.Headers
	case Action_Passthrough:
		return data.Headers
	default:
		return data.(Action_Done).Headers
	}
}

func (_this Action) Dtor_hasBody() bool {
	return _this.Get_().(Action_Send).HasBody
}

func (_this Action) Dtor_end() BodyEnd {
	return _this.Get_().(Action_Write).End
}

func (_this Action) Dtor_stream() Stream {
	switch data := _this.Get_().(type) {
	case Action_Read:
		return data.Stream
	default:
		return data.(Action_Close).Stream
	}
}

func (_this Action) Dtor_status() _dafny.Int {
	switch data := _this.Get_().(type) {
	case Action_Passthrough:
		return data.Status
	default:
		return data.(Action_Done).Status
	}
}

func (_this Action) Dtor_prefix() _dafny.Sequence {
	return _this.Get_().(Action_Passthrough).Prefix
}

func (_this Action) Dtor_publicKey() _dafny.Sequence {
	return _this.Get_().(Action_Discovered).PublicKey
}

func (_this Action) Dtor_code() m_EHBP.Code {
	return _this.Get_().(Action_Fail).Code
}

func (_this Action) Dtor_message() _dafny.Sequence {
	return _this.Get_().(Action_Fail).Message
}

func (_this Action) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Action_BeginSession:
		{
			return "EHBPEvents.Action.BeginSession"
		}
	case Action_PublishToken:
		{
			_ = data
			return "EHBPEvents.Action.PublishToken(<redacted>)"
		}
	case Action_ClearToken:
		{
			return "EHBPEvents.Action.ClearToken" + "(" + _dafny.String(data.Generation) + ")"
		}
	case Action_RandomBytes:
		{
			return "EHBPEvents.Action.RandomBytes" + "(" + _dafny.String(data.Length) + ")"
		}
	case Action_X25519:
		{
			_ = data
			return "EHBPEvents.Action.X25519(<redacted>)"
		}
	case Action_HmacSha256:
		{
			_ = data
			return "EHBPEvents.Action.HmacSha256(<redacted>)"
		}
	case Action_AeadSeal:
		{
			_ = data
			return "EHBPEvents.Action.AeadSeal(<redacted>)"
		}
	case Action_AeadOpen:
		{
			_ = data
			return "EHBPEvents.Action.AeadOpen(<redacted>)"
		}
	case Action_Send:
		{
			return "EHBPEvents.Action.Send" + "(" + data.Verb.VerbatimString(true) + ", " + data.Url.VerbatimString(true) + ", " + _dafny.String(data.Headers) + ", " + _dafny.String(data.HasBody) + ")"
		}
	case Action_Write:
		{
			return "EHBPEvents.Action.Write" + "(" + _dafny.String(data.Data) + ", " + _dafny.String(data.End) + ")"
		}
	case Action_Read:
		{
			return "EHBPEvents.Action.Read" + "(" + _dafny.String(data.Stream) + ")"
		}
	case Action_Close:
		{
			return "EHBPEvents.Action.Close" + "(" + _dafny.String(data.Stream) + ")"
		}
	case Action_EmitPlaintext:
		{
			return "EHBPEvents.Action.EmitPlaintext" + "(" + _dafny.String(data.Data) + ")"
		}
	case Action_Passthrough:
		{
			return "EHBPEvents.Action.Passthrough" + "(" + _dafny.String(data.Status) + ", " + _dafny.String(data.Headers) + ", " + _dafny.String(data.Prefix) + ")"
		}
	case Action_Done:
		{
			return "EHBPEvents.Action.Done" + "(" + _dafny.String(data.Status) + ", " + _dafny.String(data.Headers) + ")"
		}
	case Action_Finished:
		{
			return "EHBPEvents.Action.Finished"
		}
	case Action_Discovered:
		{
			return "EHBPEvents.Action.Discovered" + "(" + _dafny.String(data.PublicKey) + ")"
		}
	case Action_Fail:
		{
			return "EHBPEvents.Action.Fail" + "(" + _dafny.String(data.Code) + ", " + data.Message.VerbatimString(true) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Action) Equals(other Action) bool {
	switch data1 := _this.Get_().(type) {
	case Action_BeginSession:
		{
			_, ok := other.Get_().(Action_BeginSession)
			return ok
		}
	case Action_PublishToken:
		{
			data2, ok := other.Get_().(Action_PublishToken)
			return ok && data1.Generation == data2.Generation && data1.ExportedSecret.Equals(data2.ExportedSecret) && data1.RequestEnc.Equals(data2.RequestEnc)
		}
	case Action_ClearToken:
		{
			data2, ok := other.Get_().(Action_ClearToken)
			return ok && data1.Generation == data2.Generation
		}
	case Action_RandomBytes:
		{
			data2, ok := other.Get_().(Action_RandomBytes)
			return ok && data1.Length.Cmp(data2.Length) == 0
		}
	case Action_X25519:
		{
			data2, ok := other.Get_().(Action_X25519)
			return ok && data1.Scalar.Equals(data2.Scalar) && data1.Point.Equals(data2.Point)
		}
	case Action_HmacSha256:
		{
			data2, ok := other.Get_().(Action_HmacSha256)
			return ok && data1.Key.Equals(data2.Key) && data1.Data.Equals(data2.Data)
		}
	case Action_AeadSeal:
		{
			data2, ok := other.Get_().(Action_AeadSeal)
			return ok && data1.Key.Equals(data2.Key) && data1.Nonce.Equals(data2.Nonce) && data1.Plaintext.Equals(data2.Plaintext)
		}
	case Action_AeadOpen:
		{
			data2, ok := other.Get_().(Action_AeadOpen)
			return ok && data1.Key.Equals(data2.Key) && data1.Nonce.Equals(data2.Nonce) && data1.Ciphertext.Equals(data2.Ciphertext)
		}
	case Action_Send:
		{
			data2, ok := other.Get_().(Action_Send)
			return ok && data1.Verb.Equals(data2.Verb) && data1.Url.Equals(data2.Url) && data1.Headers.Equals(data2.Headers) && data1.HasBody == data2.HasBody
		}
	case Action_Write:
		{
			data2, ok := other.Get_().(Action_Write)
			return ok && data1.Data.Equals(data2.Data) && data1.End.Equals(data2.End)
		}
	case Action_Read:
		{
			data2, ok := other.Get_().(Action_Read)
			return ok && data1.Stream.Equals(data2.Stream)
		}
	case Action_Close:
		{
			data2, ok := other.Get_().(Action_Close)
			return ok && data1.Stream.Equals(data2.Stream)
		}
	case Action_EmitPlaintext:
		{
			data2, ok := other.Get_().(Action_EmitPlaintext)
			return ok && data1.Data.Equals(data2.Data)
		}
	case Action_Passthrough:
		{
			data2, ok := other.Get_().(Action_Passthrough)
			return ok && data1.Status.Cmp(data2.Status) == 0 && data1.Headers.Equals(data2.Headers) && data1.Prefix.Equals(data2.Prefix)
		}
	case Action_Done:
		{
			data2, ok := other.Get_().(Action_Done)
			return ok && data1.Status.Cmp(data2.Status) == 0 && data1.Headers.Equals(data2.Headers)
		}
	case Action_Finished:
		{
			_, ok := other.Get_().(Action_Finished)
			return ok
		}
	case Action_Discovered:
		{
			data2, ok := other.Get_().(Action_Discovered)
			return ok && data1.PublicKey.Equals(data2.PublicKey)
		}
	case Action_Fail:
		{
			data2, ok := other.Get_().(Action_Fail)
			return ok && data1.Code.Equals(data2.Code) && data1.Message.Equals(data2.Message)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Action) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Action)
	return ok && _this.Equals(typed)
}

func Type_Action_() _dafny.TypeDescriptor {
	return type_Action_{}
}

type type_Action_ struct {
}

func (_this type_Action_) Default() interface{} {
	return Companion_Action_.Default()
}

func (_this type_Action_) String() string {
	return "EHBPEvents.Action"
}
func (_this Action) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Action{}

// End of datatype Action

// Definition of datatype Performed
type Performed struct {
	Data_Performed_
}

func (_this Performed) Get_() Data_Performed_ {
	return _this.Data_Performed_
}

type Data_Performed_ interface {
	isPerformed()
}

type CompanionStruct_Performed_ struct {
}

var Companion_Performed_ = CompanionStruct_Performed_{}

type Performed_Quiet struct {
}

func (Performed_Quiet) isPerformed() {}

func (CompanionStruct_Performed_) Create_Quiet_() Performed {
	return Performed{Performed_Quiet{}}
}

func (_this Performed) Is_Quiet() bool {
	_, ok := _this.Get_().(Performed_Quiet)
	return ok
}

type Performed_Got struct {
	E Event
}

func (Performed_Got) isPerformed() {}

func (CompanionStruct_Performed_) Create_Got_(E Event) Performed {
	return Performed{Performed_Got{E}}
}

func (_this Performed) Is_Got() bool {
	_, ok := _this.Get_().(Performed_Got)
	return ok
}

type Performed_Stop struct {
}

func (Performed_Stop) isPerformed() {}

func (CompanionStruct_Performed_) Create_Stop_() Performed {
	return Performed{Performed_Stop{}}
}

func (_this Performed) Is_Stop() bool {
	_, ok := _this.Get_().(Performed_Stop)
	return ok
}

func (CompanionStruct_Performed_) Default() Performed {
	return Companion_Performed_.Create_Quiet_()
}

func (_this Performed) Dtor_e() Event {
	return _this.Get_().(Performed_Got).E
}

func (_this Performed) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Performed_Quiet:
		{
			return "EHBPEvents.Performed.Quiet"
		}
	case Performed_Got:
		{
			return "EHBPEvents.Performed.Got" + "(" + _dafny.String(data.E) + ")"
		}
	case Performed_Stop:
		{
			return "EHBPEvents.Performed.Stop"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Performed) Equals(other Performed) bool {
	switch data1 := _this.Get_().(type) {
	case Performed_Quiet:
		{
			_, ok := other.Get_().(Performed_Quiet)
			return ok
		}
	case Performed_Got:
		{
			data2, ok := other.Get_().(Performed_Got)
			return ok && data1.E.Equals(data2.E)
		}
	case Performed_Stop:
		{
			_, ok := other.Get_().(Performed_Stop)
			return ok
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Performed) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Performed)
	return ok && _this.Equals(typed)
}

func Type_Performed_() _dafny.TypeDescriptor {
	return type_Performed_{}
}

type type_Performed_ struct {
}

func (_this type_Performed_) Default() interface{} {
	return Companion_Performed_.Default()
}

func (_this type_Performed_) String() string {
	return "EHBPEvents.Performed"
}
func (_this Performed) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Performed{}

// End of datatype Performed

// Definition of trait Crypto
type Crypto interface {
	String() string
	X25519(scalar _dafny.Sequence, point _dafny.Sequence) _dafny.Sequence
	HmacSha256(key _dafny.Sequence, data _dafny.Sequence) _dafny.Sequence
	AeadSeal(key _dafny.Sequence, nonce _dafny.Sequence, plaintext _dafny.Sequence) _dafny.Sequence
	AeadOpen(key _dafny.Sequence, nonce _dafny.Sequence, ciphertext _dafny.Sequence) (bool, _dafny.Sequence)
	RandomBytes(length _dafny.Int) _dafny.Sequence
}
type CompanionStruct_Crypto_ struct {
	TraitID_ *_dafny.TraitID
}

var Companion_Crypto_ = CompanionStruct_Crypto_{
	TraitID_: &_dafny.TraitID{},
}

func (CompanionStruct_Crypto_) CastTo_(x interface{}) Crypto {
	var t Crypto
	t, _ = x.(Crypto)
	return t
}

// End of trait Crypto

// Definition of trait Http
type Http interface {
	String() string
	Send(verb _dafny.Sequence, url _dafny.Sequence, headers _dafny.Sequence, hasBody bool) (bool, _dafny.Int, _dafny.Sequence, bool)
	Write(data _dafny.Sequence, end BodyEnd) bool
	Read(stream Stream) (bool, _dafny.Sequence, bool)
	Close(stream Stream)
	EmitPlaintext(data _dafny.Sequence)
}
type CompanionStruct_Http_ struct {
	TraitID_ *_dafny.TraitID
}

var Companion_Http_ = CompanionStruct_Http_{
	TraitID_: &_dafny.TraitID{},
}

func (CompanionStruct_Http_) CastTo_(x interface{}) Http {
	var t Http
	t, _ = x.(Http)
	return t
}

// End of trait Http

// Definition of trait Session
type Session interface {
	String() string
	BeginSession() uint64
	PublishToken(generation uint64, exportedSecret _dafny.Sequence, requestEnc _dafny.Sequence)
	ClearToken(generation uint64)
}
type CompanionStruct_Session_ struct {
	TraitID_ *_dafny.TraitID
}

var Companion_Session_ = CompanionStruct_Session_{
	TraitID_: &_dafny.TraitID{},
}

func (CompanionStruct_Session_) CastTo_(x interface{}) Session {
	var t Session
	t, _ = x.(Session)
	return t
}

// End of trait Session

// Definition of datatype Kind
type Kind struct {
	Data_Kind_
}

func (_this Kind) Get_() Data_Kind_ {
	return _this.Data_Kind_
}

type Data_Kind_ interface {
	isKind()
}

type CompanionStruct_Kind_ struct {
}

var Companion_Kind_ = CompanionStruct_Kind_{}

type Kind_KCrypto struct {
}

func (Kind_KCrypto) isKind() {}

func (CompanionStruct_Kind_) Create_KCrypto_() Kind {
	return Kind{Kind_KCrypto{}}
}

func (_this Kind) Is_KCrypto() bool {
	_, ok := _this.Get_().(Kind_KCrypto)
	return ok
}

type Kind_KHttp struct {
}

func (Kind_KHttp) isKind() {}

func (CompanionStruct_Kind_) Create_KHttp_() Kind {
	return Kind{Kind_KHttp{}}
}

func (_this Kind) Is_KHttp() bool {
	_, ok := _this.Get_().(Kind_KHttp)
	return ok
}

type Kind_KSession struct {
}

func (Kind_KSession) isKind() {}

func (CompanionStruct_Kind_) Create_KSession_() Kind {
	return Kind{Kind_KSession{}}
}

func (_this Kind) Is_KSession() bool {
	_, ok := _this.Get_().(Kind_KSession)
	return ok
}

type Kind_KTerminal struct {
}

func (Kind_KTerminal) isKind() {}

func (CompanionStruct_Kind_) Create_KTerminal_() Kind {
	return Kind{Kind_KTerminal{}}
}

func (_this Kind) Is_KTerminal() bool {
	_, ok := _this.Get_().(Kind_KTerminal)
	return ok
}

func (CompanionStruct_Kind_) Default() Kind {
	return Companion_Kind_.Create_KCrypto_()
}

func (_ CompanionStruct_Kind_) AllSingletonConstructors() _dafny.Iterator {
	i := -1
	return func() (interface{}, bool) {
		i++
		switch i {
		case 0:
			return Companion_Kind_.Create_KCrypto_(), true
		case 1:
			return Companion_Kind_.Create_KHttp_(), true
		case 2:
			return Companion_Kind_.Create_KSession_(), true
		case 3:
			return Companion_Kind_.Create_KTerminal_(), true
		default:
			return Kind{}, false
		}
	}
}

func (_this Kind) String() string {
	switch _this.Get_().(type) {
	case nil:
		return "null"
	case Kind_KCrypto:
		{
			return "EHBPEvents.Kind.KCrypto"
		}
	case Kind_KHttp:
		{
			return "EHBPEvents.Kind.KHttp"
		}
	case Kind_KSession:
		{
			return "EHBPEvents.Kind.KSession"
		}
	case Kind_KTerminal:
		{
			return "EHBPEvents.Kind.KTerminal"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Kind) Equals(other Kind) bool {
	switch _this.Get_().(type) {
	case Kind_KCrypto:
		{
			_, ok := other.Get_().(Kind_KCrypto)
			return ok
		}
	case Kind_KHttp:
		{
			_, ok := other.Get_().(Kind_KHttp)
			return ok
		}
	case Kind_KSession:
		{
			_, ok := other.Get_().(Kind_KSession)
			return ok
		}
	case Kind_KTerminal:
		{
			_, ok := other.Get_().(Kind_KTerminal)
			return ok
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Kind) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Kind)
	return ok && _this.Equals(typed)
}

func Type_Kind_() _dafny.TypeDescriptor {
	return type_Kind_{}
}

type type_Kind_ struct {
}

func (_this type_Kind_) Default() interface{} {
	return Companion_Kind_.Default()
}

func (_this type_Kind_) String() string {
	return "EHBPEvents.Kind"
}
func (_this Kind) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Kind{}

// End of datatype Kind

// Definition of class Key
type Key struct {
}

func New_Key_() *Key {
	_this := Key{}

	return &_this
}

type CompanionStruct_Key_ struct {
}

var Companion_Key_ = CompanionStruct_Key_{}

func (*Key) String() string {
	return "EHBPEvents.Key"
}
func (_this *CompanionStruct_Key_) Witness() _dafny.Sequence {
	return _dafny.SeqCreate(32, func(coer8 func(_dafny.Int) uint8) func(_dafny.Int) interface{} {
		return func(arg8 _dafny.Int) interface{} {
			return coer8(arg8)
		}
	}(func(_0_i _dafny.Int) uint8 {
		return uint8(0)
	}))
}

// End of class Key

func Type_Key_() _dafny.TypeDescriptor {
	return type_Key_{}
}

type type_Key_ struct {
}

func (_this type_Key_) Default() interface{} {
	return Companion_Key_.Witness()
}

func (_this type_Key_) String() string {
	return "EHBPEvents.Key"
}
func (_this *CompanionStruct_Key_) Is_(__source _dafny.Sequence) bool {
	var _1_b _dafny.Sequence = (__source)
	_ = _1_b
	return (_dafny.IntOfUint32((_1_b).Cardinality())).Cmp(m_EHBP.Companion_Default___.KeyLength()) == 0
}

// Definition of class NonceBase
type NonceBase struct {
}

func New_NonceBase_() *NonceBase {
	_this := NonceBase{}

	return &_this
}

type CompanionStruct_NonceBase_ struct {
}

var Companion_NonceBase_ = CompanionStruct_NonceBase_{}

func (*NonceBase) String() string {
	return "EHBPEvents.NonceBase"
}
func (_this *CompanionStruct_NonceBase_) Witness() _dafny.Sequence {
	return _dafny.SeqCreate(12, func(coer9 func(_dafny.Int) uint8) func(_dafny.Int) interface{} {
		return func(arg9 _dafny.Int) interface{} {
			return coer9(arg9)
		}
	}(func(_2_i _dafny.Int) uint8 {
		return uint8(0)
	}))
}

// End of class NonceBase

func Type_NonceBase_() _dafny.TypeDescriptor {
	return type_NonceBase_{}
}

type type_NonceBase_ struct {
}

func (_this type_NonceBase_) Default() interface{} {
	return Companion_NonceBase_.Witness()
}

func (_this type_NonceBase_) String() string {
	return "EHBPEvents.NonceBase"
}
func (_this *CompanionStruct_NonceBase_) Is_(__source _dafny.Sequence) bool {
	var _3_b _dafny.Sequence = (__source)
	_ = _3_b
	return (_dafny.IntOfUint32((_3_b).Cardinality())).Cmp(m_EHBP.Companion_Default___.NonceLength()) == 0
}

// Definition of datatype Ctx
type Ctx struct {
	Data_Ctx_
}

func (_this Ctx) Get_() Data_Ctx_ {
	return _this.Data_Ctx_
}

type Data_Ctx_ interface {
	isCtx()
}

type CompanionStruct_Ctx_ struct {
}

var Companion_Ctx_ = CompanionStruct_Ctx_{}

type Ctx_Ctx struct {
	Key            _dafny.Sequence
	BaseNonce      _dafny.Sequence
	ExporterSecret _dafny.Sequence
	SeqNo          uint64
}

func (Ctx_Ctx) isCtx() {}

func (CompanionStruct_Ctx_) Create_Ctx_(Key _dafny.Sequence, BaseNonce _dafny.Sequence, ExporterSecret _dafny.Sequence, SeqNo uint64) Ctx {
	return Ctx{Ctx_Ctx{Key, BaseNonce, ExporterSecret, SeqNo}}
}

func (_this Ctx) Is_Ctx() bool {
	_, ok := _this.Get_().(Ctx_Ctx)
	return ok
}

func (CompanionStruct_Ctx_) Default() Ctx {
	return Companion_Ctx_.Create_Ctx_(Companion_Key_.Witness(), Companion_NonceBase_.Witness(), _dafny.EmptySeq, uint64(0))
}

func (_this Ctx) Dtor_key() _dafny.Sequence {
	return _this.Get_().(Ctx_Ctx).Key
}

func (_this Ctx) Dtor_baseNonce() _dafny.Sequence {
	return _this.Get_().(Ctx_Ctx).BaseNonce
}

func (_this Ctx) Dtor_exporterSecret() _dafny.Sequence {
	return _this.Get_().(Ctx_Ctx).ExporterSecret
}

func (_this Ctx) Dtor_seqNo() uint64 {
	return _this.Get_().(Ctx_Ctx).SeqNo
}

func (_this Ctx) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Ctx_Ctx:
		{
			_ = data
			return "EHBPEvents.Ctx.Ctx(<redacted>)"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Ctx) Equals(other Ctx) bool {
	switch data1 := _this.Get_().(type) {
	case Ctx_Ctx:
		{
			data2, ok := other.Get_().(Ctx_Ctx)
			return ok && data1.Key.Equals(data2.Key) && data1.BaseNonce.Equals(data2.BaseNonce) && data1.ExporterSecret.Equals(data2.ExporterSecret) && data1.SeqNo == data2.SeqNo
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Ctx) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Ctx)
	return ok && _this.Equals(typed)
}

func Type_Ctx_() _dafny.TypeDescriptor {
	return type_Ctx_{}
}

type type_Ctx_ struct {
}

func (_this type_Ctx_) Default() interface{} {
	return Companion_Ctx_.Default()
}

func (_this type_Ctx_) String() string {
	return "EHBPEvents.Ctx"
}
func (_this Ctx) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Ctx{}

// End of datatype Ctx

// Definition of datatype Hpke
type Hpke struct {
	Data_Hpke_
}

func (_this Hpke) Get_() Data_Hpke_ {
	return _this.Data_Hpke_
}

type Data_Hpke_ interface {
	isHpke()
}

type CompanionStruct_Hpke_ struct {
}

var Companion_Hpke_ = CompanionStruct_Hpke_{}

type Hpke_HRandom struct {
	PkR  _dafny.Sequence
	Info _dafny.Sequence
}

func (Hpke_HRandom) isHpke() {}

func (CompanionStruct_Hpke_) Create_HRandom_(PkR _dafny.Sequence, Info _dafny.Sequence) Hpke {
	return Hpke{Hpke_HRandom{PkR, Info}}
}

func (_this Hpke) Is_HRandom() bool {
	_, ok := _this.Get_().(Hpke_HRandom)
	return ok
}

type Hpke_HEnc struct {
	SkE  _dafny.Sequence
	PkR  _dafny.Sequence
	Info _dafny.Sequence
}

func (Hpke_HEnc) isHpke() {}

func (CompanionStruct_Hpke_) Create_HEnc_(SkE _dafny.Sequence, PkR _dafny.Sequence, Info _dafny.Sequence) Hpke {
	return Hpke{Hpke_HEnc{SkE, PkR, Info}}
}

func (_this Hpke) Is_HEnc() bool {
	_, ok := _this.Get_().(Hpke_HEnc)
	return ok
}

type Hpke_HDh struct {
	Enc  _dafny.Sequence
	PkR  _dafny.Sequence
	Info _dafny.Sequence
}

func (Hpke_HDh) isHpke() {}

func (CompanionStruct_Hpke_) Create_HDh_(Enc _dafny.Sequence, PkR _dafny.Sequence, Info _dafny.Sequence) Hpke {
	return Hpke{Hpke_HDh{Enc, PkR, Info}}
}

func (_this Hpke) Is_HDh() bool {
	_, ok := _this.Get_().(Hpke_HDh)
	return ok
}

type Hpke_HSchedule struct {
	Stage     _dafny.Int
	Job       m_Kit_Hkdf.Job
	Enc       _dafny.Sequence
	PkR       _dafny.Sequence
	Info      _dafny.Sequence
	Shared    _dafny.Sequence
	PskIdHash _dafny.Sequence
	InfoHash  _dafny.Sequence
	Secret    _dafny.Sequence
	Key       _dafny.Sequence
	BaseNonce _dafny.Sequence
}

func (Hpke_HSchedule) isHpke() {}

func (CompanionStruct_Hpke_) Create_HSchedule_(Stage _dafny.Int, Job m_Kit_Hkdf.Job, Enc _dafny.Sequence, PkR _dafny.Sequence, Info _dafny.Sequence, Shared _dafny.Sequence, PskIdHash _dafny.Sequence, InfoHash _dafny.Sequence, Secret _dafny.Sequence, Key _dafny.Sequence, BaseNonce _dafny.Sequence) Hpke {
	return Hpke{Hpke_HSchedule{Stage, Job, Enc, PkR, Info, Shared, PskIdHash, InfoHash, Secret, Key, BaseNonce}}
}

func (_this Hpke) Is_HSchedule() bool {
	_, ok := _this.Get_().(Hpke_HSchedule)
	return ok
}

func (CompanionStruct_Hpke_) Default() Hpke {
	return Companion_Hpke_.Create_HRandom_(_dafny.EmptySeq, _dafny.EmptySeq)
}

func (_this Hpke) Dtor_pkR() _dafny.Sequence {
	switch data := _this.Get_().(type) {
	case Hpke_HRandom:
		return data.PkR
	case Hpke_HEnc:
		return data.PkR
	case Hpke_HDh:
		return data.PkR
	default:
		return data.(Hpke_HSchedule).PkR
	}
}

func (_this Hpke) Dtor_info() _dafny.Sequence {
	switch data := _this.Get_().(type) {
	case Hpke_HRandom:
		return data.Info
	case Hpke_HEnc:
		return data.Info
	case Hpke_HDh:
		return data.Info
	default:
		return data.(Hpke_HSchedule).Info
	}
}

func (_this Hpke) Dtor_skE() _dafny.Sequence {
	return _this.Get_().(Hpke_HEnc).SkE
}

func (_this Hpke) Dtor_enc() _dafny.Sequence {
	switch data := _this.Get_().(type) {
	case Hpke_HDh:
		return data.Enc
	default:
		return data.(Hpke_HSchedule).Enc
	}
}

func (_this Hpke) Dtor_stage() _dafny.Int {
	return _this.Get_().(Hpke_HSchedule).Stage
}

func (_this Hpke) Dtor_job() m_Kit_Hkdf.Job {
	return _this.Get_().(Hpke_HSchedule).Job
}

func (_this Hpke) Dtor_shared() _dafny.Sequence {
	return _this.Get_().(Hpke_HSchedule).Shared
}

func (_this Hpke) Dtor_pskIdHash() _dafny.Sequence {
	return _this.Get_().(Hpke_HSchedule).PskIdHash
}

func (_this Hpke) Dtor_infoHash() _dafny.Sequence {
	return _this.Get_().(Hpke_HSchedule).InfoHash
}

func (_this Hpke) Dtor_secret() _dafny.Sequence {
	return _this.Get_().(Hpke_HSchedule).Secret
}

func (_this Hpke) Dtor_key() _dafny.Sequence {
	return _this.Get_().(Hpke_HSchedule).Key
}

func (_this Hpke) Dtor_baseNonce() _dafny.Sequence {
	return _this.Get_().(Hpke_HSchedule).BaseNonce
}

func (_this Hpke) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Hpke_HRandom:
		{
			return "EHBPEvents.Hpke.HRandom" + "(" + _dafny.String(data.PkR) + ", " + _dafny.String(data.Info) + ")"
		}
	case Hpke_HEnc:
		{
			_ = data
			return "EHBPEvents.Hpke.HEnc(<redacted>)"
		}
	case Hpke_HDh:
		{
			return "EHBPEvents.Hpke.HDh" + "(" + _dafny.String(data.Enc) + ", " + _dafny.String(data.PkR) + ", " + _dafny.String(data.Info) + ")"
		}
	case Hpke_HSchedule:
		{
			_ = data
			return "EHBPEvents.Hpke.HSchedule(<redacted>)"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Hpke) Equals(other Hpke) bool {
	switch data1 := _this.Get_().(type) {
	case Hpke_HRandom:
		{
			data2, ok := other.Get_().(Hpke_HRandom)
			return ok && data1.PkR.Equals(data2.PkR) && data1.Info.Equals(data2.Info)
		}
	case Hpke_HEnc:
		{
			data2, ok := other.Get_().(Hpke_HEnc)
			return ok && data1.SkE.Equals(data2.SkE) && data1.PkR.Equals(data2.PkR) && data1.Info.Equals(data2.Info)
		}
	case Hpke_HDh:
		{
			data2, ok := other.Get_().(Hpke_HDh)
			return ok && data1.Enc.Equals(data2.Enc) && data1.PkR.Equals(data2.PkR) && data1.Info.Equals(data2.Info)
		}
	case Hpke_HSchedule:
		{
			data2, ok := other.Get_().(Hpke_HSchedule)
			return ok && data1.Stage.Cmp(data2.Stage) == 0 && data1.Job.Equals(data2.Job) && data1.Enc.Equals(data2.Enc) && data1.PkR.Equals(data2.PkR) && data1.Info.Equals(data2.Info) && data1.Shared.Equals(data2.Shared) && data1.PskIdHash.Equals(data2.PskIdHash) && data1.InfoHash.Equals(data2.InfoHash) && data1.Secret.Equals(data2.Secret) && data1.Key.Equals(data2.Key) && data1.BaseNonce.Equals(data2.BaseNonce)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Hpke) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Hpke)
	return ok && _this.Equals(typed)
}

func Type_Hpke_() _dafny.TypeDescriptor {
	return type_Hpke_{}
}

type type_Hpke_ struct {
}

func (_this type_Hpke_) Default() interface{} {
	return Companion_Hpke_.Default()
}

func (_this type_Hpke_) String() string {
	return "EHBPEvents.Hpke"
}
func (_this Hpke) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Hpke{}

// End of datatype Hpke

// Definition of datatype HpkeOut
type HpkeOut struct {
	Data_HpkeOut_
}

func (_this HpkeOut) Get_() Data_HpkeOut_ {
	return _this.Data_HpkeOut_
}

type Data_HpkeOut_ interface {
	isHpkeOut()
}

type CompanionStruct_HpkeOut_ struct {
}

var Companion_HpkeOut_ = CompanionStruct_HpkeOut_{}

type HpkeOut_HContinue struct {
	H      Hpke
	Action Action
}

func (HpkeOut_HContinue) isHpkeOut() {}

func (CompanionStruct_HpkeOut_) Create_HContinue_(H Hpke, Action Action) HpkeOut {
	return HpkeOut{HpkeOut_HContinue{H, Action}}
}

func (_this HpkeOut) Is_HContinue() bool {
	_, ok := _this.Get_().(HpkeOut_HContinue)
	return ok
}

type HpkeOut_HReady struct {
	Ctx Ctx
	Enc _dafny.Sequence
}

func (HpkeOut_HReady) isHpkeOut() {}

func (CompanionStruct_HpkeOut_) Create_HReady_(Ctx Ctx, Enc _dafny.Sequence) HpkeOut {
	return HpkeOut{HpkeOut_HReady{Ctx, Enc}}
}

func (_this HpkeOut) Is_HReady() bool {
	_, ok := _this.Get_().(HpkeOut_HReady)
	return ok
}

type HpkeOut_HFailed struct {
	Code    m_EHBP.Code
	Message _dafny.Sequence
}

func (HpkeOut_HFailed) isHpkeOut() {}

func (CompanionStruct_HpkeOut_) Create_HFailed_(Code m_EHBP.Code, Message _dafny.Sequence) HpkeOut {
	return HpkeOut{HpkeOut_HFailed{Code, Message}}
}

func (_this HpkeOut) Is_HFailed() bool {
	_, ok := _this.Get_().(HpkeOut_HFailed)
	return ok
}

func (CompanionStruct_HpkeOut_) Default() HpkeOut {
	return Companion_HpkeOut_.Create_HContinue_(Companion_Hpke_.Default(), Companion_Action_.Default())
}

func (_this HpkeOut) Dtor_h() Hpke {
	return _this.Get_().(HpkeOut_HContinue).H
}

func (_this HpkeOut) Dtor_action() Action {
	return _this.Get_().(HpkeOut_HContinue).Action
}

func (_this HpkeOut) Dtor_ctx() Ctx {
	return _this.Get_().(HpkeOut_HReady).Ctx
}

func (_this HpkeOut) Dtor_enc() _dafny.Sequence {
	return _this.Get_().(HpkeOut_HReady).Enc
}

func (_this HpkeOut) Dtor_code() m_EHBP.Code {
	return _this.Get_().(HpkeOut_HFailed).Code
}

func (_this HpkeOut) Dtor_message() _dafny.Sequence {
	return _this.Get_().(HpkeOut_HFailed).Message
}

func (_this HpkeOut) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case HpkeOut_HContinue:
		{
			return "EHBPEvents.HpkeOut.HContinue" + "(" + _dafny.String(data.H) + ", " + _dafny.String(data.Action) + ")"
		}
	case HpkeOut_HReady:
		{
			return "EHBPEvents.HpkeOut.HReady" + "(" + _dafny.String(data.Ctx) + ", " + _dafny.String(data.Enc) + ")"
		}
	case HpkeOut_HFailed:
		{
			return "EHBPEvents.HpkeOut.HFailed" + "(" + _dafny.String(data.Code) + ", " + data.Message.VerbatimString(true) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this HpkeOut) Equals(other HpkeOut) bool {
	switch data1 := _this.Get_().(type) {
	case HpkeOut_HContinue:
		{
			data2, ok := other.Get_().(HpkeOut_HContinue)
			return ok && data1.H.Equals(data2.H) && data1.Action.Equals(data2.Action)
		}
	case HpkeOut_HReady:
		{
			data2, ok := other.Get_().(HpkeOut_HReady)
			return ok && data1.Ctx.Equals(data2.Ctx) && data1.Enc.Equals(data2.Enc)
		}
	case HpkeOut_HFailed:
		{
			data2, ok := other.Get_().(HpkeOut_HFailed)
			return ok && data1.Code.Equals(data2.Code) && data1.Message.Equals(data2.Message)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this HpkeOut) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(HpkeOut)
	return ok && _this.Equals(typed)
}

func Type_HpkeOut_() _dafny.TypeDescriptor {
	return type_HpkeOut_{}
}

type type_HpkeOut_ struct {
}

func (_this type_HpkeOut_) Default() interface{} {
	return Companion_HpkeOut_.Default()
}

func (_this type_HpkeOut_) String() string {
	return "EHBPEvents.HpkeOut"
}
func (_this HpkeOut) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = HpkeOut{}

// End of datatype HpkeOut

// Definition of datatype RespKdf
type RespKdf struct {
	Data_RespKdf_
}

func (_this RespKdf) Get_() Data_RespKdf_ {
	return _this.Data_RespKdf_
}

type Data_RespKdf_ interface {
	isRespKdf()
}

type CompanionStruct_RespKdf_ struct {
}

var Companion_RespKdf_ = CompanionStruct_RespKdf_{}

type RespKdf_RespKdf struct {
	Stage _dafny.Int
	Job   m_Kit_Hkdf.Job
	Prk   _dafny.Sequence
	Key   _dafny.Sequence
}

func (RespKdf_RespKdf) isRespKdf() {}

func (CompanionStruct_RespKdf_) Create_RespKdf_(Stage _dafny.Int, Job m_Kit_Hkdf.Job, Prk _dafny.Sequence, Key _dafny.Sequence) RespKdf {
	return RespKdf{RespKdf_RespKdf{Stage, Job, Prk, Key}}
}

func (_this RespKdf) Is_RespKdf() bool {
	_, ok := _this.Get_().(RespKdf_RespKdf)
	return ok
}

func (CompanionStruct_RespKdf_) Default() RespKdf {
	return Companion_RespKdf_.Create_RespKdf_(_dafny.Zero, m_Kit_Hkdf.Companion_Job_.Default(), _dafny.EmptySeq, _dafny.EmptySeq)
}

func (_this RespKdf) Dtor_stage() _dafny.Int {
	return _this.Get_().(RespKdf_RespKdf).Stage
}

func (_this RespKdf) Dtor_job() m_Kit_Hkdf.Job {
	return _this.Get_().(RespKdf_RespKdf).Job
}

func (_this RespKdf) Dtor_prk() _dafny.Sequence {
	return _this.Get_().(RespKdf_RespKdf).Prk
}

func (_this RespKdf) Dtor_key() _dafny.Sequence {
	return _this.Get_().(RespKdf_RespKdf).Key
}

func (_this RespKdf) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case RespKdf_RespKdf:
		{
			_ = data
			return "EHBPEvents.RespKdf.RespKdf(<redacted>)"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this RespKdf) Equals(other RespKdf) bool {
	switch data1 := _this.Get_().(type) {
	case RespKdf_RespKdf:
		{
			data2, ok := other.Get_().(RespKdf_RespKdf)
			return ok && data1.Stage.Cmp(data2.Stage) == 0 && data1.Job.Equals(data2.Job) && data1.Prk.Equals(data2.Prk) && data1.Key.Equals(data2.Key)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this RespKdf) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(RespKdf)
	return ok && _this.Equals(typed)
}

func Type_RespKdf_() _dafny.TypeDescriptor {
	return type_RespKdf_{}
}

type type_RespKdf_ struct {
}

func (_this type_RespKdf_) Default() interface{} {
	return Companion_RespKdf_.Default()
}

func (_this type_RespKdf_) String() string {
	return "EHBPEvents.RespKdf"
}
func (_this RespKdf) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = RespKdf{}

// End of datatype RespKdf

// Definition of datatype RespKdfOut
type RespKdfOut struct {
	Data_RespKdfOut_
}

func (_this RespKdfOut) Get_() Data_RespKdfOut_ {
	return _this.Data_RespKdfOut_
}

type Data_RespKdfOut_ interface {
	isRespKdfOut()
}

type CompanionStruct_RespKdfOut_ struct {
}

var Companion_RespKdfOut_ = CompanionStruct_RespKdfOut_{}

type RespKdfOut_KContinue struct {
	K      RespKdf
	Action Action
}

func (RespKdfOut_KContinue) isRespKdfOut() {}

func (CompanionStruct_RespKdfOut_) Create_KContinue_(K RespKdf, Action Action) RespKdfOut {
	return RespKdfOut{RespKdfOut_KContinue{K, Action}}
}

func (_this RespKdfOut) Is_KContinue() bool {
	_, ok := _this.Get_().(RespKdfOut_KContinue)
	return ok
}

type RespKdfOut_KReady struct {
	Ctx Ctx
}

func (RespKdfOut_KReady) isRespKdfOut() {}

func (CompanionStruct_RespKdfOut_) Create_KReady_(Ctx Ctx) RespKdfOut {
	return RespKdfOut{RespKdfOut_KReady{Ctx}}
}

func (_this RespKdfOut) Is_KReady() bool {
	_, ok := _this.Get_().(RespKdfOut_KReady)
	return ok
}

type RespKdfOut_KFailed struct {
	Message _dafny.Sequence
}

func (RespKdfOut_KFailed) isRespKdfOut() {}

func (CompanionStruct_RespKdfOut_) Create_KFailed_(Message _dafny.Sequence) RespKdfOut {
	return RespKdfOut{RespKdfOut_KFailed{Message}}
}

func (_this RespKdfOut) Is_KFailed() bool {
	_, ok := _this.Get_().(RespKdfOut_KFailed)
	return ok
}

func (CompanionStruct_RespKdfOut_) Default() RespKdfOut {
	return Companion_RespKdfOut_.Create_KContinue_(Companion_RespKdf_.Default(), Companion_Action_.Default())
}

func (_this RespKdfOut) Dtor_k() RespKdf {
	return _this.Get_().(RespKdfOut_KContinue).K
}

func (_this RespKdfOut) Dtor_action() Action {
	return _this.Get_().(RespKdfOut_KContinue).Action
}

func (_this RespKdfOut) Dtor_ctx() Ctx {
	return _this.Get_().(RespKdfOut_KReady).Ctx
}

func (_this RespKdfOut) Dtor_message() _dafny.Sequence {
	return _this.Get_().(RespKdfOut_KFailed).Message
}

func (_this RespKdfOut) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case RespKdfOut_KContinue:
		{
			return "EHBPEvents.RespKdfOut.KContinue" + "(" + _dafny.String(data.K) + ", " + _dafny.String(data.Action) + ")"
		}
	case RespKdfOut_KReady:
		{
			return "EHBPEvents.RespKdfOut.KReady" + "(" + _dafny.String(data.Ctx) + ")"
		}
	case RespKdfOut_KFailed:
		{
			return "EHBPEvents.RespKdfOut.KFailed" + "(" + data.Message.VerbatimString(true) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this RespKdfOut) Equals(other RespKdfOut) bool {
	switch data1 := _this.Get_().(type) {
	case RespKdfOut_KContinue:
		{
			data2, ok := other.Get_().(RespKdfOut_KContinue)
			return ok && data1.K.Equals(data2.K) && data1.Action.Equals(data2.Action)
		}
	case RespKdfOut_KReady:
		{
			data2, ok := other.Get_().(RespKdfOut_KReady)
			return ok && data1.Ctx.Equals(data2.Ctx)
		}
	case RespKdfOut_KFailed:
		{
			data2, ok := other.Get_().(RespKdfOut_KFailed)
			return ok && data1.Message.Equals(data2.Message)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this RespKdfOut) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(RespKdfOut)
	return ok && _this.Equals(typed)
}

func Type_RespKdfOut_() _dafny.TypeDescriptor {
	return type_RespKdfOut_{}
}

type type_RespKdfOut_ struct {
}

func (_this type_RespKdfOut_) Default() interface{} {
	return Companion_RespKdfOut_.Default()
}

func (_this type_RespKdfOut_) String() string {
	return "EHBPEvents.RespKdfOut"
}
func (_this RespKdfOut) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = RespKdfOut{}

// End of datatype RespKdfOut

// Definition of datatype SessionStore
type SessionStore struct {
	Data_SessionStore_
}

func (_this SessionStore) Get_() Data_SessionStore_ {
	return _this.Data_SessionStore_
}

type Data_SessionStore_ interface {
	isSessionStore()
}

type CompanionStruct_SessionStore_ struct {
}

var Companion_SessionStore_ = CompanionStruct_SessionStore_{}

type SessionStore_SessionStore struct {
	Generation uint64
	Token      m_Std_Wrappers.Option
}

func (SessionStore_SessionStore) isSessionStore() {}

func (CompanionStruct_SessionStore_) Create_SessionStore_(Generation uint64, Token m_Std_Wrappers.Option) SessionStore {
	return SessionStore{SessionStore_SessionStore{Generation, Token}}
}

func (_this SessionStore) Is_SessionStore() bool {
	_, ok := _this.Get_().(SessionStore_SessionStore)
	return ok
}

func (CompanionStruct_SessionStore_) Default() SessionStore {
	return Companion_SessionStore_.Create_SessionStore_(uint64(0), m_Std_Wrappers.Companion_Option_.Default())
}

func (_this SessionStore) Dtor_generation() uint64 {
	return _this.Get_().(SessionStore_SessionStore).Generation
}

func (_this SessionStore) Dtor_token() m_Std_Wrappers.Option {
	return _this.Get_().(SessionStore_SessionStore).Token
}

func (_this SessionStore) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case SessionStore_SessionStore:
		{
			return "EHBPEvents.SessionStore.SessionStore" + "(" + _dafny.String(data.Generation) + ", " + _dafny.String(data.Token) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this SessionStore) Equals(other SessionStore) bool {
	switch data1 := _this.Get_().(type) {
	case SessionStore_SessionStore:
		{
			data2, ok := other.Get_().(SessionStore_SessionStore)
			return ok && data1.Generation == data2.Generation && data1.Token.Equals(data2.Token)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this SessionStore) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(SessionStore)
	return ok && _this.Equals(typed)
}

func Type_SessionStore_() _dafny.TypeDescriptor {
	return type_SessionStore_{}
}

type type_SessionStore_ struct {
}

func (_this type_SessionStore_) Default() interface{} {
	return Companion_SessionStore_.Default()
}

func (_this type_SessionStore_) String() string {
	return "EHBPEvents.SessionStore"
}
func (_this SessionStore) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = SessionStore{}

// End of datatype SessionStore

// Definition of datatype SessionAction
type SessionAction struct {
	Data_SessionAction_
}

func (_this SessionAction) Get_() Data_SessionAction_ {
	return _this.Data_SessionAction_
}

type Data_SessionAction_ interface {
	isSessionAction()
}

type CompanionStruct_SessionAction_ struct {
}

var Companion_SessionAction_ = CompanionStruct_SessionAction_{}

type SessionAction_Begin struct {
}

func (SessionAction_Begin) isSessionAction() {}

func (CompanionStruct_SessionAction_) Create_Begin_() SessionAction {
	return SessionAction{SessionAction_Begin{}}
}

func (_this SessionAction) Is_Begin() bool {
	_, ok := _this.Get_().(SessionAction_Begin)
	return ok
}

type SessionAction_Publish struct {
	Generation uint64
	Token      m_EHBP.Token
}

func (SessionAction_Publish) isSessionAction() {}

func (CompanionStruct_SessionAction_) Create_Publish_(Generation uint64, Token m_EHBP.Token) SessionAction {
	return SessionAction{SessionAction_Publish{Generation, Token}}
}

func (_this SessionAction) Is_Publish() bool {
	_, ok := _this.Get_().(SessionAction_Publish)
	return ok
}

type SessionAction_Clear struct {
	Generation uint64
}

func (SessionAction_Clear) isSessionAction() {}

func (CompanionStruct_SessionAction_) Create_Clear_(Generation uint64) SessionAction {
	return SessionAction{SessionAction_Clear{Generation}}
}

func (_this SessionAction) Is_Clear() bool {
	_, ok := _this.Get_().(SessionAction_Clear)
	return ok
}

func (CompanionStruct_SessionAction_) Default() SessionAction {
	return Companion_SessionAction_.Create_Begin_()
}

func (_this SessionAction) Dtor_generation() uint64 {
	switch data := _this.Get_().(type) {
	case SessionAction_Publish:
		return data.Generation
	default:
		return data.(SessionAction_Clear).Generation
	}
}

func (_this SessionAction) Dtor_token() m_EHBP.Token {
	return _this.Get_().(SessionAction_Publish).Token
}

func (_this SessionAction) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case SessionAction_Begin:
		{
			return "EHBPEvents.SessionAction.Begin"
		}
	case SessionAction_Publish:
		{
			return "EHBPEvents.SessionAction.Publish" + "(" + _dafny.String(data.Generation) + ", " + _dafny.String(data.Token) + ")"
		}
	case SessionAction_Clear:
		{
			return "EHBPEvents.SessionAction.Clear" + "(" + _dafny.String(data.Generation) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this SessionAction) Equals(other SessionAction) bool {
	switch data1 := _this.Get_().(type) {
	case SessionAction_Begin:
		{
			_, ok := other.Get_().(SessionAction_Begin)
			return ok
		}
	case SessionAction_Publish:
		{
			data2, ok := other.Get_().(SessionAction_Publish)
			return ok && data1.Generation == data2.Generation && data1.Token.Equals(data2.Token)
		}
	case SessionAction_Clear:
		{
			data2, ok := other.Get_().(SessionAction_Clear)
			return ok && data1.Generation == data2.Generation
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this SessionAction) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(SessionAction)
	return ok && _this.Equals(typed)
}

func Type_SessionAction_() _dafny.TypeDescriptor {
	return type_SessionAction_{}
}

type type_SessionAction_ struct {
}

func (_this type_SessionAction_) Default() interface{} {
	return Companion_SessionAction_.Default()
}

func (_this type_SessionAction_) String() string {
	return "EHBPEvents.SessionAction"
}
func (_this SessionAction) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = SessionAction{}

// End of datatype SessionAction

// Definition of datatype Dec
type Dec struct {
	Data_Dec_
}

func (_this Dec) Get_() Data_Dec_ {
	return _this.Data_Dec_
}

type Data_Dec_ interface {
	isDec()
}

type CompanionStruct_Dec_ struct {
}

var Companion_Dec_ = CompanionStruct_Dec_{}

type Dec_Dec struct {
	Pending      _dafny.Sequence
	Next         uint64
	Framed       bool
	RequireFrame bool
}

func (Dec_Dec) isDec() {}

func (CompanionStruct_Dec_) Create_Dec_(Pending _dafny.Sequence, Next uint64, Framed bool, RequireFrame bool) Dec {
	return Dec{Dec_Dec{Pending, Next, Framed, RequireFrame}}
}

func (_this Dec) Is_Dec() bool {
	_, ok := _this.Get_().(Dec_Dec)
	return ok
}

func (CompanionStruct_Dec_) Default() Dec {
	return Companion_Dec_.Create_Dec_(_dafny.EmptySeq, uint64(0), false, false)
}

func (_this Dec) Dtor_pending() _dafny.Sequence {
	return _this.Get_().(Dec_Dec).Pending
}

func (_this Dec) Dtor_next() uint64 {
	return _this.Get_().(Dec_Dec).Next
}

func (_this Dec) Dtor_framed() bool {
	return _this.Get_().(Dec_Dec).Framed
}

func (_this Dec) Dtor_requireFrame() bool {
	return _this.Get_().(Dec_Dec).RequireFrame
}

func (_this Dec) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Dec_Dec:
		{
			return "EHBPEvents.Dec.Dec" + "(" + _dafny.String(data.Pending) + ", " + _dafny.String(data.Next) + ", " + _dafny.String(data.Framed) + ", " + _dafny.String(data.RequireFrame) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Dec) Equals(other Dec) bool {
	switch data1 := _this.Get_().(type) {
	case Dec_Dec:
		{
			data2, ok := other.Get_().(Dec_Dec)
			return ok && data1.Pending.Equals(data2.Pending) && data1.Next == data2.Next && data1.Framed == data2.Framed && data1.RequireFrame == data2.RequireFrame
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Dec) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Dec)
	return ok && _this.Equals(typed)
}

func Type_Dec_() _dafny.TypeDescriptor {
	return type_Dec_{}
}

type type_Dec_ struct {
}

func (_this type_Dec_) Default() interface{} {
	return Companion_Dec_.Default()
}

func (_this type_Dec_) String() string {
	return "EHBPEvents.Dec"
}
func (_this Dec) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Dec{}

// End of datatype Dec

// Definition of class Chunk
type Chunk struct {
}

func New_Chunk_() *Chunk {
	_this := Chunk{}

	return &_this
}

type CompanionStruct_Chunk_ struct {
}

var Companion_Chunk_ = CompanionStruct_Chunk_{}

func (*Chunk) String() string {
	return "EHBPEvents.Chunk"
}
func (_this *CompanionStruct_Chunk_) Witness() _dafny.Sequence {
	return _dafny.SeqOf()
}

// End of class Chunk

func Type_Chunk_() _dafny.TypeDescriptor {
	return type_Chunk_{}
}

type type_Chunk_ struct {
}

func (_this type_Chunk_) Default() interface{} {
	return Companion_Chunk_.Witness()
}

func (_this type_Chunk_) String() string {
	return "EHBPEvents.Chunk"
}
func (_this *CompanionStruct_Chunk_) Is_(__source _dafny.Sequence) bool {
	var _4_b _dafny.Sequence = (__source)
	_ = _4_b
	return (_dafny.IntOfUint32((_4_b).Cardinality())).Cmp(_dafny.IntOfInt64(4294967296)) < 0
}

// Definition of datatype Upload
type Upload struct {
	Data_Upload_
}

func (_this Upload) Get_() Data_Upload_ {
	return _this.Data_Upload_
}

type Data_Upload_ interface {
	isUpload()
}

type CompanionStruct_Upload_ struct {
}

var Companion_Upload_ = CompanionStruct_Upload_{}

type Upload_NoUpload struct {
}

func (Upload_NoUpload) isUpload() {}

func (CompanionStruct_Upload_) Create_NoUpload_() Upload {
	return Upload{Upload_NoUpload{}}
}

func (_this Upload) Is_NoUpload() bool {
	_, ok := _this.Get_().(Upload_NoUpload)
	return ok
}

type Upload_Sealing struct {
	Plaintext _dafny.Sequence
	Offset    uint32
	Eof       bool
}

func (Upload_Sealing) isUpload() {}

func (CompanionStruct_Upload_) Create_Sealing_(Plaintext _dafny.Sequence, Offset uint32, Eof bool) Upload {
	return Upload{Upload_Sealing{Plaintext, Offset, Eof}}
}

func (_this Upload) Is_Sealing() bool {
	_, ok := _this.Get_().(Upload_Sealing)
	return ok
}

type Upload_UpReading struct {
	Empty _dafny.Int
}

func (Upload_UpReading) isUpload() {}

func (CompanionStruct_Upload_) Create_UpReading_(Empty _dafny.Int) Upload {
	return Upload{Upload_UpReading{Empty}}
}

func (_this Upload) Is_UpReading() bool {
	_, ok := _this.Get_().(Upload_UpReading)
	return ok
}

type Upload_UpDone struct {
}

func (Upload_UpDone) isUpload() {}

func (CompanionStruct_Upload_) Create_UpDone_() Upload {
	return Upload{Upload_UpDone{}}
}

func (_this Upload) Is_UpDone() bool {
	_, ok := _this.Get_().(Upload_UpDone)
	return ok
}

func (CompanionStruct_Upload_) Default() Upload {
	return Companion_Upload_.Create_NoUpload_()
}

func (_this Upload) Dtor_plaintext() _dafny.Sequence {
	return _this.Get_().(Upload_Sealing).Plaintext
}

func (_this Upload) Dtor_offset() uint32 {
	return _this.Get_().(Upload_Sealing).Offset
}

func (_this Upload) Dtor_eof() bool {
	return _this.Get_().(Upload_Sealing).Eof
}

func (_this Upload) Dtor_empty() _dafny.Int {
	return _this.Get_().(Upload_UpReading).Empty
}

func (_this Upload) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Upload_NoUpload:
		{
			return "EHBPEvents.Upload.NoUpload"
		}
	case Upload_Sealing:
		{
			return "EHBPEvents.Upload.Sealing" + "(" + _dafny.String(data.Plaintext) + ", " + _dafny.String(data.Offset) + ", " + _dafny.String(data.Eof) + ")"
		}
	case Upload_UpReading:
		{
			return "EHBPEvents.Upload.UpReading" + "(" + _dafny.String(data.Empty) + ")"
		}
	case Upload_UpDone:
		{
			return "EHBPEvents.Upload.UpDone"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Upload) Equals(other Upload) bool {
	switch data1 := _this.Get_().(type) {
	case Upload_NoUpload:
		{
			_, ok := other.Get_().(Upload_NoUpload)
			return ok
		}
	case Upload_Sealing:
		{
			data2, ok := other.Get_().(Upload_Sealing)
			return ok && data1.Plaintext.Equals(data2.Plaintext) && data1.Offset == data2.Offset && data1.Eof == data2.Eof
		}
	case Upload_UpReading:
		{
			data2, ok := other.Get_().(Upload_UpReading)
			return ok && data1.Empty.Cmp(data2.Empty) == 0
		}
	case Upload_UpDone:
		{
			_, ok := other.Get_().(Upload_UpDone)
			return ok
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Upload) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Upload)
	return ok && _this.Equals(typed)
}

func Type_Upload_() _dafny.TypeDescriptor {
	return type_Upload_{}
}

type type_Upload_ struct {
}

func (_this type_Upload_) Default() interface{} {
	return Companion_Upload_.Default()
}

func (_this type_Upload_) String() string {
	return "EHBPEvents.Upload"
}
func (_this Upload) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Upload{}

// End of datatype Upload

// Definition of datatype Response
type Response struct {
	Data_Response_
}

func (_this Response) Get_() Data_Response_ {
	return _this.Data_Response_
}

type Data_Response_ interface {
	isResponse()
}

type CompanionStruct_Response_ struct {
}

var Companion_Response_ = CompanionStruct_Response_{}

type Response_AwaitHead struct {
	Encrypted bool
}

func (Response_AwaitHead) isResponse() {}

func (CompanionStruct_Response_) Create_AwaitHead_(Encrypted bool) Response {
	return Response{Response_AwaitHead{Encrypted}}
}

func (_this Response) Is_AwaitHead() bool {
	_, ok := _this.Get_().(Response_AwaitHead)
	return ok
}

type Response_ProblemReading struct {
	Status  _dafny.Int
	Headers _dafny.Sequence
	Data    _dafny.Sequence
}

func (Response_ProblemReading) isResponse() {}

func (CompanionStruct_Response_) Create_ProblemReading_(Status _dafny.Int, Headers _dafny.Sequence, Data _dafny.Sequence) Response {
	return Response{Response_ProblemReading{Status, Headers, Data}}
}

func (_this Response) Is_ProblemReading() bool {
	_, ok := _this.Get_().(Response_ProblemReading)
	return ok
}

type Response_AwaitKeys struct {
	Status       _dafny.Int
	Headers      _dafny.Sequence
	RequireFrame bool
	Kdf          RespKdf
}

func (Response_AwaitKeys) isResponse() {}

func (CompanionStruct_Response_) Create_AwaitKeys_(Status _dafny.Int, Headers _dafny.Sequence, RequireFrame bool, Kdf RespKdf) Response {
	return Response{Response_AwaitKeys{Status, Headers, RequireFrame, Kdf}}
}

func (_this Response) Is_AwaitKeys() bool {
	_, ok := _this.Get_().(Response_AwaitKeys)
	return ok
}

type Response_Body struct {
	Keys Ctx
	Dec  Dec
	Done bool
}

func (Response_Body) isResponse() {}

func (CompanionStruct_Response_) Create_Body_(Keys Ctx, Dec Dec, Done bool) Response {
	return Response{Response_Body{Keys, Dec, Done}}
}

func (_this Response) Is_Body() bool {
	_, ok := _this.Get_().(Response_Body)
	return ok
}

type Response_BodyReading struct {
	Keys Ctx
	Dec  Dec
}

func (Response_BodyReading) isResponse() {}

func (CompanionStruct_Response_) Create_BodyReading_(Keys Ctx, Dec Dec) Response {
	return Response{Response_BodyReading{Keys, Dec}}
}

func (_this Response) Is_BodyReading() bool {
	_, ok := _this.Get_().(Response_BodyReading)
	return ok
}

type Response_Opening struct {
	Keys   Ctx
	Dec    Dec
	Frames _dafny.Sequence
	Chunks _dafny.Sequence
	Eof    bool
}

func (Response_Opening) isResponse() {}

func (CompanionStruct_Response_) Create_Opening_(Keys Ctx, Dec Dec, Frames _dafny.Sequence, Chunks _dafny.Sequence, Eof bool) Response {
	return Response{Response_Opening{Keys, Dec, Frames, Chunks, Eof}}
}

func (_this Response) Is_Opening() bool {
	_, ok := _this.Get_().(Response_Opening)
	return ok
}

type Response_RespEnded struct {
}

func (Response_RespEnded) isResponse() {}

func (CompanionStruct_Response_) Create_RespEnded_() Response {
	return Response{Response_RespEnded{}}
}

func (_this Response) Is_RespEnded() bool {
	_, ok := _this.Get_().(Response_RespEnded)
	return ok
}

func (CompanionStruct_Response_) Default() Response {
	return Companion_Response_.Create_AwaitHead_(false)
}

func (_this Response) Dtor_encrypted() bool {
	return _this.Get_().(Response_AwaitHead).Encrypted
}

func (_this Response) Dtor_status() _dafny.Int {
	switch data := _this.Get_().(type) {
	case Response_ProblemReading:
		return data.Status
	default:
		return data.(Response_AwaitKeys).Status
	}
}

func (_this Response) Dtor_headers() _dafny.Sequence {
	switch data := _this.Get_().(type) {
	case Response_ProblemReading:
		return data.Headers
	default:
		return data.(Response_AwaitKeys).Headers
	}
}

func (_this Response) Dtor_data() _dafny.Sequence {
	return _this.Get_().(Response_ProblemReading).Data
}

func (_this Response) Dtor_requireFrame() bool {
	return _this.Get_().(Response_AwaitKeys).RequireFrame
}

func (_this Response) Dtor_kdf() RespKdf {
	return _this.Get_().(Response_AwaitKeys).Kdf
}

func (_this Response) Dtor_keys() Ctx {
	switch data := _this.Get_().(type) {
	case Response_Body:
		return data.Keys
	case Response_BodyReading:
		return data.Keys
	default:
		return data.(Response_Opening).Keys
	}
}

func (_this Response) Dtor_dec() Dec {
	switch data := _this.Get_().(type) {
	case Response_Body:
		return data.Dec
	case Response_BodyReading:
		return data.Dec
	default:
		return data.(Response_Opening).Dec
	}
}

func (_this Response) Dtor_done() bool {
	return _this.Get_().(Response_Body).Done
}

func (_this Response) Dtor_frames() _dafny.Sequence {
	return _this.Get_().(Response_Opening).Frames
}

func (_this Response) Dtor_chunks() _dafny.Sequence {
	return _this.Get_().(Response_Opening).Chunks
}

func (_this Response) Dtor_eof() bool {
	return _this.Get_().(Response_Opening).Eof
}

func (_this Response) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Response_AwaitHead:
		{
			return "EHBPEvents.Response.AwaitHead" + "(" + _dafny.String(data.Encrypted) + ")"
		}
	case Response_ProblemReading:
		{
			return "EHBPEvents.Response.ProblemReading" + "(" + _dafny.String(data.Status) + ", " + _dafny.String(data.Headers) + ", " + _dafny.String(data.Data) + ")"
		}
	case Response_AwaitKeys:
		{
			return "EHBPEvents.Response.AwaitKeys" + "(" + _dafny.String(data.Status) + ", " + _dafny.String(data.Headers) + ", " + _dafny.String(data.RequireFrame) + ", " + _dafny.String(data.Kdf) + ")"
		}
	case Response_Body:
		{
			return "EHBPEvents.Response.Body" + "(" + _dafny.String(data.Keys) + ", " + _dafny.String(data.Dec) + ", " + _dafny.String(data.Done) + ")"
		}
	case Response_BodyReading:
		{
			return "EHBPEvents.Response.BodyReading" + "(" + _dafny.String(data.Keys) + ", " + _dafny.String(data.Dec) + ")"
		}
	case Response_Opening:
		{
			return "EHBPEvents.Response.Opening" + "(" + _dafny.String(data.Keys) + ", " + _dafny.String(data.Dec) + ", " + _dafny.String(data.Frames) + ", " + _dafny.String(data.Chunks) + ", " + _dafny.String(data.Eof) + ")"
		}
	case Response_RespEnded:
		{
			return "EHBPEvents.Response.RespEnded"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Response) Equals(other Response) bool {
	switch data1 := _this.Get_().(type) {
	case Response_AwaitHead:
		{
			data2, ok := other.Get_().(Response_AwaitHead)
			return ok && data1.Encrypted == data2.Encrypted
		}
	case Response_ProblemReading:
		{
			data2, ok := other.Get_().(Response_ProblemReading)
			return ok && data1.Status.Cmp(data2.Status) == 0 && data1.Headers.Equals(data2.Headers) && data1.Data.Equals(data2.Data)
		}
	case Response_AwaitKeys:
		{
			data2, ok := other.Get_().(Response_AwaitKeys)
			return ok && data1.Status.Cmp(data2.Status) == 0 && data1.Headers.Equals(data2.Headers) && data1.RequireFrame == data2.RequireFrame && data1.Kdf.Equals(data2.Kdf)
		}
	case Response_Body:
		{
			data2, ok := other.Get_().(Response_Body)
			return ok && data1.Keys.Equals(data2.Keys) && data1.Dec.Equals(data2.Dec) && data1.Done == data2.Done
		}
	case Response_BodyReading:
		{
			data2, ok := other.Get_().(Response_BodyReading)
			return ok && data1.Keys.Equals(data2.Keys) && data1.Dec.Equals(data2.Dec)
		}
	case Response_Opening:
		{
			data2, ok := other.Get_().(Response_Opening)
			return ok && data1.Keys.Equals(data2.Keys) && data1.Dec.Equals(data2.Dec) && data1.Frames.Equals(data2.Frames) && data1.Chunks.Equals(data2.Chunks) && data1.Eof == data2.Eof
		}
	case Response_RespEnded:
		{
			_, ok := other.Get_().(Response_RespEnded)
			return ok
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Response) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Response)
	return ok && _this.Equals(typed)
}

func Type_Response_() _dafny.TypeDescriptor {
	return type_Response_{}
}

type type_Response_ struct {
}

func (_this type_Response_) Default() interface{} {
	return Companion_Response_.Default()
}

func (_this type_Response_) String() string {
	return "EHBPEvents.Response"
}
func (_this Response) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Response{}

// End of datatype Response

// Definition of datatype Phase
type Phase struct {
	Data_Phase_
}

func (_this Phase) Get_() Data_Phase_ {
	return _this.Data_Phase_
}

type Data_Phase_ interface {
	isPhase()
}

type CompanionStruct_Phase_ struct {
}

var Companion_Phase_ = CompanionStruct_Phase_{}

type Phase_Idle struct {
}

func (Phase_Idle) isPhase() {}

func (CompanionStruct_Phase_) Create_Idle_() Phase {
	return Phase{Phase_Idle{}}
}

func (_this Phase) Is_Idle() bool {
	_, ok := _this.Get_().(Phase_Idle)
	return ok
}

type Phase_AwaitSession struct {
	HasBody bool
}

func (Phase_AwaitSession) isPhase() {}

func (CompanionStruct_Phase_) Create_AwaitSession_(HasBody bool) Phase {
	return Phase{Phase_AwaitSession{HasBody}}
}

func (_this Phase) Is_AwaitSession() bool {
	_, ok := _this.Get_().(Phase_AwaitSession)
	return ok
}

type Phase_Peeking struct {
	Empty _dafny.Int
}

func (Phase_Peeking) isPhase() {}

func (CompanionStruct_Phase_) Create_Peeking_(Empty _dafny.Int) Phase {
	return Phase{Phase_Peeking{Empty}}
}

func (_this Phase) Is_Peeking() bool {
	_, ok := _this.Get_().(Phase_Peeking)
	return ok
}

type Phase_AwaitSetup struct {
	First    _dafny.Sequence
	FirstEof bool
	Hpke     Hpke
}

func (Phase_AwaitSetup) isPhase() {}

func (CompanionStruct_Phase_) Create_AwaitSetup_(First _dafny.Sequence, FirstEof bool, Hpke Hpke) Phase {
	return Phase{Phase_AwaitSetup{First, FirstEof, Hpke}}
}

func (_this Phase) Is_AwaitSetup() bool {
	_, ok := _this.Get_().(Phase_AwaitSetup)
	return ok
}

type Phase_AwaitExport struct {
	First    _dafny.Sequence
	FirstEof bool
	Enc      _dafny.Sequence
	Job      m_Kit_Hkdf.Job
}

func (Phase_AwaitExport) isPhase() {}

func (CompanionStruct_Phase_) Create_AwaitExport_(First _dafny.Sequence, FirstEof bool, Enc _dafny.Sequence, Job m_Kit_Hkdf.Job) Phase {
	return Phase{Phase_AwaitExport{First, FirstEof, Enc, Job}}
}

func (_this Phase) Is_AwaitExport() bool {
	_, ok := _this.Get_().(Phase_AwaitExport)
	return ok
}

type Phase_Exchanging struct {
	Upload   Upload
	Response Response
}

func (Phase_Exchanging) isPhase() {}

func (CompanionStruct_Phase_) Create_Exchanging_(Upload Upload, Response Response) Phase {
	return Phase{Phase_Exchanging{Upload, Response}}
}

func (_this Phase) Is_Exchanging() bool {
	_, ok := _this.Get_().(Phase_Exchanging)
	return ok
}

type Phase_DiscAwaitHead struct {
}

func (Phase_DiscAwaitHead) isPhase() {}

func (CompanionStruct_Phase_) Create_DiscAwaitHead_() Phase {
	return Phase{Phase_DiscAwaitHead{}}
}

func (_this Phase) Is_DiscAwaitHead() bool {
	_, ok := _this.Get_().(Phase_DiscAwaitHead)
	return ok
}

type Phase_DiscReading struct {
	Data _dafny.Sequence
}

func (Phase_DiscReading) isPhase() {}

func (CompanionStruct_Phase_) Create_DiscReading_(Data _dafny.Sequence) Phase {
	return Phase{Phase_DiscReading{Data}}
}

func (_this Phase) Is_DiscReading() bool {
	_, ok := _this.Get_().(Phase_DiscReading)
	return ok
}

type Phase_Ended struct {
}

func (Phase_Ended) isPhase() {}

func (CompanionStruct_Phase_) Create_Ended_() Phase {
	return Phase{Phase_Ended{}}
}

func (_this Phase) Is_Ended() bool {
	_, ok := _this.Get_().(Phase_Ended)
	return ok
}

func (CompanionStruct_Phase_) Default() Phase {
	return Companion_Phase_.Create_Idle_()
}

func (_this Phase) Dtor_hasBody() bool {
	return _this.Get_().(Phase_AwaitSession).HasBody
}

func (_this Phase) Dtor_empty() _dafny.Int {
	return _this.Get_().(Phase_Peeking).Empty
}

func (_this Phase) Dtor_first() _dafny.Sequence {
	switch data := _this.Get_().(type) {
	case Phase_AwaitSetup:
		return data.First
	default:
		return data.(Phase_AwaitExport).First
	}
}

func (_this Phase) Dtor_firstEof() bool {
	switch data := _this.Get_().(type) {
	case Phase_AwaitSetup:
		return data.FirstEof
	default:
		return data.(Phase_AwaitExport).FirstEof
	}
}

func (_this Phase) Dtor_hpke() Hpke {
	return _this.Get_().(Phase_AwaitSetup).Hpke
}

func (_this Phase) Dtor_enc() _dafny.Sequence {
	return _this.Get_().(Phase_AwaitExport).Enc
}

func (_this Phase) Dtor_job() m_Kit_Hkdf.Job {
	return _this.Get_().(Phase_AwaitExport).Job
}

func (_this Phase) Dtor_upload() Upload {
	return _this.Get_().(Phase_Exchanging).Upload
}

func (_this Phase) Dtor_response() Response {
	return _this.Get_().(Phase_Exchanging).Response
}

func (_this Phase) Dtor_data() _dafny.Sequence {
	return _this.Get_().(Phase_DiscReading).Data
}

func (_this Phase) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Phase_Idle:
		{
			return "EHBPEvents.Phase.Idle"
		}
	case Phase_AwaitSession:
		{
			return "EHBPEvents.Phase.AwaitSession" + "(" + _dafny.String(data.HasBody) + ")"
		}
	case Phase_Peeking:
		{
			return "EHBPEvents.Phase.Peeking" + "(" + _dafny.String(data.Empty) + ")"
		}
	case Phase_AwaitSetup:
		{
			return "EHBPEvents.Phase.AwaitSetup" + "(" + _dafny.String(data.First) + ", " + _dafny.String(data.FirstEof) + ", " + _dafny.String(data.Hpke) + ")"
		}
	case Phase_AwaitExport:
		{
			return "EHBPEvents.Phase.AwaitExport" + "(" + _dafny.String(data.First) + ", " + _dafny.String(data.FirstEof) + ", " + _dafny.String(data.Enc) + ", " + _dafny.String(data.Job) + ")"
		}
	case Phase_Exchanging:
		{
			return "EHBPEvents.Phase.Exchanging" + "(" + _dafny.String(data.Upload) + ", " + _dafny.String(data.Response) + ")"
		}
	case Phase_DiscAwaitHead:
		{
			return "EHBPEvents.Phase.DiscAwaitHead"
		}
	case Phase_DiscReading:
		{
			return "EHBPEvents.Phase.DiscReading" + "(" + _dafny.String(data.Data) + ")"
		}
	case Phase_Ended:
		{
			return "EHBPEvents.Phase.Ended"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Phase) Equals(other Phase) bool {
	switch data1 := _this.Get_().(type) {
	case Phase_Idle:
		{
			_, ok := other.Get_().(Phase_Idle)
			return ok
		}
	case Phase_AwaitSession:
		{
			data2, ok := other.Get_().(Phase_AwaitSession)
			return ok && data1.HasBody == data2.HasBody
		}
	case Phase_Peeking:
		{
			data2, ok := other.Get_().(Phase_Peeking)
			return ok && data1.Empty.Cmp(data2.Empty) == 0
		}
	case Phase_AwaitSetup:
		{
			data2, ok := other.Get_().(Phase_AwaitSetup)
			return ok && data1.First.Equals(data2.First) && data1.FirstEof == data2.FirstEof && data1.Hpke.Equals(data2.Hpke)
		}
	case Phase_AwaitExport:
		{
			data2, ok := other.Get_().(Phase_AwaitExport)
			return ok && data1.First.Equals(data2.First) && data1.FirstEof == data2.FirstEof && data1.Enc.Equals(data2.Enc) && data1.Job.Equals(data2.Job)
		}
	case Phase_Exchanging:
		{
			data2, ok := other.Get_().(Phase_Exchanging)
			return ok && data1.Upload.Equals(data2.Upload) && data1.Response.Equals(data2.Response)
		}
	case Phase_DiscAwaitHead:
		{
			_, ok := other.Get_().(Phase_DiscAwaitHead)
			return ok
		}
	case Phase_DiscReading:
		{
			data2, ok := other.Get_().(Phase_DiscReading)
			return ok && data1.Data.Equals(data2.Data)
		}
	case Phase_Ended:
		{
			_, ok := other.Get_().(Phase_Ended)
			return ok
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Phase) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Phase)
	return ok && _this.Equals(typed)
}

func Type_Phase_() _dafny.TypeDescriptor {
	return type_Phase_{}
}

type type_Phase_ struct {
}

func (_this type_Phase_) Default() interface{} {
	return Companion_Phase_.Default()
}

func (_this type_Phase_) String() string {
	return "EHBPEvents.Phase"
}
func (_this Phase) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Phase{}

// End of datatype Phase

// Definition of datatype State
type State struct {
	Data_State_
}

func (_this State) Get_() Data_State_ {
	return _this.Data_State_
}

type Data_State_ interface {
	isState()
}

type CompanionStruct_State_ struct {
}

var Companion_State_ = CompanionStruct_State_{}

type State_State struct {
	Phase      Phase
	Origin     m_EHBP.Origin
	PublicKey  _dafny.Sequence
	Verb       _dafny.Sequence
	Url        _dafny.Sequence
	Headers    _dafny.Sequence
	Generation uint64
	Published  bool
	Token      m_EHBP.Token
	Ctx        Ctx
}

func (State_State) isState() {}

func (CompanionStruct_State_) Create_State_(Phase Phase, Origin m_EHBP.Origin, PublicKey _dafny.Sequence, Verb _dafny.Sequence, Url _dafny.Sequence, Headers _dafny.Sequence, Generation uint64, Published bool, Token m_EHBP.Token, Ctx Ctx) State {
	return State{State_State{Phase, Origin, PublicKey, Verb, Url, Headers, Generation, Published, Token, Ctx}}
}

func (_this State) Is_State() bool {
	_, ok := _this.Get_().(State_State)
	return ok
}

func (CompanionStruct_State_) Default() State {
	return Companion_State_.Create_State_(Companion_Phase_.Default(), m_EHBP.Companion_Origin_.Default(), _dafny.EmptySeq, _dafny.EmptySeq, _dafny.EmptySeq, _dafny.EmptySeq, uint64(0), false, m_EHBP.Companion_Token_.Default(), Companion_Ctx_.Default())
}

func (_this State) Dtor_phase() Phase {
	return _this.Get_().(State_State).Phase
}

func (_this State) Dtor_origin() m_EHBP.Origin {
	return _this.Get_().(State_State).Origin
}

func (_this State) Dtor_publicKey() _dafny.Sequence {
	return _this.Get_().(State_State).PublicKey
}

func (_this State) Dtor_verb() _dafny.Sequence {
	return _this.Get_().(State_State).Verb
}

func (_this State) Dtor_url() _dafny.Sequence {
	return _this.Get_().(State_State).Url
}

func (_this State) Dtor_headers() _dafny.Sequence {
	return _this.Get_().(State_State).Headers
}

func (_this State) Dtor_generation() uint64 {
	return _this.Get_().(State_State).Generation
}

func (_this State) Dtor_published() bool {
	return _this.Get_().(State_State).Published
}

func (_this State) Dtor_token() m_EHBP.Token {
	return _this.Get_().(State_State).Token
}

func (_this State) Dtor_ctx() Ctx {
	return _this.Get_().(State_State).Ctx
}

func (_this State) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case State_State:
		{
			return "EHBPEvents.State.State" + "(" + _dafny.String(data.Phase) + ", " + _dafny.String(data.Origin) + ", " + _dafny.String(data.PublicKey) + ", " + data.Verb.VerbatimString(true) + ", " + data.Url.VerbatimString(true) + ", " + _dafny.String(data.Headers) + ", " + _dafny.String(data.Generation) + ", " + _dafny.String(data.Published) + ", " + _dafny.String(data.Token) + ", " + _dafny.String(data.Ctx) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this State) Equals(other State) bool {
	switch data1 := _this.Get_().(type) {
	case State_State:
		{
			data2, ok := other.Get_().(State_State)
			return ok && data1.Phase.Equals(data2.Phase) && data1.Origin.Equals(data2.Origin) && data1.PublicKey.Equals(data2.PublicKey) && data1.Verb.Equals(data2.Verb) && data1.Url.Equals(data2.Url) && data1.Headers.Equals(data2.Headers) && data1.Generation == data2.Generation && data1.Published == data2.Published && data1.Token.Equals(data2.Token) && data1.Ctx.Equals(data2.Ctx)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this State) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(State)
	return ok && _this.Equals(typed)
}

func Type_State_() _dafny.TypeDescriptor {
	return type_State_{}
}

type type_State_ struct {
}

func (_this type_State_) Default() interface{} {
	return Companion_State_.Default()
}

func (_this type_State_) String() string {
	return "EHBPEvents.State"
}
func (_this State) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = State{}

// End of datatype State
