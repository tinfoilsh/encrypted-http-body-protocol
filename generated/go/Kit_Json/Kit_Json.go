// Package Kit_Json
// Dafny module Kit_Json compiled into Go

package Kit_Json

import (
	os "os"

	m_Kit_Hex "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Kit_Hex"
	m_Kit_Hkdf "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Kit_Hkdf"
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
	return "Kit_Json.Default__"
}
func (_this *Default__) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = &Default__{}

func (_static *CompanionStruct_Default___) JsonWs(c _dafny.CodePoint) bool {
	return ((((c) == (_dafny.CodePoint(' '))) || ((c) == (_dafny.CodePoint('\t')))) || ((c) == (_dafny.CodePoint('\n')))) || ((c) == (_dafny.CodePoint('\r')))
}
func (_static *CompanionStruct_Default___) IsDigit(c _dafny.CodePoint) bool {
	return ((_dafny.CodePoint('0')) <= (c)) && ((c) <= (_dafny.CodePoint('9')))
}
func (_static *CompanionStruct_Default___) SkipWs(s _dafny.Sequence, i _dafny.Int) _dafny.Int {
	goto TAIL_CALL_START
TAIL_CALL_START:
	if ((i).Cmp(_dafny.IntOfUint32((s).Cardinality())) < 0) && (Companion_Default___.JsonWs((s).Select((i).Uint32()).(_dafny.CodePoint))) {
		var _in0 _dafny.Sequence = s
		_ = _in0
		var _in1 _dafny.Int = (i).Plus(_dafny.One)
		_ = _in1
		s = _in0
		i = _in1
		goto TAIL_CALL_START
	} else {
		return i
	}
}
func (_static *CompanionStruct_Default___) Digits(s _dafny.Sequence, i _dafny.Int) _dafny.Int {
	goto TAIL_CALL_START
TAIL_CALL_START:
	if ((i).Cmp(_dafny.IntOfUint32((s).Cardinality())) < 0) && (Companion_Default___.IsDigit((s).Select((i).Uint32()).(_dafny.CodePoint))) {
		var _in0 _dafny.Sequence = s
		_ = _in0
		var _in1 _dafny.Int = (i).Plus(_dafny.One)
		_ = _in1
		s = _in0
		i = _in1
		goto TAIL_CALL_START
	} else {
		return i
	}
}
func (_static *CompanionStruct_Default___) Hex4(s _dafny.Sequence, i _dafny.Int) m_Std_Wrappers.Option {
	if ((i).Plus(_dafny.IntOfInt64(4))).Cmp(_dafny.IntOfUint32((s).Cardinality())) > 0 {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else {
		var _source0 _dafny.Tuple = _dafny.TupleOf(m_Kit_Hex.Companion_Default___.HexDigitValue((s).Select((i).Uint32()).(_dafny.CodePoint)), m_Kit_Hex.Companion_Default___.HexDigitValue((s).Select(((i).Plus(_dafny.One)).Uint32()).(_dafny.CodePoint)), m_Kit_Hex.Companion_Default___.HexDigitValue((s).Select(((i).Plus(_dafny.IntOfInt64(2))).Uint32()).(_dafny.CodePoint)), m_Kit_Hex.Companion_Default___.HexDigitValue((s).Select(((i).Plus(_dafny.IntOfInt64(3))).Uint32()).(_dafny.CodePoint)))
		_ = _source0
		{
			var _00 m_Std_Wrappers.Option = (*(_source0).IndexInt(0)).(m_Std_Wrappers.Option)
			_ = _00
			if _00.Is_Some() {
				var _0_a uint8 = _00.Get_().(m_Std_Wrappers.Option_Some).Value.(uint8)
				_ = _0_a
				var _10 m_Std_Wrappers.Option = (*(_source0).IndexInt(1)).(m_Std_Wrappers.Option)
				_ = _10
				if _10.Is_Some() {
					var _1_b uint8 = _10.Get_().(m_Std_Wrappers.Option_Some).Value.(uint8)
					_ = _1_b
					var _20 m_Std_Wrappers.Option = (*(_source0).IndexInt(2)).(m_Std_Wrappers.Option)
					_ = _20
					if _20.Is_Some() {
						var _2_c uint8 = _20.Get_().(m_Std_Wrappers.Option_Some).Value.(uint8)
						_ = _2_c
						var _30 m_Std_Wrappers.Option = (*(_source0).IndexInt(3)).(m_Std_Wrappers.Option)
						_ = _30
						if _30.Is_Some() {
							var _3_d uint8 = _30.Get_().(m_Std_Wrappers.Option_Some).Value.(uint8)
							_ = _3_d
							return m_Std_Wrappers.Companion_Option_.Create_Some_(((((_dafny.IntOfUint8(_0_a)).Times(_dafny.IntOfInt64(4096))).Plus((_dafny.IntOfUint8(_1_b)).Times(_dafny.IntOfInt64(256)))).Plus((_dafny.IntOfUint8(_2_c)).Times(_dafny.IntOfInt64(16)))).Plus(_dafny.IntOfUint8(_3_d)))
						}
					}
				}
			}
		}
		{
			return m_Std_Wrappers.Companion_Option_.Create_None_()
		}
	}
}
func (_static *CompanionStruct_Default___) Keep(acc _dafny.Sequence, add _dafny.Sequence) _dafny.Sequence {
	if (_dafny.IntOfUint32((acc).Cardinality())).Cmp(Companion_Default___.MaxJsonStringChars()) >= 0 {
		return acc
	} else if ((_dafny.IntOfUint32((acc).Cardinality())).Plus(_dafny.IntOfUint32((add).Cardinality()))).Cmp(Companion_Default___.MaxJsonStringChars()) <= 0 {
		return _dafny.Companion_Sequence_.Concatenate(acc, add)
	} else {
		return _dafny.Companion_Sequence_.Concatenate(acc, (add).Take(((Companion_Default___.MaxJsonStringChars()).Minus(_dafny.IntOfUint32((acc).Cardinality()))).Uint32()))
	}
}
func (_static *CompanionStruct_Default___) LiteralEnd(s _dafny.Sequence, i _dafny.Int) _dafny.Int {
	goto TAIL_CALL_START
TAIL_CALL_START:
	if ((((i).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0) || (((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('"')))) || (((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('\\')))) || ((_dafny.IntOfInt32(rune((s).Select((i).Uint32()).(_dafny.CodePoint)))).Cmp(_dafny.IntOfInt64(32)) < 0) {
		return i
	} else {
		var _in0 _dafny.Sequence = s
		_ = _in0
		var _in1 _dafny.Int = (i).Plus(_dafny.One)
		_ = _in1
		s = _in0
		i = _in1
		goto TAIL_CALL_START
	}
}
func (_static *CompanionStruct_Default___) ParseString(s _dafny.Sequence, i _dafny.Int, acc _dafny.Sequence) m_Std_Wrappers.Option {
	goto TAIL_CALL_START
TAIL_CALL_START:
	var _0_j _dafny.Int = Companion_Default___.LiteralEnd(s, i)
	_ = _0_j
	var _1_run _dafny.Sequence = Companion_Default___.Keep(acc, (s).Subsequence((i).Uint32(), (_0_j).Uint32()))
	_ = _1_run
	if (_0_j).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else if ((s).Select((_0_j).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('"')) {
		return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(_1_run, (_0_j).Plus(_dafny.One)))
	} else if (_dafny.IntOfInt32(rune((s).Select((_0_j).Uint32()).(_dafny.CodePoint)))).Cmp(_dafny.IntOfInt64(32)) < 0 {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else if ((_0_j).Plus(_dafny.One)).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else {
		var _2_c _dafny.CodePoint = (s).Select(((_0_j).Plus(_dafny.One)).Uint32()).(_dafny.CodePoint)
		_ = _2_c
		if (((_2_c) == (_dafny.CodePoint('"'))) || ((_2_c) == (_dafny.CodePoint('\\')))) || ((_2_c) == (_dafny.CodePoint('/'))) {
			var _in0 _dafny.Sequence = s
			_ = _in0
			var _in1 _dafny.Int = (_0_j).Plus(_dafny.IntOfInt64(2))
			_ = _in1
			var _in2 _dafny.Sequence = Companion_Default___.Keep(_1_run, _dafny.SeqOf(_2_c))
			_ = _in2
			s = _in0
			i = _in1
			acc = _in2
			goto TAIL_CALL_START
		} else if (_2_c) == (_dafny.CodePoint('b')) {
			var _in3 _dafny.Sequence = s
			_ = _in3
			var _in4 _dafny.Int = (_0_j).Plus(_dafny.IntOfInt64(2))
			_ = _in4
			var _in5 _dafny.Sequence = Companion_Default___.Keep(_1_run, _dafny.SeqOf(_dafny.CodePoint((_dafny.IntOfInt64(8)).Int32())))
			_ = _in5
			s = _in3
			i = _in4
			acc = _in5
			goto TAIL_CALL_START
		} else if (_2_c) == (_dafny.CodePoint('f')) {
			var _in6 _dafny.Sequence = s
			_ = _in6
			var _in7 _dafny.Int = (_0_j).Plus(_dafny.IntOfInt64(2))
			_ = _in7
			var _in8 _dafny.Sequence = Companion_Default___.Keep(_1_run, _dafny.SeqOf(_dafny.CodePoint((_dafny.IntOfInt64(12)).Int32())))
			_ = _in8
			s = _in6
			i = _in7
			acc = _in8
			goto TAIL_CALL_START
		} else if (_2_c) == (_dafny.CodePoint('n')) {
			var _in9 _dafny.Sequence = s
			_ = _in9
			var _in10 _dafny.Int = (_0_j).Plus(_dafny.IntOfInt64(2))
			_ = _in10
			var _in11 _dafny.Sequence = Companion_Default___.Keep(_1_run, _dafny.SeqOf(_dafny.CodePoint('\n')))
			_ = _in11
			s = _in9
			i = _in10
			acc = _in11
			goto TAIL_CALL_START
		} else if (_2_c) == (_dafny.CodePoint('r')) {
			var _in12 _dafny.Sequence = s
			_ = _in12
			var _in13 _dafny.Int = (_0_j).Plus(_dafny.IntOfInt64(2))
			_ = _in13
			var _in14 _dafny.Sequence = Companion_Default___.Keep(_1_run, _dafny.SeqOf(_dafny.CodePoint('\r')))
			_ = _in14
			s = _in12
			i = _in13
			acc = _in14
			goto TAIL_CALL_START
		} else if (_2_c) == (_dafny.CodePoint('t')) {
			var _in15 _dafny.Sequence = s
			_ = _in15
			var _in16 _dafny.Int = (_0_j).Plus(_dafny.IntOfInt64(2))
			_ = _in16
			var _in17 _dafny.Sequence = Companion_Default___.Keep(_1_run, _dafny.SeqOf(_dafny.CodePoint('\t')))
			_ = _in17
			s = _in15
			i = _in16
			acc = _in17
			goto TAIL_CALL_START
		} else if (_2_c) != (_dafny.CodePoint('u')) /* dircomp */ {
			return m_Std_Wrappers.Companion_Option_.Create_None_()
		} else {
			var _source0 m_Std_Wrappers.Option = Companion_Default___.Hex4(s, (_0_j).Plus(_dafny.IntOfInt64(2)))
			_ = _source0
			{
				if _source0.Is_None() {
					return m_Std_Wrappers.Companion_Option_.Create_None_()
				}
			}
			{
				var _3_cp _dafny.Int = _source0.Get_().(m_Std_Wrappers.Option_Some).Value.(_dafny.Int)
				_ = _3_cp
				if ((_dafny.IntOfInt64(55296)).Cmp(_3_cp) <= 0) && ((_3_cp).Cmp(_dafny.IntOfInt64(56319)) <= 0) {
					var _4_lo m_Std_Wrappers.Option = (func() m_Std_Wrappers.Option {
						if ((((_0_j).Plus(_dafny.IntOfInt64(8))).Cmp(_dafny.IntOfUint32((s).Cardinality())) <= 0) && (((s).Select(((_0_j).Plus(_dafny.IntOfInt64(6))).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('\\')))) && (((s).Select(((_0_j).Plus(_dafny.IntOfInt64(7))).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('u'))) {
							return Companion_Default___.Hex4(s, (_0_j).Plus(_dafny.IntOfInt64(8)))
						}
						return m_Std_Wrappers.Companion_Option_.Create_None_()
					})()
					_ = _4_lo
					if ((_4_lo).Is_Some()) && (((_dafny.IntOfInt64(56320)).Cmp((_4_lo).Dtor_value().(_dafny.Int)) <= 0) && (((_4_lo).Dtor_value().(_dafny.Int)).Cmp(_dafny.IntOfInt64(57343)) <= 0)) {
						var _in18 _dafny.Sequence = s
						_ = _in18
						var _in19 _dafny.Int = (_0_j).Plus(_dafny.IntOfInt64(12))
						_ = _in19
						var _in20 _dafny.Sequence = Companion_Default___.Keep(_1_run, _dafny.SeqOf(_dafny.CodePoint((((_dafny.IntOfInt64(65536)).Plus(((_3_cp).Minus(_dafny.IntOfInt64(55296))).Times(_dafny.IntOfInt64(1024)))).Plus(((_4_lo).Dtor_value().(_dafny.Int)).Minus(_dafny.IntOfInt64(56320)))).Int32())))
						_ = _in20
						s = _in18
						i = _in19
						acc = _in20
						goto TAIL_CALL_START
					} else {
						var _in21 _dafny.Sequence = s
						_ = _in21
						var _in22 _dafny.Int = (_0_j).Plus(_dafny.IntOfInt64(6))
						_ = _in22
						var _in23 _dafny.Sequence = Companion_Default___.Keep(_1_run, _dafny.SeqOf(_dafny.CodePoint((_dafny.IntOfInt64(65533)).Int32())))
						_ = _in23
						s = _in21
						i = _in22
						acc = _in23
						goto TAIL_CALL_START
					}
				} else if ((_dafny.IntOfInt64(56320)).Cmp(_3_cp) <= 0) && ((_3_cp).Cmp(_dafny.IntOfInt64(57343)) <= 0) {
					var _in24 _dafny.Sequence = s
					_ = _in24
					var _in25 _dafny.Int = (_0_j).Plus(_dafny.IntOfInt64(6))
					_ = _in25
					var _in26 _dafny.Sequence = Companion_Default___.Keep(_1_run, _dafny.SeqOf(_dafny.CodePoint((_dafny.IntOfInt64(65533)).Int32())))
					_ = _in26
					s = _in24
					i = _in25
					acc = _in26
					goto TAIL_CALL_START
				} else {
					var _in27 _dafny.Sequence = s
					_ = _in27
					var _in28 _dafny.Int = (_0_j).Plus(_dafny.IntOfInt64(6))
					_ = _in28
					var _in29 _dafny.Sequence = Companion_Default___.Keep(_1_run, _dafny.SeqOf(_dafny.CodePoint((_3_cp).Int32())))
					_ = _in29
					s = _in27
					i = _in28
					acc = _in29
					goto TAIL_CALL_START
				}
			}
		}
	}
}
func (_static *CompanionStruct_Default___) Frac(s _dafny.Sequence, i _dafny.Int) m_Std_Wrappers.Option {
	if ((i).Cmp(_dafny.IntOfUint32((s).Cardinality())) < 0) && (((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('.'))) {
		if (((i).Plus(_dafny.One)).Cmp(_dafny.IntOfUint32((s).Cardinality())) < 0) && (Companion_Default___.IsDigit((s).Select(((i).Plus(_dafny.One)).Uint32()).(_dafny.CodePoint))) {
			return m_Std_Wrappers.Companion_Option_.Create_Some_(Companion_Default___.Digits(s, (i).Plus(_dafny.One)))
		} else {
			return m_Std_Wrappers.Companion_Option_.Create_None_()
		}
	} else {
		return m_Std_Wrappers.Companion_Option_.Create_Some_(i)
	}
}
func (_static *CompanionStruct_Default___) Exponent(s _dafny.Sequence, i _dafny.Int) m_Std_Wrappers.Option {
	if ((i).Cmp(_dafny.IntOfUint32((s).Cardinality())) < 0) && ((((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('e'))) || (((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('E')))) {
		var _0_j _dafny.Int = (func() _dafny.Int {
			if (((i).Plus(_dafny.One)).Cmp(_dafny.IntOfUint32((s).Cardinality())) < 0) && ((((s).Select(((i).Plus(_dafny.One)).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('+'))) || (((s).Select(((i).Plus(_dafny.One)).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('-')))) {
				return (i).Plus(_dafny.IntOfInt64(2))
			}
			return (i).Plus(_dafny.One)
		})()
		_ = _0_j
		if ((_0_j).Cmp(_dafny.IntOfUint32((s).Cardinality())) < 0) && (Companion_Default___.IsDigit((s).Select((_0_j).Uint32()).(_dafny.CodePoint))) {
			return m_Std_Wrappers.Companion_Option_.Create_Some_(Companion_Default___.Digits(s, _0_j))
		} else {
			return m_Std_Wrappers.Companion_Option_.Create_None_()
		}
	} else {
		return m_Std_Wrappers.Companion_Option_.Create_Some_(i)
	}
}
func (_static *CompanionStruct_Default___) ParseNumber(s _dafny.Sequence, i _dafny.Int) m_Std_Wrappers.Option {
	var _0_j _dafny.Int = (func() _dafny.Int {
		if ((i).Cmp(_dafny.IntOfUint32((s).Cardinality())) < 0) && (((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('-'))) {
			return (i).Plus(_dafny.One)
		}
		return i
	})()
	_ = _0_j
	if (_0_j).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else {
		var _1_k m_Std_Wrappers.Option = (func() m_Std_Wrappers.Option {
			if ((s).Select((_0_j).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('0')) {
				return m_Std_Wrappers.Companion_Option_.Create_Some_((_0_j).Plus(_dafny.One))
			}
			return (func() m_Std_Wrappers.Option {
				if Companion_Default___.IsDigit((s).Select((_0_j).Uint32()).(_dafny.CodePoint)) {
					return m_Std_Wrappers.Companion_Option_.Create_Some_(Companion_Default___.Digits(s, (_0_j).Plus(_dafny.One)))
				}
				return m_Std_Wrappers.Companion_Option_.Create_None_()
			})()
		})()
		_ = _1_k
		if (_1_k).Is_None() {
			return m_Std_Wrappers.Companion_Option_.Create_None_()
		} else {
			var _source0 m_Std_Wrappers.Option = Companion_Default___.Frac(s, (_1_k).Dtor_value().(_dafny.Int))
			_ = _source0
			{
				if _source0.Is_None() {
					return m_Std_Wrappers.Companion_Option_.Create_None_()
				}
			}
			{
				var _2_f _dafny.Int = _source0.Get_().(m_Std_Wrappers.Option_Some).Value.(_dafny.Int)
				_ = _2_f
				var _source1 m_Std_Wrappers.Option = Companion_Default___.Exponent(s, _2_f)
				_ = _source1
				{
					if _source1.Is_None() {
						return m_Std_Wrappers.Companion_Option_.Create_None_()
					}
				}
				{
					var _3_end _dafny.Int = _source1.Get_().(m_Std_Wrappers.Option_Some).Value.(_dafny.Int)
					_ = _3_end
					return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(Companion_Value_.Create_JNumber_((s).Subsequence((i).Uint32(), (_3_end).Uint32())), _3_end))
				}
			}
		}
	}
}
func (_static *CompanionStruct_Default___) Literal(s _dafny.Sequence, i _dafny.Int, word _dafny.Sequence, value Value) m_Std_Wrappers.Option {
	if (((i).Plus(_dafny.IntOfUint32((word).Cardinality()))).Cmp(_dafny.IntOfUint32((s).Cardinality())) <= 0) && (_dafny.Companion_Sequence_.Equal((s).Subsequence((i).Uint32(), ((i).Plus(_dafny.IntOfUint32((word).Cardinality()))).Uint32()), word)) {
		return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(value, (i).Plus(_dafny.IntOfUint32((word).Cardinality()))))
	} else {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	}
}
func (_static *CompanionStruct_Default___) ParseValue(s _dafny.Sequence, i _dafny.Int, depth _dafny.Int) m_Std_Wrappers.Option {
	if (i).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else if ((((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('{'))) || (((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('[')))) && ((depth).Cmp(Companion_Default___.MaxJsonDepth()) >= 0) {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else if ((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('{')) {
		return Companion_Default___.ParseMembers(s, Companion_Default___.SkipWs(s, (i).Plus(_dafny.One)), (depth).Plus(_dafny.One), _dafny.SeqOf(), true)
	} else if ((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('[')) {
		return Companion_Default___.ParseItems(s, Companion_Default___.SkipWs(s, (i).Plus(_dafny.One)), (depth).Plus(_dafny.One), _dafny.SeqOf(), true)
	} else if ((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('"')) {
		var _source0 m_Std_Wrappers.Option = Companion_Default___.ParseString(s, (i).Plus(_dafny.One), _dafny.SeqOf())
		_ = _source0
		{
			if _source0.Is_None() {
				return m_Std_Wrappers.Companion_Option_.Create_None_()
			}
		}
		{
			var value0 _dafny.Tuple = _source0.Get_().(m_Std_Wrappers.Option_Some).Value.(_dafny.Tuple)
			_ = value0
			var _0_str _dafny.Sequence = (*(value0).IndexInt(0)).(_dafny.Sequence)
			_ = _0_str
			var _1_j _dafny.Int = (*(value0).IndexInt(1)).(_dafny.Int)
			_ = _1_j
			return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(Companion_Value_.Create_JString_(_0_str), _1_j))
		}
	} else if ((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('t')) {
		return Companion_Default___.Literal(s, i, _dafny.UnicodeSeqOfUtf8Bytes("true"), Companion_Value_.Create_JBool_(true))
	} else if ((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('f')) {
		return Companion_Default___.Literal(s, i, _dafny.UnicodeSeqOfUtf8Bytes("false"), Companion_Value_.Create_JBool_(false))
	} else if ((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('n')) {
		return Companion_Default___.Literal(s, i, _dafny.UnicodeSeqOfUtf8Bytes("null"), Companion_Value_.Create_JNull_())
	} else {
		return Companion_Default___.ParseNumber(s, i)
	}
}
func (_static *CompanionStruct_Default___) ItemsFrom(s _dafny.Sequence, i _dafny.Int, depth _dafny.Int, acc _dafny.Sequence, first bool) m_Std_Wrappers.Option {
	if (i).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else if (first) && (((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint(']'))) {
		return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(Companion_Value_.Create_JArray_(acc), (i).Plus(_dafny.One)))
	} else {
		var _source0 m_Std_Wrappers.Option = Companion_Default___.ParseValue(s, i, depth)
		_ = _source0
		{
			if _source0.Is_None() {
				return m_Std_Wrappers.Companion_Option_.Create_None_()
			}
		}
		{
			var value0 _dafny.Tuple = _source0.Get_().(m_Std_Wrappers.Option_Some).Value.(_dafny.Tuple)
			_ = value0
			var _0_v Value = (*(value0).IndexInt(0)).(Value)
			_ = _0_v
			var _1_k _dafny.Int = (*(value0).IndexInt(1)).(_dafny.Int)
			_ = _1_k
			var _2_m _dafny.Int = Companion_Default___.SkipWs(s, _1_k)
			_ = _2_m
			if (_2_m).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
				return m_Std_Wrappers.Companion_Option_.Create_None_()
			} else if ((s).Select((_2_m).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint(',')) {
				return Companion_Default___.ItemsFrom(s, Companion_Default___.SkipWs(s, (_2_m).Plus(_dafny.One)), depth, _dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(_0_v)), false)
			} else if ((s).Select((_2_m).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint(']')) {
				return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(Companion_Value_.Create_JArray_(_dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(_0_v))), (_2_m).Plus(_dafny.One)))
			} else {
				return m_Std_Wrappers.Companion_Option_.Create_None_()
			}
		}
	}
}
func (_static *CompanionStruct_Default___) ParseItems(s _dafny.Sequence, i _dafny.Int, depth _dafny.Int, acc _dafny.Sequence, first bool) m_Std_Wrappers.Option {
	var r m_Std_Wrappers.Option = m_Std_Wrappers.Companion_Option_.Default()
	_ = r
	var _0_a _dafny.Array
	_ = _0_a
	var _len0_0 _dafny.Int = _dafny.Zero
	_ = _len0_0
	var _nw0 _dafny.Array
	_ = _nw0
	if _len0_0.Cmp(_dafny.Zero) == 0 {
		_nw0 = _dafny.NewArray(_len0_0)
	} else {
		var _init0 func(_dafny.Int) Value = func(_1___v1 _dafny.Int) Value {
			return Companion_Value_.Create_JNull_()
		}
		_ = _init0
		var _element0_0 = _init0(_dafny.Zero)
		_ = _element0_0
		_nw0 = _dafny.NewArrayFromExample(_element0_0, nil, _len0_0)
		(_nw0).ArraySet1(_element0_0, 0)
		var _nativeLen0_0 = (_len0_0).Int()
		_ = _nativeLen0_0
		for _i0_0 := 1; _i0_0 < _nativeLen0_0; _i0_0++ {
			(_nw0).ArraySet1(_init0(_dafny.IntOf(_i0_0)), _i0_0)
		}
	}
	_0_a = _nw0
	var _2_n _dafny.Int
	_ = _2_n
	var _3_j _dafny.Int
	_ = _3_j
	var _4_f bool
	_ = _4_f
	var _rhs0 _dafny.Int = _dafny.Zero
	_ = _rhs0
	var _rhs1 _dafny.Int = i
	_ = _rhs1
	var _rhs2 bool = first
	_ = _rhs2
	_2_n = _rhs0
	_3_j = _rhs1
	_4_f = _rhs2
	for true {
		if (_3_j).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
			r = m_Std_Wrappers.Companion_Option_.Create_None_()
			return r
		}
		if (_4_f) && (((s).Select((_3_j).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint(']'))) {
			r = m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(Companion_Value_.Create_JArray_(_dafny.Companion_Sequence_.Concatenate(acc, _dafny.ArrayRangeToSeq(_0_a, _dafny.NilInt, (_2_n)))), (_3_j).Plus(_dafny.One)))
			return r
		}
		var _5_r m_Std_Wrappers.Option
		_ = _5_r
		_5_r = Companion_Default___.ParseValue(s, _3_j, depth)
		if (_5_r).Is_None() {
			r = m_Std_Wrappers.Companion_Option_.Create_None_()
			return r
		}
		var _let_tmp_rhs0 _dafny.Tuple = (_5_r).Dtor_value().(_dafny.Tuple)
		_ = _let_tmp_rhs0
		var _6_v Value = (*(_let_tmp_rhs0).IndexInt(0)).(Value)
		_ = _6_v
		var _7_k _dafny.Int = (*(_let_tmp_rhs0).IndexInt(1)).(_dafny.Int)
		_ = _7_k
		var _8_m _dafny.Int
		_ = _8_m
		_8_m = Companion_Default___.SkipWs(s, _7_k)
		if (_8_m).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
			r = m_Std_Wrappers.Companion_Option_.Create_None_()
			return r
		}
		if ((s).Select((_8_m).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint(']')) {
			r = m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(Companion_Value_.Create_JArray_(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(acc, _dafny.ArrayRangeToSeq(_0_a, _dafny.NilInt, (_2_n))), _dafny.SeqOf(_6_v))), (_8_m).Plus(_dafny.One)))
			return r
		}
		if ((s).Select((_8_m).Uint32()).(_dafny.CodePoint)) != (_dafny.CodePoint(',')) /* dircomp */ {
			r = m_Std_Wrappers.Companion_Option_.Create_None_()
			return r
		}
		var _out0 _dafny.Array
		_ = _out0
		_out0 = Companion_Default___.Append(_0_a, _2_n, _6_v)
		_0_a = _out0
		var _rhs3 _dafny.Int = (_2_n).Plus(_dafny.One)
		_ = _rhs3
		var _rhs4 _dafny.Int = Companion_Default___.SkipWs(s, (_8_m).Plus(_dafny.One))
		_ = _rhs4
		var _rhs5 bool = false
		_ = _rhs5
		_2_n = _rhs3
		_3_j = _rhs4
		_4_f = _rhs5
	}
	return r
}
func (_static *CompanionStruct_Default___) MembersFrom(s _dafny.Sequence, i _dafny.Int, depth _dafny.Int, acc _dafny.Sequence, first bool) m_Std_Wrappers.Option {
	if (i).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else if (first) && (((s).Select((i).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('}'))) {
		return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(Companion_Value_.Create_JObject_(acc), (i).Plus(_dafny.One)))
	} else if ((s).Select((i).Uint32()).(_dafny.CodePoint)) != (_dafny.CodePoint('"')) /* dircomp */ {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else {
		var _source0 m_Std_Wrappers.Option = Companion_Default___.ParseString(s, (i).Plus(_dafny.One), _dafny.SeqOf())
		_ = _source0
		{
			if _source0.Is_None() {
				return m_Std_Wrappers.Companion_Option_.Create_None_()
			}
		}
		{
			var value0 _dafny.Tuple = _source0.Get_().(m_Std_Wrappers.Option_Some).Value.(_dafny.Tuple)
			_ = value0
			var _0_name _dafny.Sequence = (*(value0).IndexInt(0)).(_dafny.Sequence)
			_ = _0_name
			var _1_k _dafny.Int = (*(value0).IndexInt(1)).(_dafny.Int)
			_ = _1_k
			var _2_c _dafny.Int = Companion_Default___.SkipWs(s, _1_k)
			_ = _2_c
			if ((_2_c).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0) || (((s).Select((_2_c).Uint32()).(_dafny.CodePoint)) != (_dafny.CodePoint(':')) /* dircomp */) {
				return m_Std_Wrappers.Companion_Option_.Create_None_()
			} else {
				var _source1 m_Std_Wrappers.Option = Companion_Default___.ParseValue(s, Companion_Default___.SkipWs(s, (_2_c).Plus(_dafny.One)), depth)
				_ = _source1
				{
					if _source1.Is_None() {
						return m_Std_Wrappers.Companion_Option_.Create_None_()
					}
				}
				{
					var value1 _dafny.Tuple = _source1.Get_().(m_Std_Wrappers.Option_Some).Value.(_dafny.Tuple)
					_ = value1
					var _3_v Value = (*(value1).IndexInt(0)).(Value)
					_ = _3_v
					var _4_k2 _dafny.Int = (*(value1).IndexInt(1)).(_dafny.Int)
					_ = _4_k2
					var _5_m _dafny.Int = Companion_Default___.SkipWs(s, _4_k2)
					_ = _5_m
					if (_5_m).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
						return m_Std_Wrappers.Companion_Option_.Create_None_()
					} else if ((s).Select((_5_m).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint(',')) {
						return Companion_Default___.MembersFrom(s, Companion_Default___.SkipWs(s, (_5_m).Plus(_dafny.One)), depth, _dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(_dafny.TupleOf(_0_name, _3_v))), false)
					} else if ((s).Select((_5_m).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('}')) {
						return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(Companion_Value_.Create_JObject_(_dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(_dafny.TupleOf(_0_name, _3_v)))), (_5_m).Plus(_dafny.One)))
					} else {
						return m_Std_Wrappers.Companion_Option_.Create_None_()
					}
				}
			}
		}
	}
}
func (_static *CompanionStruct_Default___) ParseMembers(s _dafny.Sequence, i _dafny.Int, depth _dafny.Int, acc _dafny.Sequence, first bool) m_Std_Wrappers.Option {
	var r m_Std_Wrappers.Option = m_Std_Wrappers.Companion_Option_.Default()
	_ = r
	var _0_a _dafny.Array
	_ = _0_a
	var _len0_0 _dafny.Int = _dafny.Zero
	_ = _len0_0
	var _nw0 _dafny.Array
	_ = _nw0
	if _len0_0.Cmp(_dafny.Zero) == 0 {
		_nw0 = _dafny.NewArray(_len0_0)
	} else {
		var _init0 func(_dafny.Int) _dafny.Tuple = func(_1___v2 _dafny.Int) _dafny.Tuple {
			return _dafny.TupleOf(_dafny.UnicodeSeqOfUtf8Bytes(""), Companion_Value_.Create_JNull_())
		}
		_ = _init0
		var _element0_0 = _init0(_dafny.Zero)
		_ = _element0_0
		_nw0 = _dafny.NewArrayFromExample(_element0_0, nil, _len0_0)
		(_nw0).ArraySet1(_element0_0, 0)
		var _nativeLen0_0 = (_len0_0).Int()
		_ = _nativeLen0_0
		for _i0_0 := 1; _i0_0 < _nativeLen0_0; _i0_0++ {
			(_nw0).ArraySet1(_init0(_dafny.IntOf(_i0_0)), _i0_0)
		}
	}
	_0_a = _nw0
	var _2_n _dafny.Int
	_ = _2_n
	var _3_j _dafny.Int
	_ = _3_j
	var _4_f bool
	_ = _4_f
	var _rhs0 _dafny.Int = _dafny.Zero
	_ = _rhs0
	var _rhs1 _dafny.Int = i
	_ = _rhs1
	var _rhs2 bool = first
	_ = _rhs2
	_2_n = _rhs0
	_3_j = _rhs1
	_4_f = _rhs2
	for true {
		if (_3_j).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
			r = m_Std_Wrappers.Companion_Option_.Create_None_()
			return r
		}
		if (_4_f) && (((s).Select((_3_j).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('}'))) {
			r = m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(Companion_Value_.Create_JObject_(_dafny.Companion_Sequence_.Concatenate(acc, _dafny.ArrayRangeToSeq(_0_a, _dafny.NilInt, (_2_n)))), (_3_j).Plus(_dafny.One)))
			return r
		}
		if ((s).Select((_3_j).Uint32()).(_dafny.CodePoint)) != (_dafny.CodePoint('"')) /* dircomp */ {
			r = m_Std_Wrappers.Companion_Option_.Create_None_()
			return r
		}
		var _5_rn m_Std_Wrappers.Option
		_ = _5_rn
		_5_rn = Companion_Default___.ParseString(s, (_3_j).Plus(_dafny.One), _dafny.SeqOf())
		if (_5_rn).Is_None() {
			r = m_Std_Wrappers.Companion_Option_.Create_None_()
			return r
		}
		var _let_tmp_rhs0 _dafny.Tuple = (_5_rn).Dtor_value().(_dafny.Tuple)
		_ = _let_tmp_rhs0
		var _6_name _dafny.Sequence = (*(_let_tmp_rhs0).IndexInt(0)).(_dafny.Sequence)
		_ = _6_name
		var _7_k _dafny.Int = (*(_let_tmp_rhs0).IndexInt(1)).(_dafny.Int)
		_ = _7_k
		var _8_c _dafny.Int
		_ = _8_c
		_8_c = Companion_Default___.SkipWs(s, _7_k)
		if ((_8_c).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0) || (((s).Select((_8_c).Uint32()).(_dafny.CodePoint)) != (_dafny.CodePoint(':')) /* dircomp */) {
			r = m_Std_Wrappers.Companion_Option_.Create_None_()
			return r
		}
		var _9_r m_Std_Wrappers.Option
		_ = _9_r
		_9_r = Companion_Default___.ParseValue(s, Companion_Default___.SkipWs(s, (_8_c).Plus(_dafny.One)), depth)
		if (_9_r).Is_None() {
			r = m_Std_Wrappers.Companion_Option_.Create_None_()
			return r
		}
		var _let_tmp_rhs1 _dafny.Tuple = (_9_r).Dtor_value().(_dafny.Tuple)
		_ = _let_tmp_rhs1
		var _10_v Value = (*(_let_tmp_rhs1).IndexInt(0)).(Value)
		_ = _10_v
		var _11_k2 _dafny.Int = (*(_let_tmp_rhs1).IndexInt(1)).(_dafny.Int)
		_ = _11_k2
		var _12_m _dafny.Int
		_ = _12_m
		_12_m = Companion_Default___.SkipWs(s, _11_k2)
		if (_12_m).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
			r = m_Std_Wrappers.Companion_Option_.Create_None_()
			return r
		}
		if ((s).Select((_12_m).Uint32()).(_dafny.CodePoint)) == (_dafny.CodePoint('}')) {
			r = m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.TupleOf(Companion_Value_.Create_JObject_(_dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(acc, _dafny.ArrayRangeToSeq(_0_a, _dafny.NilInt, (_2_n))), _dafny.SeqOf(_dafny.TupleOf(_6_name, _10_v)))), (_12_m).Plus(_dafny.One)))
			return r
		}
		if ((s).Select((_12_m).Uint32()).(_dafny.CodePoint)) != (_dafny.CodePoint(',')) /* dircomp */ {
			r = m_Std_Wrappers.Companion_Option_.Create_None_()
			return r
		}
		var _out0 _dafny.Array
		_ = _out0
		_out0 = Companion_Default___.Append(_0_a, _2_n, _dafny.TupleOf(_6_name, _10_v))
		_0_a = _out0
		var _rhs3 _dafny.Int = (_2_n).Plus(_dafny.One)
		_ = _rhs3
		var _rhs4 _dafny.Int = Companion_Default___.SkipWs(s, (_12_m).Plus(_dafny.One))
		_ = _rhs4
		var _rhs5 bool = false
		_ = _rhs5
		_2_n = _rhs3
		_3_j = _rhs4
		_4_f = _rhs5
	}
	return r
}
func (_static *CompanionStruct_Default___) Append(a _dafny.Array, n _dafny.Int, v interface{}) _dafny.Array {
	var b _dafny.Array = _dafny.NewArrayWithValue(nil, _dafny.IntOf(0))
	_ = b
	if (n).Cmp(_dafny.ArrayLen((a), 0)) < 0 {
		(a).ArraySet1(v, (n).Int())
		b = a
		return b
	}
	var _len0_0 _dafny.Int = ((_dafny.IntOfInt64(2)).Times(n)).Plus(_dafny.One)
	_ = _len0_0
	var _nw0 _dafny.Array
	_ = _nw0
	if _len0_0.Cmp(_dafny.Zero) == 0 {
		_nw0 = _dafny.NewArray(_len0_0)
	} else {
		var _init0 func(_dafny.Int) interface{} = (func(_0_n _dafny.Int, _1_a _dafny.Array, _2_v interface{}) func(_dafny.Int) interface{} {
			return func(_3_k _dafny.Int) interface{} {
				return (func() interface{} {
					if ((_3_k).Sign() != -1) && ((_3_k).Cmp(_0_n) < 0) {
						return (_1_a).ArrayGet1((_3_k).Int())
					}
					return _2_v
				})()
			}
		})(n, a, v)
		_ = _init0
		var _element0_0 = _init0(_dafny.Zero)
		_ = _element0_0
		_nw0 = _dafny.NewArrayFromExample(_element0_0, nil, _len0_0)
		(_nw0).ArraySet1(_element0_0, 0)
		var _nativeLen0_0 = (_len0_0).Int()
		_ = _nativeLen0_0
		for _i0_0 := 1; _i0_0 < _nativeLen0_0; _i0_0++ {
			(_nw0).ArraySet1(_init0(_dafny.IntOf(_i0_0)), _i0_0)
		}
	}
	b = _nw0
	return b
}
func (_static *CompanionStruct_Default___) ParseJson(s _dafny.Sequence) m_Std_Wrappers.Option {
	var _source0 m_Std_Wrappers.Option = Companion_Default___.ParseValue(s, Companion_Default___.SkipWs(s, _dafny.Zero), _dafny.Zero)
	_ = _source0
	{
		if _source0.Is_None() {
			return m_Std_Wrappers.Companion_Option_.Create_None_()
		}
	}
	{
		var value0 _dafny.Tuple = _source0.Get_().(m_Std_Wrappers.Option_Some).Value.(_dafny.Tuple)
		_ = value0
		var _0_v Value = (*(value0).IndexInt(0)).(Value)
		_ = _0_v
		var _1_j _dafny.Int = (*(value0).IndexInt(1)).(_dafny.Int)
		_ = _1_j
		if (Companion_Default___.SkipWs(s, _1_j)).Cmp(_dafny.IntOfUint32((s).Cardinality())) == 0 {
			return m_Std_Wrappers.Companion_Option_.Create_Some_(_0_v)
		} else {
			return m_Std_Wrappers.Companion_Option_.Create_None_()
		}
	}
}
func (_static *CompanionStruct_Default___) Member(members _dafny.Sequence, name _dafny.Sequence) m_Std_Wrappers.Option {
	return Companion_Default___.MemberFrom(members, _dafny.IntOfUint32((members).Cardinality()), name)
}
func (_static *CompanionStruct_Default___) MemberFrom(members _dafny.Sequence, n _dafny.Int, name _dafny.Sequence) m_Std_Wrappers.Option {
	goto TAIL_CALL_START
TAIL_CALL_START:
	if (n).Sign() == 0 {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else if _dafny.Companion_Sequence_.Equal((*((members).Select(((n).Minus(_dafny.One)).Uint32()).(_dafny.Tuple)).IndexInt(0)).(_dafny.Sequence), name) {
		return m_Std_Wrappers.Companion_Option_.Create_Some_((*((members).Select(((n).Minus(_dafny.One)).Uint32()).(_dafny.Tuple)).IndexInt(1)).(Value))
	} else {
		var _in0 _dafny.Sequence = members
		_ = _in0
		var _in1 _dafny.Int = (n).Minus(_dafny.One)
		_ = _in1
		var _in2 _dafny.Sequence = name
		_ = _in2
		members = _in0
		n = _in1
		name = _in2
		goto TAIL_CALL_START
	}
}
func (_static *CompanionStruct_Default___) StringMember(members _dafny.Sequence, name _dafny.Sequence) m_Std_Wrappers.Option {
	var _source0 m_Std_Wrappers.Option = Companion_Default___.Member(members, name)
	_ = _source0
	{
		if _source0.Is_Some() {
			var value0 Value = _source0.Get_().(m_Std_Wrappers.Option_Some).Value.(Value)
			_ = value0
			if value0.Is_JString() {
				var _0_v _dafny.Sequence = value0.Get_().(Value_JString).S
				_ = _0_v
				return m_Std_Wrappers.Companion_Option_.Create_Some_(_0_v)
			}
		}
	}
	{
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	}
}
func (_static *CompanionStruct_Default___) Escape(s _dafny.Sequence) _dafny.Sequence {
	var _0___accumulator _dafny.Sequence = _dafny.SeqOf()
	_ = _0___accumulator
	goto TAIL_CALL_START
TAIL_CALL_START:
	if (_dafny.IntOfUint32((s).Cardinality())).Sign() == 0 {
		return _dafny.Companion_Sequence_.Concatenate(_0___accumulator, _dafny.SeqOf())
	} else {
		var _1_c _dafny.CodePoint = (s).Select(0).(_dafny.CodePoint)
		_ = _1_c
		_0___accumulator = _dafny.Companion_Sequence_.Concatenate(_0___accumulator, (func() _dafny.Sequence {
			if (_1_c) == (_dafny.CodePoint('"')) {
				return _dafny.UnicodeSeqOfUtf8Bytes("\\\"")
			}
			return (func() _dafny.Sequence {
				if (_1_c) == (_dafny.CodePoint('\\')) {
					return _dafny.UnicodeSeqOfUtf8Bytes("\\\\")
				}
				return (func() _dafny.Sequence {
					if (_dafny.IntOfInt32(rune(_1_c))).Cmp(_dafny.IntOfInt64(32)) < 0 {
						return _dafny.Companion_Sequence_.Concatenate(_dafny.UnicodeSeqOfUtf8Bytes("\\u00"), _dafny.SeqOf((m_Kit_Hex.Companion_Default___.HexDigits()).Select(((_dafny.IntOfInt32(rune(_1_c))).DivBy(_dafny.IntOfInt64(16))).Uint32()).(_dafny.CodePoint), (m_Kit_Hex.Companion_Default___.HexDigits()).Select(((_dafny.IntOfInt32(rune(_1_c))).Modulo(_dafny.IntOfInt64(16))).Uint32()).(_dafny.CodePoint)))
					}
					return _dafny.SeqOf(_1_c)
				})()
			})()
		})())
		var _in0 _dafny.Sequence = (s).Drop(1)
		_ = _in0
		s = _in0
		goto TAIL_CALL_START
	}
}
func (_static *CompanionStruct_Default___) MaxJsonStringChars() _dafny.Int {
	return _dafny.IntOfInt64(1024)
}
func (_static *CompanionStruct_Default___) MaxJsonDepth() _dafny.Int {
	return _dafny.IntOfInt64(64)
}

// End of class Default__

// Definition of datatype Value
type Value struct {
	Data_Value_
}

func (_this Value) Get_() Data_Value_ {
	return _this.Data_Value_
}

type Data_Value_ interface {
	isValue()
}

type CompanionStruct_Value_ struct {
}

var Companion_Value_ = CompanionStruct_Value_{}

type Value_JNull struct {
}

func (Value_JNull) isValue() {}

func (CompanionStruct_Value_) Create_JNull_() Value {
	return Value{Value_JNull{}}
}

func (_this Value) Is_JNull() bool {
	_, ok := _this.Get_().(Value_JNull)
	return ok
}

type Value_JBool struct {
	B bool
}

func (Value_JBool) isValue() {}

func (CompanionStruct_Value_) Create_JBool_(B bool) Value {
	return Value{Value_JBool{B}}
}

func (_this Value) Is_JBool() bool {
	_, ok := _this.Get_().(Value_JBool)
	return ok
}

type Value_JNumber struct {
	Raw _dafny.Sequence
}

func (Value_JNumber) isValue() {}

func (CompanionStruct_Value_) Create_JNumber_(Raw _dafny.Sequence) Value {
	return Value{Value_JNumber{Raw}}
}

func (_this Value) Is_JNumber() bool {
	_, ok := _this.Get_().(Value_JNumber)
	return ok
}

type Value_JString struct {
	S _dafny.Sequence
}

func (Value_JString) isValue() {}

func (CompanionStruct_Value_) Create_JString_(S _dafny.Sequence) Value {
	return Value{Value_JString{S}}
}

func (_this Value) Is_JString() bool {
	_, ok := _this.Get_().(Value_JString)
	return ok
}

type Value_JArray struct {
	Items _dafny.Sequence
}

func (Value_JArray) isValue() {}

func (CompanionStruct_Value_) Create_JArray_(Items _dafny.Sequence) Value {
	return Value{Value_JArray{Items}}
}

func (_this Value) Is_JArray() bool {
	_, ok := _this.Get_().(Value_JArray)
	return ok
}

type Value_JObject struct {
	Members _dafny.Sequence
}

func (Value_JObject) isValue() {}

func (CompanionStruct_Value_) Create_JObject_(Members _dafny.Sequence) Value {
	return Value{Value_JObject{Members}}
}

func (_this Value) Is_JObject() bool {
	_, ok := _this.Get_().(Value_JObject)
	return ok
}

func (CompanionStruct_Value_) Default() Value {
	return Companion_Value_.Create_JNull_()
}

func (_this Value) Dtor_b() bool {
	return _this.Get_().(Value_JBool).B
}

func (_this Value) Dtor_raw() _dafny.Sequence {
	return _this.Get_().(Value_JNumber).Raw
}

func (_this Value) Dtor_s() _dafny.Sequence {
	return _this.Get_().(Value_JString).S
}

func (_this Value) Dtor_items() _dafny.Sequence {
	return _this.Get_().(Value_JArray).Items
}

func (_this Value) Dtor_members() _dafny.Sequence {
	return _this.Get_().(Value_JObject).Members
}

func (_this Value) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Value_JNull:
		{
			return "Json.Value.JNull"
		}
	case Value_JBool:
		{
			return "Json.Value.JBool" + "(" + _dafny.String(data.B) + ")"
		}
	case Value_JNumber:
		{
			return "Json.Value.JNumber" + "(" + data.Raw.VerbatimString(true) + ")"
		}
	case Value_JString:
		{
			return "Json.Value.JString" + "(" + data.S.VerbatimString(true) + ")"
		}
	case Value_JArray:
		{
			return "Json.Value.JArray" + "(" + _dafny.String(data.Items) + ")"
		}
	case Value_JObject:
		{
			return "Json.Value.JObject" + "(" + _dafny.String(data.Members) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Value) Equals(other Value) bool {
	switch data1 := _this.Get_().(type) {
	case Value_JNull:
		{
			_, ok := other.Get_().(Value_JNull)
			return ok
		}
	case Value_JBool:
		{
			data2, ok := other.Get_().(Value_JBool)
			return ok && data1.B == data2.B
		}
	case Value_JNumber:
		{
			data2, ok := other.Get_().(Value_JNumber)
			return ok && data1.Raw.Equals(data2.Raw)
		}
	case Value_JString:
		{
			data2, ok := other.Get_().(Value_JString)
			return ok && data1.S.Equals(data2.S)
		}
	case Value_JArray:
		{
			data2, ok := other.Get_().(Value_JArray)
			return ok && data1.Items.Equals(data2.Items)
		}
	case Value_JObject:
		{
			data2, ok := other.Get_().(Value_JObject)
			return ok && data1.Members.Equals(data2.Members)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Value) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Value)
	return ok && _this.Equals(typed)
}

func Type_Value_() _dafny.TypeDescriptor {
	return type_Value_{}
}

type type_Value_ struct {
}

func (_this type_Value_) Default() interface{} {
	return Companion_Value_.Default()
}

func (_this type_Value_) String() string {
	return "Kit_Json.Value"
}
func (_this Value) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Value{}

// End of datatype Value
