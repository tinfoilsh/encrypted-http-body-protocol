// Package Kit_Utf8
// Dafny module Kit_Utf8 compiled into Go

package Kit_Utf8

import (
	os "os"

	m_Kit_Hex "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Kit_Hex"
	m_Kit_Hkdf "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Kit_Hkdf"
	m_Kit_Json "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Kit_Json"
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
	return "Kit_Utf8.Default__"
}
func (_this *Default__) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = &Default__{}

func (_static *CompanionStruct_Default___) Cont(b uint8) bool {
	return ((uint8(128)) <= (b)) && ((b) <= (uint8(191)))
}
func (_static *CompanionStruct_Default___) DecodeFrom(b _dafny.Sequence, i _dafny.Int, acc _dafny.Sequence) _dafny.Sequence {
	goto TAIL_CALL_START
TAIL_CALL_START:
	if (i).Cmp(_dafny.IntOfUint32((b).Cardinality())) == 0 {
		return acc
	} else {
		var _0_c uint8 = (b).Select((i).Uint32()).(uint8)
		_ = _0_c
		if (_0_c) < (uint8(128)) {
			var _in0 _dafny.Sequence = b
			_ = _in0
			var _in1 _dafny.Int = (i).Plus(_dafny.One)
			_ = _in1
			var _in2 _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(_dafny.CodePoint((_0_c))))
			_ = _in2
			b = _in0
			i = _in1
			acc = _in2
			goto TAIL_CALL_START
		} else if ((((uint8(194)) <= (_0_c)) && ((_0_c) <= (uint8(223)))) && (((i).Plus(_dafny.IntOfInt64(2))).Cmp(_dafny.IntOfUint32((b).Cardinality())) <= 0)) && (Companion_Default___.Cont((b).Select(((i).Plus(_dafny.One)).Uint32()).(uint8))) {
			var _in3 _dafny.Sequence = b
			_ = _in3
			var _in4 _dafny.Int = (i).Plus(_dafny.IntOfInt64(2))
			_ = _in4
			var _in5 _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(_dafny.CodePoint(((((_dafny.IntOfUint8(_0_c)).Minus(_dafny.IntOfInt64(192))).Times(_dafny.IntOfInt64(64))).Plus((_dafny.IntOfUint8((b).Select(((i).Plus(_dafny.One)).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128)))).Int32())))
			_ = _in5
			b = _in3
			i = _in4
			acc = _in5
			goto TAIL_CALL_START
		} else if (((((uint8(224)) <= (_0_c)) && ((_0_c) <= (uint8(239)))) && (((i).Plus(_dafny.IntOfInt64(3))).Cmp(_dafny.IntOfUint32((b).Cardinality())) <= 0)) && (Companion_Default___.Cont((b).Select(((i).Plus(_dafny.One)).Uint32()).(uint8)))) && (Companion_Default___.Cont((b).Select(((i).Plus(_dafny.IntOfInt64(2))).Uint32()).(uint8))) {
			var _1_cp _dafny.Int = ((((_dafny.IntOfUint8(_0_c)).Minus(_dafny.IntOfInt64(224))).Times(_dafny.IntOfInt64(4096))).Plus(((_dafny.IntOfUint8((b).Select(((i).Plus(_dafny.One)).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128))).Times(_dafny.IntOfInt64(64)))).Plus((_dafny.IntOfUint8((b).Select(((i).Plus(_dafny.IntOfInt64(2))).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128)))
			_ = _1_cp
			if ((_1_cp).Cmp(_dafny.IntOfInt64(2048)) < 0) || (((_dafny.IntOfInt64(55296)).Cmp(_1_cp) <= 0) && ((_1_cp).Cmp(_dafny.IntOfInt64(57343)) <= 0)) {
				var _in6 _dafny.Sequence = b
				_ = _in6
				var _in7 _dafny.Int = (i).Plus(_dafny.One)
				_ = _in7
				var _in8 _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(_dafny.CodePoint((_dafny.IntOfInt64(65533)).Int32())))
				_ = _in8
				b = _in6
				i = _in7
				acc = _in8
				goto TAIL_CALL_START
			} else {
				var _in9 _dafny.Sequence = b
				_ = _in9
				var _in10 _dafny.Int = (i).Plus(_dafny.IntOfInt64(3))
				_ = _in10
				var _in11 _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(_dafny.CodePoint((_1_cp).Int32())))
				_ = _in11
				b = _in9
				i = _in10
				acc = _in11
				goto TAIL_CALL_START
			}
		} else if ((((((uint8(240)) <= (_0_c)) && ((_0_c) <= (uint8(244)))) && (((i).Plus(_dafny.IntOfInt64(4))).Cmp(_dafny.IntOfUint32((b).Cardinality())) <= 0)) && (Companion_Default___.Cont((b).Select(((i).Plus(_dafny.One)).Uint32()).(uint8)))) && (Companion_Default___.Cont((b).Select(((i).Plus(_dafny.IntOfInt64(2))).Uint32()).(uint8)))) && (Companion_Default___.Cont((b).Select(((i).Plus(_dafny.IntOfInt64(3))).Uint32()).(uint8))) {
			var _2_cp _dafny.Int = (((((_dafny.IntOfUint8(_0_c)).Minus(_dafny.IntOfInt64(240))).Times(_dafny.IntOfInt64(262144))).Plus(((_dafny.IntOfUint8((b).Select(((i).Plus(_dafny.One)).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128))).Times(_dafny.IntOfInt64(4096)))).Plus(((_dafny.IntOfUint8((b).Select(((i).Plus(_dafny.IntOfInt64(2))).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128))).Times(_dafny.IntOfInt64(64)))).Plus((_dafny.IntOfUint8((b).Select(((i).Plus(_dafny.IntOfInt64(3))).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128)))
			_ = _2_cp
			if ((_2_cp).Cmp(_dafny.IntOfInt64(65536)) < 0) || ((_2_cp).Cmp(_dafny.IntOfInt64(1114111)) > 0) {
				var _in12 _dafny.Sequence = b
				_ = _in12
				var _in13 _dafny.Int = (i).Plus(_dafny.One)
				_ = _in13
				var _in14 _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(_dafny.CodePoint((_dafny.IntOfInt64(65533)).Int32())))
				_ = _in14
				b = _in12
				i = _in13
				acc = _in14
				goto TAIL_CALL_START
			} else {
				var _in15 _dafny.Sequence = b
				_ = _in15
				var _in16 _dafny.Int = (i).Plus(_dafny.IntOfInt64(4))
				_ = _in16
				var _in17 _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(_dafny.CodePoint((_2_cp).Int32())))
				_ = _in17
				b = _in15
				i = _in16
				acc = _in17
				goto TAIL_CALL_START
			}
		} else {
			var _in18 _dafny.Sequence = b
			_ = _in18
			var _in19 _dafny.Int = (i).Plus(_dafny.One)
			_ = _in19
			var _in20 _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(acc, _dafny.SeqOf(_dafny.CodePoint((_dafny.IntOfInt64(65533)).Int32())))
			_ = _in20
			b = _in18
			i = _in19
			acc = _in20
			goto TAIL_CALL_START
		}
	}
}
func (_static *CompanionStruct_Default___) Decode(b _dafny.Sequence) _dafny.Sequence {
	var _hresult _dafny.Sequence = _dafny.EmptySeq
	_ = _hresult
	var _0_a _dafny.Array
	_ = _0_a
	var _len0_0 _dafny.Int = _dafny.IntOfUint32((b).Cardinality())
	_ = _len0_0
	var _nw0 _dafny.Array
	_ = _nw0
	if _len0_0.Cmp(_dafny.Zero) == 0 {
		_nw0 = _dafny.NewArray(_len0_0)
	} else {
		var _init0 func(_dafny.Int) _dafny.CodePoint = func(_1___v0 _dafny.Int) _dafny.CodePoint {
			return _dafny.CodePoint(' ')
		}
		_ = _init0
		var _element0_0 = _init0(_dafny.Zero)
		_ = _element0_0
		_nw0 = _dafny.NewArrayFromExample(_element0_0, nil, _len0_0)
		(_nw0).ArraySet1CodePoint(_element0_0, 0)
		var _nativeLen0_0 = (_len0_0).Int()
		_ = _nativeLen0_0
		for _i0_0 := 1; _i0_0 < _nativeLen0_0; _i0_0++ {
			(_nw0).ArraySet1CodePoint(_init0(_dafny.IntOf(_i0_0)), _i0_0)
		}
	}
	_0_a = _nw0
	var _2_i _dafny.Int
	_ = _2_i
	var _3_n _dafny.Int
	_ = _3_n
	var _rhs0 _dafny.Int = _dafny.Zero
	_ = _rhs0
	var _rhs1 _dafny.Int = _dafny.Zero
	_ = _rhs1
	_2_i = _rhs0
	_3_n = _rhs1
	for (_2_i).Cmp(_dafny.IntOfUint32((b).Cardinality())) < 0 {
		var _4_c uint8
		_ = _4_c
		_4_c = (b).Select((_2_i).Uint32()).(uint8)
		var _5_cp _dafny.Int
		_ = _5_cp
		var _6_w _dafny.Int
		_ = _6_w
		var _rhs2 _dafny.Int = _dafny.IntOfInt64(65533)
		_ = _rhs2
		var _rhs3 _dafny.Int = _dafny.One
		_ = _rhs3
		_5_cp = _rhs2
		_6_w = _rhs3
		if (_4_c) < (uint8(128)) {
			_5_cp = _dafny.IntOfUint8(_4_c)
		} else if ((((uint8(194)) <= (_4_c)) && ((_4_c) <= (uint8(223)))) && (((_2_i).Plus(_dafny.IntOfInt64(2))).Cmp(_dafny.IntOfUint32((b).Cardinality())) <= 0)) && (Companion_Default___.Cont((b).Select(((_2_i).Plus(_dafny.One)).Uint32()).(uint8))) {
			var _rhs4 _dafny.Int = (((_dafny.IntOfUint8(_4_c)).Minus(_dafny.IntOfInt64(192))).Times(_dafny.IntOfInt64(64))).Plus((_dafny.IntOfUint8((b).Select(((_2_i).Plus(_dafny.One)).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128)))
			_ = _rhs4
			var _rhs5 _dafny.Int = _dafny.IntOfInt64(2)
			_ = _rhs5
			_5_cp = _rhs4
			_6_w = _rhs5
		} else if (((((uint8(224)) <= (_4_c)) && ((_4_c) <= (uint8(239)))) && (((_2_i).Plus(_dafny.IntOfInt64(3))).Cmp(_dafny.IntOfUint32((b).Cardinality())) <= 0)) && (Companion_Default___.Cont((b).Select(((_2_i).Plus(_dafny.One)).Uint32()).(uint8)))) && (Companion_Default___.Cont((b).Select(((_2_i).Plus(_dafny.IntOfInt64(2))).Uint32()).(uint8))) {
			var _7_v _dafny.Int
			_ = _7_v
			_7_v = ((((_dafny.IntOfUint8(_4_c)).Minus(_dafny.IntOfInt64(224))).Times(_dafny.IntOfInt64(4096))).Plus(((_dafny.IntOfUint8((b).Select(((_2_i).Plus(_dafny.One)).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128))).Times(_dafny.IntOfInt64(64)))).Plus((_dafny.IntOfUint8((b).Select(((_2_i).Plus(_dafny.IntOfInt64(2))).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128)))
			if !(((_7_v).Cmp(_dafny.IntOfInt64(2048)) < 0) || (((_dafny.IntOfInt64(55296)).Cmp(_7_v) <= 0) && ((_7_v).Cmp(_dafny.IntOfInt64(57343)) <= 0))) {
				var _rhs6 _dafny.Int = _7_v
				_ = _rhs6
				var _rhs7 _dafny.Int = _dafny.IntOfInt64(3)
				_ = _rhs7
				_5_cp = _rhs6
				_6_w = _rhs7
			}
		} else if ((((((uint8(240)) <= (_4_c)) && ((_4_c) <= (uint8(244)))) && (((_2_i).Plus(_dafny.IntOfInt64(4))).Cmp(_dafny.IntOfUint32((b).Cardinality())) <= 0)) && (Companion_Default___.Cont((b).Select(((_2_i).Plus(_dafny.One)).Uint32()).(uint8)))) && (Companion_Default___.Cont((b).Select(((_2_i).Plus(_dafny.IntOfInt64(2))).Uint32()).(uint8)))) && (Companion_Default___.Cont((b).Select(((_2_i).Plus(_dafny.IntOfInt64(3))).Uint32()).(uint8))) {
			var _8_v _dafny.Int
			_ = _8_v
			_8_v = (((((_dafny.IntOfUint8(_4_c)).Minus(_dafny.IntOfInt64(240))).Times(_dafny.IntOfInt64(262144))).Plus(((_dafny.IntOfUint8((b).Select(((_2_i).Plus(_dafny.One)).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128))).Times(_dafny.IntOfInt64(4096)))).Plus(((_dafny.IntOfUint8((b).Select(((_2_i).Plus(_dafny.IntOfInt64(2))).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128))).Times(_dafny.IntOfInt64(64)))).Plus((_dafny.IntOfUint8((b).Select(((_2_i).Plus(_dafny.IntOfInt64(3))).Uint32()).(uint8))).Minus(_dafny.IntOfInt64(128)))
			if !(((_8_v).Cmp(_dafny.IntOfInt64(65536)) < 0) || ((_8_v).Cmp(_dafny.IntOfInt64(1114111)) > 0)) {
				var _rhs8 _dafny.Int = _8_v
				_ = _rhs8
				var _rhs9 _dafny.Int = _dafny.IntOfInt64(4)
				_ = _rhs9
				_5_cp = _rhs8
				_6_w = _rhs9
			}
		}
		(_0_a).ArraySet1CodePoint(_dafny.CodePoint((_5_cp).Int32()), (_3_n).Int())
		var _rhs10 _dafny.Int = (_2_i).Plus(_6_w)
		_ = _rhs10
		var _rhs11 _dafny.Int = (_3_n).Plus(_dafny.One)
		_ = _rhs11
		_2_i = _rhs10
		_3_n = _rhs11
	}
	_hresult = _dafny.ArrayRangeToSeq(_0_a, _dafny.NilInt, (_3_n))
	return _hresult
	return _hresult
}

// End of class Default__
