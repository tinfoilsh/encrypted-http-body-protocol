// Package Kit_Hex
// Dafny module Kit_Hex compiled into Go

package Kit_Hex

import (
	os "os"

	m_Std_BoundedInts "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Std_BoundedInts"
	m_Std_Wrappers "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Std_Wrappers"
	m__System "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/System_"
	_dafny "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/dafny"
)

var _ = os.Args
var _ _dafny.Dummy__
var _ m__System.Dummy__
var _ m_Std_BoundedInts.Dummy__
var _ m_Std_Wrappers.Dummy__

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
	return "Kit_Hex.Default__"
}
func (_this *Default__) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = &Default__{}

func (_static *CompanionStruct_Default___) HexDigitValue(c _dafny.CodePoint) m_Std_Wrappers.Option {
	if ((_dafny.CodePoint('0')) <= (c)) && ((c) <= (_dafny.CodePoint('9'))) {
		return m_Std_Wrappers.Companion_Option_.Create_Some_(((_dafny.IntOfInt32(rune(c))).Minus(_dafny.IntOfInt32(rune(_dafny.CodePoint('0'))))).Uint8())
	} else if ((_dafny.CodePoint('a')) <= (c)) && ((c) <= (_dafny.CodePoint('f'))) {
		return m_Std_Wrappers.Companion_Option_.Create_Some_((((_dafny.IntOfInt32(rune(c))).Minus(_dafny.IntOfInt32(rune(_dafny.CodePoint('a'))))).Plus(_dafny.IntOfInt64(10))).Uint8())
	} else if ((_dafny.CodePoint('A')) <= (c)) && ((c) <= (_dafny.CodePoint('F'))) {
		return m_Std_Wrappers.Companion_Option_.Create_Some_((((_dafny.IntOfInt32(rune(c))).Minus(_dafny.IntOfInt32(rune(_dafny.CodePoint('A'))))).Plus(_dafny.IntOfInt64(10))).Uint8())
	} else {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	}
}
func (_static *CompanionStruct_Default___) IsHex(s _dafny.Sequence) bool {
	return (((_dafny.IntOfUint32((s).Cardinality())).Modulo(_dafny.IntOfInt64(2))).Sign() == 0) && (_dafny.Quantifier(_dafny.IntegerRange(_dafny.Zero, _dafny.IntOfUint32((s).Cardinality())), true, func(_forall_var_0 _dafny.Int) bool {
		var _0_i _dafny.Int
		_0_i = interface{}(_forall_var_0).(_dafny.Int)
		return !(((_0_i).Sign() != -1) && ((_0_i).Cmp(_dafny.IntOfUint32((s).Cardinality())) < 0)) || ((Companion_Default___.HexDigitValue((s).Select((_0_i).Uint32()).(_dafny.CodePoint))).Is_Some())
	}))
}
func (_static *CompanionStruct_Default___) DecodeHex(s _dafny.Sequence) m_Std_Wrappers.Option {
	if !(Companion_Default___.IsHex(s)) {
		return m_Std_Wrappers.Companion_Option_.Create_None_()
	} else {
		return m_Std_Wrappers.Companion_Option_.Create_Some_(_dafny.SeqCreate(((_dafny.IntOfUint32((s).Cardinality())).DivBy(_dafny.IntOfInt64(2))).Uint32(), func(coer0 func(_dafny.Int) uint8) func(_dafny.Int) interface{} {
			return func(arg0 _dafny.Int) interface{} {
				return coer0(arg0)
			}
		}((func(_0_s _dafny.Sequence) func(_dafny.Int) uint8 {
			return func(_1_i _dafny.Int) uint8 {
				return (((Companion_Default___.HexDigitValue((_0_s).Select(((_dafny.IntOfInt64(2)).Times(_1_i)).Uint32()).(_dafny.CodePoint))).Dtor_value().(uint8)) * (uint8(16))) + ((Companion_Default___.HexDigitValue((_0_s).Select((((_dafny.IntOfInt64(2)).Times(_1_i)).Plus(_dafny.One)).Uint32()).(_dafny.CodePoint))).Dtor_value().(uint8))
			}
		})(s))))
	}
}
func (_static *CompanionStruct_Default___) EncodeHex(b _dafny.Sequence) _dafny.Sequence {
	return _dafny.SeqCreate(((_dafny.IntOfInt64(2)).Times(_dafny.IntOfUint32((b).Cardinality()))).Uint32(), func(coer1 func(_dafny.Int) _dafny.CodePoint) func(_dafny.Int) interface{} {
		return func(arg1 _dafny.Int) interface{} {
			return coer1(arg1)
		}
	}((func(_0_b _dafny.Sequence) func(_dafny.Int) _dafny.CodePoint {
		return func(_1_i _dafny.Int) _dafny.CodePoint {
			return (func() _dafny.CodePoint {
				if ((_1_i).Modulo(_dafny.IntOfInt64(2))).Sign() == 0 {
					return (Companion_Default___.HexDigits()).Select(((_dafny.IntOfUint8((_0_b).Select(((_1_i).DivBy(_dafny.IntOfInt64(2))).Uint32()).(uint8))).DivBy(_dafny.IntOfInt64(16))).Uint32()).(_dafny.CodePoint)
				}
				return (Companion_Default___.HexDigits()).Select(((_dafny.IntOfUint8((_0_b).Select(((_1_i).DivBy(_dafny.IntOfInt64(2))).Uint32()).(uint8))).Modulo(_dafny.IntOfInt64(16))).Uint32()).(_dafny.CodePoint)
			})()
		}
	})(b)))
}
func (_static *CompanionStruct_Default___) HexDigits() _dafny.Sequence {
	return _dafny.UnicodeSeqOfUtf8Bytes("0123456789abcdef")
}

// End of class Default__
