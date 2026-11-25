// Package Kit_Bytes
// Dafny module Kit_Bytes compiled into Go

package Kit_Bytes

import (
	os "os"

	m_Kit_Hex "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Kit_Hex"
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
	return "Kit_Bytes.Default__"
}
func (_this *Default__) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = &Default__{}

func (_static *CompanionStruct_Default___) U16(b _dafny.Sequence, i _dafny.Int) uint16 {
	return ((uint16((b).Select((i).Uint32()).(uint8))) * (uint16(256))) + (uint16((b).Select(((i).Plus(_dafny.One)).Uint32()).(uint8)))
}
func (_static *CompanionStruct_Default___) U32(b _dafny.Sequence, i _dafny.Int) uint32 {
	return ((uint32(Companion_Default___.U16(b, i))) * (uint32(65536))) + (uint32(Companion_Default___.U16(b, (i).Plus(_dafny.IntOfInt64(2)))))
}
func (_static *CompanionStruct_Default___) BE16(v uint16) _dafny.Sequence {
	return _dafny.SeqOf(uint8((v)/(uint16(256))), uint8((v)%(uint16(256))))
}
func (_static *CompanionStruct_Default___) BE32(v uint32) _dafny.Sequence {
	return _dafny.Companion_Sequence_.Concatenate(Companion_Default___.BE16(uint16((v)/(uint32(65536)))), Companion_Default___.BE16(uint16((v)%(uint32(65536)))))
}
func (_static *CompanionStruct_Default___) IsAscii(s _dafny.Sequence) bool {
	return _dafny.Quantifier(_dafny.IntegerRange(_dafny.Zero, _dafny.IntOfUint32((s).Cardinality())), true, func(_forall_var_0 _dafny.Int) bool {
		var _0_i _dafny.Int
		_0_i = interface{}(_forall_var_0).(_dafny.Int)
		return !(((_0_i).Sign() != -1) && ((_0_i).Cmp(_dafny.IntOfUint32((s).Cardinality())) < 0)) || ((_dafny.IntOfInt32(rune((s).Select((_0_i).Uint32()).(_dafny.CodePoint)))).Cmp(_dafny.IntOfInt64(128)) < 0)
	})
}
func (_static *CompanionStruct_Default___) Ascii(s _dafny.Sequence) _dafny.Sequence {
	return _dafny.SeqCreate((_dafny.IntOfUint32((s).Cardinality())).Uint32(), func(coer2 func(_dafny.Int) uint8) func(_dafny.Int) interface{} {
		return func(arg2 _dafny.Int) interface{} {
			return coer2(arg2)
		}
	}((func(_0_s _dafny.Sequence) func(_dafny.Int) uint8 {
		return func(_1_i _dafny.Int) uint8 {
			return (_dafny.IntOfInt32(rune((_0_s).Select((_1_i).Uint32()).(_dafny.CodePoint)))).Uint8()
		}
	})(s)))
}
func (_static *CompanionStruct_Default___) Iota(n _dafny.Int) _dafny.Sequence {
	return _dafny.SeqCreate((n).Uint32(), func(coer3 func(_dafny.Int) uint8) func(_dafny.Int) interface{} {
		return func(arg3 _dafny.Int) interface{} {
			return coer3(arg3)
		}
	}((func(_0_n _dafny.Int) func(_dafny.Int) uint8 {
		return func(_1_i _dafny.Int) uint8 {
			return (_1_i).Uint8()
		}
	})(n)))
}
func (_static *CompanionStruct_Default___) Min32(a uint32, b uint32) uint32 {
	if (a) < (b) {
		return a
	} else {
		return b
	}
}
func (_static *CompanionStruct_Default___) ByteAt(x uint64, k uint32) uint8 {
	goto TAIL_CALL_START
TAIL_CALL_START:
	if (k) == (uint32(0)) {
		return uint8((x) % (uint64(256)))
	} else {
		var _in0 uint64 = (x) / (uint64(256))
		_ = _in0
		var _in1 uint32 = (k) - (func() uint32 { return (uint32(1)) })()
		_ = _in1
		x = _in0
		k = _in1
		goto TAIL_CALL_START
	}
}

// End of class Default__
