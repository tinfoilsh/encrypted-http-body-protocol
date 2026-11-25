// Package Std_BoundedInts
// Dafny module Std_BoundedInts compiled into Go

package Std_BoundedInts

import (
	os "os"

	m__System "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/System_"
	_dafny "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/dafny"
)

var _ = os.Args
var _ _dafny.Dummy__
var _ m__System.Dummy__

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
	return "Std_BoundedInts.Default__"
}
func (_this *Default__) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = &Default__{}

func (_static *CompanionStruct_Default___) TWO__TO__THE__8() _dafny.Int {
	return _dafny.IntOfInt64(256)
}
func (_static *CompanionStruct_Default___) TWO__TO__THE__16() _dafny.Int {
	return _dafny.IntOfInt64(65536)
}
func (_static *CompanionStruct_Default___) TWO__TO__THE__32() _dafny.Int {
	return _dafny.IntOfInt64(4294967296)
}
func (_static *CompanionStruct_Default___) TWO__TO__THE__64() _dafny.Int {
	return _dafny.IntOfString("18446744073709551616")
}

// End of class Default__

// Definition of class Uint8
type Uint8 struct {
}

func New_Uint8_() *Uint8 {
	_this := Uint8{}

	return &_this
}

type CompanionStruct_Uint8_ struct {
}

var Companion_Uint8_ = CompanionStruct_Uint8_{}

func (*Uint8) String() string {
	return "Std_BoundedInts.Uint8"
}
func (_this *Uint8) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = &Uint8{}

func (_this *CompanionStruct_Uint8_) IntegerRange(lo _dafny.Int, hi _dafny.Int) _dafny.Iterator {
	iter := _dafny.IntegerRange(lo, hi)
	return func() (interface{}, bool) {
		next, ok := iter()
		if !ok {
			return uint8(0), false
		}
		return next.(_dafny.Int).Uint8(), true
	}
}

// End of class Uint8

func Type_Uint8_() _dafny.TypeDescriptor {
	return type_Uint8_{}
}

type type_Uint8_ struct {
}

func (_this type_Uint8_) Default() interface{} {
	return uint8(0)
}

func (_this type_Uint8_) String() string {
	return "Std_BoundedInts.Uint8"
}
func (_this *CompanionStruct_Uint8_) Is_(__source uint8) bool {
	return true
}

// Definition of class Uint16
type Uint16 struct {
}

func New_Uint16_() *Uint16 {
	_this := Uint16{}

	return &_this
}

type CompanionStruct_Uint16_ struct {
}

var Companion_Uint16_ = CompanionStruct_Uint16_{}

func (*Uint16) String() string {
	return "Std_BoundedInts.Uint16"
}
func (_this *Uint16) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = &Uint16{}

func (_this *CompanionStruct_Uint16_) IntegerRange(lo _dafny.Int, hi _dafny.Int) _dafny.Iterator {
	iter := _dafny.IntegerRange(lo, hi)
	return func() (interface{}, bool) {
		next, ok := iter()
		if !ok {
			return uint16(0), false
		}
		return next.(_dafny.Int).Uint16(), true
	}
}

// End of class Uint16

func Type_Uint16_() _dafny.TypeDescriptor {
	return type_Uint16_{}
}

type type_Uint16_ struct {
}

func (_this type_Uint16_) Default() interface{} {
	return uint16(0)
}

func (_this type_Uint16_) String() string {
	return "Std_BoundedInts.Uint16"
}
func (_this *CompanionStruct_Uint16_) Is_(__source uint16) bool {
	return true
}

// Definition of class Uint32
type Uint32 struct {
}

func New_Uint32_() *Uint32 {
	_this := Uint32{}

	return &_this
}

type CompanionStruct_Uint32_ struct {
}

var Companion_Uint32_ = CompanionStruct_Uint32_{}

func (*Uint32) String() string {
	return "Std_BoundedInts.Uint32"
}
func (_this *Uint32) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = &Uint32{}

func (_this *CompanionStruct_Uint32_) IntegerRange(lo _dafny.Int, hi _dafny.Int) _dafny.Iterator {
	iter := _dafny.IntegerRange(lo, hi)
	return func() (interface{}, bool) {
		next, ok := iter()
		if !ok {
			return uint32(0), false
		}
		return next.(_dafny.Int).Uint32(), true
	}
}

// End of class Uint32

func Type_Uint32_() _dafny.TypeDescriptor {
	return type_Uint32_{}
}

type type_Uint32_ struct {
}

func (_this type_Uint32_) Default() interface{} {
	return uint32(0)
}

func (_this type_Uint32_) String() string {
	return "Std_BoundedInts.Uint32"
}
func (_this *CompanionStruct_Uint32_) Is_(__source uint32) bool {
	return true
}

// Definition of class Uint64
type Uint64 struct {
}

func New_Uint64_() *Uint64 {
	_this := Uint64{}

	return &_this
}

type CompanionStruct_Uint64_ struct {
}

var Companion_Uint64_ = CompanionStruct_Uint64_{}

func (*Uint64) String() string {
	return "Std_BoundedInts.Uint64"
}
func (_this *Uint64) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = &Uint64{}

func (_this *CompanionStruct_Uint64_) IntegerRange(lo _dafny.Int, hi _dafny.Int) _dafny.Iterator {
	iter := _dafny.IntegerRange(lo, hi)
	return func() (interface{}, bool) {
		next, ok := iter()
		if !ok {
			return uint64(0), false
		}
		return next.(_dafny.Int).Uint64(), true
	}
}

// End of class Uint64

func Type_Uint64_() _dafny.TypeDescriptor {
	return type_Uint64_{}
}

type type_Uint64_ struct {
}

func (_this type_Uint64_) Default() interface{} {
	return uint64(0)
}

func (_this type_Uint64_) String() string {
	return "Std_BoundedInts.Uint64"
}
func (_this *CompanionStruct_Uint64_) Is_(__source uint64) bool {
	return true
}
