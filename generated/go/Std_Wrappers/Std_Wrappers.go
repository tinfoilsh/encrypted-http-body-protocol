// Package Std_Wrappers
// Dafny module Std_Wrappers compiled into Go

package Std_Wrappers

import (
	os "os"

	m_Std_BoundedInts "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/Std_BoundedInts"
	m__System "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/System_"
	_dafny "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/dafny"
)

var _ = os.Args
var _ _dafny.Dummy__
var _ m__System.Dummy__
var _ m_Std_BoundedInts.Dummy__

type Dummy__ struct{}

// Definition of datatype Option
type Option struct {
	Data_Option_
}

func (_this Option) Get_() Data_Option_ {
	return _this.Data_Option_
}

type Data_Option_ interface {
	isOption()
}

type CompanionStruct_Option_ struct {
}

var Companion_Option_ = CompanionStruct_Option_{}

type Option_None struct {
}

func (Option_None) isOption() {}

func (CompanionStruct_Option_) Create_None_() Option {
	return Option{Option_None{}}
}

func (_this Option) Is_None() bool {
	_, ok := _this.Get_().(Option_None)
	return ok
}

type Option_Some struct {
	Value interface{}
}

func (Option_Some) isOption() {}

func (CompanionStruct_Option_) Create_Some_(Value interface{}) Option {
	return Option{Option_Some{Value}}
}

func (_this Option) Is_Some() bool {
	_, ok := _this.Get_().(Option_Some)
	return ok
}

func (CompanionStruct_Option_) Default() Option {
	return Companion_Option_.Create_None_()
}

func (_this Option) Dtor_value() interface{} {
	return _this.Get_().(Option_Some).Value
}

func (_this Option) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Option_None:
		{
			return "Wrappers.Option.None"
		}
	case Option_Some:
		{
			return "Wrappers.Option.Some" + "(" + _dafny.String(data.Value) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Option) Equals(other Option) bool {
	switch data1 := _this.Get_().(type) {
	case Option_None:
		{
			_, ok := other.Get_().(Option_None)
			return ok
		}
	case Option_Some:
		{
			data2, ok := other.Get_().(Option_Some)
			return ok && _dafny.AreEqual(data1.Value, data2.Value)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Option) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Option)
	return ok && _this.Equals(typed)
}

func Type_Option_() _dafny.TypeDescriptor {
	return type_Option_{}
}

type type_Option_ struct {
}

func (_this type_Option_) Default() interface{} {
	return Companion_Option_.Default()
}

func (_this type_Option_) String() string {
	return "Std_Wrappers.Option"
}
func (_this Option) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Option{}

// End of datatype Option

// Definition of datatype Result
type Result struct {
	Data_Result_
}

func (_this Result) Get_() Data_Result_ {
	return _this.Data_Result_
}

type Data_Result_ interface {
	isResult()
}

type CompanionStruct_Result_ struct {
}

var Companion_Result_ = CompanionStruct_Result_{}

type Result_Success struct {
	Value interface{}
}

func (Result_Success) isResult() {}

func (CompanionStruct_Result_) Create_Success_(Value interface{}) Result {
	return Result{Result_Success{Value}}
}

func (_this Result) Is_Success() bool {
	_, ok := _this.Get_().(Result_Success)
	return ok
}

type Result_Failure struct {
	Error interface{}
}

func (Result_Failure) isResult() {}

func (CompanionStruct_Result_) Create_Failure_(Error interface{}) Result {
	return Result{Result_Failure{Error}}
}

func (_this Result) Is_Failure() bool {
	_, ok := _this.Get_().(Result_Failure)
	return ok
}

func (CompanionStruct_Result_) Default(_default_R interface{}) Result {
	return Companion_Result_.Create_Success_(_default_R)
}

func (_this Result) Dtor_value() interface{} {
	return _this.Get_().(Result_Success).Value
}

func (_this Result) Dtor_error() interface{} {
	return _this.Get_().(Result_Failure).Error
}

func (_this Result) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Result_Success:
		{
			return "Wrappers.Result.Success" + "(" + _dafny.String(data.Value) + ")"
		}
	case Result_Failure:
		{
			return "Wrappers.Result.Failure" + "(" + _dafny.String(data.Error) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Result) Equals(other Result) bool {
	switch data1 := _this.Get_().(type) {
	case Result_Success:
		{
			data2, ok := other.Get_().(Result_Success)
			return ok && _dafny.AreEqual(data1.Value, data2.Value)
		}
	case Result_Failure:
		{
			data2, ok := other.Get_().(Result_Failure)
			return ok && _dafny.AreEqual(data1.Error, data2.Error)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Result) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Result)
	return ok && _this.Equals(typed)
}

func Type_Result_(Type_R_ _dafny.TypeDescriptor) _dafny.TypeDescriptor {
	return type_Result_{Type_R_}
}

type type_Result_ struct {
	Type_R_ _dafny.TypeDescriptor
}

func (_this type_Result_) Default() interface{} {
	Type_R_ := _this.Type_R_
	_ = Type_R_
	return Companion_Result_.Default(Type_R_.Default())
}

func (_this type_Result_) String() string {
	return "Std_Wrappers.Result"
}
func (_this Result) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Result{}

// End of datatype Result
