// Package Kit_Hkdf
// Dafny module Kit_Hkdf compiled into Go

package Kit_Hkdf

import (
	os "os"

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
	return "Kit_Hkdf.Default__"
}
func (_this *Default__) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = &Default__{}

func (_static *CompanionStruct_Default___) Extract(salt _dafny.Sequence, ikm _dafny.Sequence) Job {
	return Companion_Job_.Create_JExtract_(salt, ikm)
}
func (_static *CompanionStruct_Default___) Expand(prk _dafny.Sequence, info _dafny.Sequence, length _dafny.Int) Job {
	return Companion_Job_.Create_JExpand_(prk, info, length, _dafny.SeqOf(), _dafny.SeqOf(), uint8(1))
}
func (_static *CompanionStruct_Default___) JobHmac(j Job) _dafny.Tuple {
	var _source0 Job = j
	_ = _source0
	{
		if _source0.Is_JExtract() {
			var _0_salt _dafny.Sequence = _source0.Get_().(Job_JExtract).Salt
			_ = _0_salt
			var _1_ikm _dafny.Sequence = _source0.Get_().(Job_JExtract).Ikm
			_ = _1_ikm
			return _dafny.TupleOf(_0_salt, _1_ikm)
		}
	}
	{
		var _2_prk _dafny.Sequence = _source0.Get_().(Job_JExpand).Prk
		_ = _2_prk
		var _3_info _dafny.Sequence = _source0.Get_().(Job_JExpand).Info
		_ = _3_info
		var _4_prev _dafny.Sequence = _source0.Get_().(Job_JExpand).Prev
		_ = _4_prev
		var _5_i uint8 = _source0.Get_().(Job_JExpand).I
		_ = _5_i
		return _dafny.TupleOf(_2_prk, _dafny.Companion_Sequence_.Concatenate(_dafny.Companion_Sequence_.Concatenate(_4_prev, _3_info), _dafny.SeqOf(_5_i)))
	}
}
func (_static *CompanionStruct_Default___) JobStep(j Job, mac _dafny.Sequence) JobOut {
	if (_dafny.IntOfUint32((mac).Cardinality())).Cmp(Companion_Default___.HashLength()) != 0 {
		return Companion_JobOut_.Create_JobFailed_(_dafny.UnicodeSeqOfUtf8Bytes("HMAC returned the wrong length"))
	} else {
		var _source0 Job = j
		_ = _source0
		{
			if _source0.Is_JExtract() {
				return Companion_JobOut_.Create_Output_(mac)
			}
		}
		{
			var _0_prk _dafny.Sequence = _source0.Get_().(Job_JExpand).Prk
			_ = _0_prk
			var _1_info _dafny.Sequence = _source0.Get_().(Job_JExpand).Info
			_ = _1_info
			var _2_length _dafny.Int = _source0.Get_().(Job_JExpand).Length
			_ = _2_length
			var _3_acc _dafny.Sequence = _source0.Get_().(Job_JExpand).Acc
			_ = _3_acc
			var _4_i uint8 = _source0.Get_().(Job_JExpand).I
			_ = _4_i
			var _5_grown _dafny.Sequence = _dafny.Companion_Sequence_.Concatenate(_3_acc, mac)
			_ = _5_grown
			if (_dafny.IntOfUint32((_5_grown).Cardinality())).Cmp(_2_length) >= 0 {
				return Companion_JobOut_.Create_Output_((_5_grown).Take((_2_length).Uint32()))
			} else if (_4_i) == (uint8(255)) {
				return Companion_JobOut_.Create_JobFailed_(_dafny.UnicodeSeqOfUtf8Bytes("HKDF expand length too large"))
			} else {
				return Companion_JobOut_.Create_Pending_(Companion_Job_.Create_JExpand_(_0_prk, _1_info, _2_length, _5_grown, mac, (_4_i)+(uint8(1))))
			}
		}
	}
}
func (_static *CompanionStruct_Default___) HashLength() _dafny.Int {
	return _dafny.IntOfInt64(32)
}

// End of class Default__

// Definition of datatype Job
type Job struct {
	Data_Job_
}

func (_this Job) Get_() Data_Job_ {
	return _this.Data_Job_
}

type Data_Job_ interface {
	isJob()
}

type CompanionStruct_Job_ struct {
}

var Companion_Job_ = CompanionStruct_Job_{}

type Job_JExtract struct {
	Salt _dafny.Sequence
	Ikm  _dafny.Sequence
}

func (Job_JExtract) isJob() {}

func (CompanionStruct_Job_) Create_JExtract_(Salt _dafny.Sequence, Ikm _dafny.Sequence) Job {
	return Job{Job_JExtract{Salt, Ikm}}
}

func (_this Job) Is_JExtract() bool {
	_, ok := _this.Get_().(Job_JExtract)
	return ok
}

type Job_JExpand struct {
	Prk    _dafny.Sequence
	Info   _dafny.Sequence
	Length _dafny.Int
	Acc    _dafny.Sequence
	Prev   _dafny.Sequence
	I      uint8
}

func (Job_JExpand) isJob() {}

func (CompanionStruct_Job_) Create_JExpand_(Prk _dafny.Sequence, Info _dafny.Sequence, Length _dafny.Int, Acc _dafny.Sequence, Prev _dafny.Sequence, I uint8) Job {
	return Job{Job_JExpand{Prk, Info, Length, Acc, Prev, I}}
}

func (_this Job) Is_JExpand() bool {
	_, ok := _this.Get_().(Job_JExpand)
	return ok
}

func (CompanionStruct_Job_) Default() Job {
	return Companion_Job_.Create_JExtract_(_dafny.EmptySeq, _dafny.EmptySeq)
}

func (_this Job) Dtor_salt() _dafny.Sequence {
	return _this.Get_().(Job_JExtract).Salt
}

func (_this Job) Dtor_ikm() _dafny.Sequence {
	return _this.Get_().(Job_JExtract).Ikm
}

func (_this Job) Dtor_prk() _dafny.Sequence {
	return _this.Get_().(Job_JExpand).Prk
}

func (_this Job) Dtor_info() _dafny.Sequence {
	return _this.Get_().(Job_JExpand).Info
}

func (_this Job) Dtor_length() _dafny.Int {
	return _this.Get_().(Job_JExpand).Length
}

func (_this Job) Dtor_acc() _dafny.Sequence {
	return _this.Get_().(Job_JExpand).Acc
}

func (_this Job) Dtor_prev() _dafny.Sequence {
	return _this.Get_().(Job_JExpand).Prev
}

func (_this Job) Dtor_i() uint8 {
	return _this.Get_().(Job_JExpand).I
}

func (_this Job) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case Job_JExtract:
		{
			_ = data
			return "Hkdf.Job.JExtract(<redacted>)"
		}
	case Job_JExpand:
		{
			_ = data
			return "Hkdf.Job.JExpand(<redacted>)"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this Job) Equals(other Job) bool {
	switch data1 := _this.Get_().(type) {
	case Job_JExtract:
		{
			data2, ok := other.Get_().(Job_JExtract)
			return ok && data1.Salt.Equals(data2.Salt) && data1.Ikm.Equals(data2.Ikm)
		}
	case Job_JExpand:
		{
			data2, ok := other.Get_().(Job_JExpand)
			return ok && data1.Prk.Equals(data2.Prk) && data1.Info.Equals(data2.Info) && data1.Length.Cmp(data2.Length) == 0 && data1.Acc.Equals(data2.Acc) && data1.Prev.Equals(data2.Prev) && data1.I == data2.I
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this Job) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(Job)
	return ok && _this.Equals(typed)
}

func Type_Job_() _dafny.TypeDescriptor {
	return type_Job_{}
}

type type_Job_ struct {
}

func (_this type_Job_) Default() interface{} {
	return Companion_Job_.Default()
}

func (_this type_Job_) String() string {
	return "Kit_Hkdf.Job"
}
func (_this Job) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = Job{}

// End of datatype Job

// Definition of datatype JobOut
type JobOut struct {
	Data_JobOut_
}

func (_this JobOut) Get_() Data_JobOut_ {
	return _this.Data_JobOut_
}

type Data_JobOut_ interface {
	isJobOut()
}

type CompanionStruct_JobOut_ struct {
}

var Companion_JobOut_ = CompanionStruct_JobOut_{}

type JobOut_Pending struct {
	Job Job
}

func (JobOut_Pending) isJobOut() {}

func (CompanionStruct_JobOut_) Create_Pending_(Job Job) JobOut {
	return JobOut{JobOut_Pending{Job}}
}

func (_this JobOut) Is_Pending() bool {
	_, ok := _this.Get_().(JobOut_Pending)
	return ok
}

type JobOut_Output struct {
	Data _dafny.Sequence
}

func (JobOut_Output) isJobOut() {}

func (CompanionStruct_JobOut_) Create_Output_(Data _dafny.Sequence) JobOut {
	return JobOut{JobOut_Output{Data}}
}

func (_this JobOut) Is_Output() bool {
	_, ok := _this.Get_().(JobOut_Output)
	return ok
}

type JobOut_JobFailed struct {
	Message _dafny.Sequence
}

func (JobOut_JobFailed) isJobOut() {}

func (CompanionStruct_JobOut_) Create_JobFailed_(Message _dafny.Sequence) JobOut {
	return JobOut{JobOut_JobFailed{Message}}
}

func (_this JobOut) Is_JobFailed() bool {
	_, ok := _this.Get_().(JobOut_JobFailed)
	return ok
}

func (CompanionStruct_JobOut_) Default() JobOut {
	return Companion_JobOut_.Create_Pending_(Companion_Job_.Default())
}

func (_this JobOut) Dtor_job() Job {
	return _this.Get_().(JobOut_Pending).Job
}

func (_this JobOut) Dtor_data() _dafny.Sequence {
	return _this.Get_().(JobOut_Output).Data
}

func (_this JobOut) Dtor_message() _dafny.Sequence {
	return _this.Get_().(JobOut_JobFailed).Message
}

func (_this JobOut) String() string {
	switch data := _this.Get_().(type) {
	case nil:
		return "null"
	case JobOut_Pending:
		{
			return "Hkdf.JobOut.Pending" + "(" + _dafny.String(data.Job) + ")"
		}
	case JobOut_Output:
		{
			_ = data
			return "Hkdf.JobOut.Output(<redacted>)"
		}
	case JobOut_JobFailed:
		{
			return "Hkdf.JobOut.JobFailed" + "(" + data.Message.VerbatimString(true) + ")"
		}
	default:
		{
			return "<unexpected>"
		}
	}
}

func (_this JobOut) Equals(other JobOut) bool {
	switch data1 := _this.Get_().(type) {
	case JobOut_Pending:
		{
			data2, ok := other.Get_().(JobOut_Pending)
			return ok && data1.Job.Equals(data2.Job)
		}
	case JobOut_Output:
		{
			data2, ok := other.Get_().(JobOut_Output)
			return ok && data1.Data.Equals(data2.Data)
		}
	case JobOut_JobFailed:
		{
			data2, ok := other.Get_().(JobOut_JobFailed)
			return ok && data1.Message.Equals(data2.Message)
		}
	default:
		{
			return false // unexpected
		}
	}
}

func (_this JobOut) EqualsGeneric(other interface{}) bool {
	typed, ok := other.(JobOut)
	return ok && _this.Equals(typed)
}

func Type_JobOut_() _dafny.TypeDescriptor {
	return type_JobOut_{}
}

type type_JobOut_ struct {
}

func (_this type_JobOut_) Default() interface{} {
	return Companion_JobOut_.Default()
}

func (_this type_JobOut_) String() string {
	return "Kit_Hkdf.JobOut"
}
func (_this JobOut) ParentTraits_() []*_dafny.TraitID {
	return [](*_dafny.TraitID){}
}

var _ _dafny.TraitOffspring = JobOut{}

// End of datatype JobOut
