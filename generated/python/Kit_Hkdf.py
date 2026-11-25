import sys
from typing import Callable, Any, TypeVar, NamedTuple
from math import floor
from itertools import count

import module_ as module_
import _dafny as _dafny
import System_ as System_
import Std_Relations as Std_Relations
import Std_Math as Std_Math
import Std_BoundedInts as Std_BoundedInts
import Std_Wrappers as Std_Wrappers
import Std_Collections_Seq as Std_Collections_Seq

# Module: Kit_Hkdf

class default__:
    def  __init__(self):
        pass

    @staticmethod
    def Extract(salt, ikm):
        return Job_JExtract(salt, ikm)

    @staticmethod
    def Expand(prk, info, length):
        return Job_JExpand(prk, info, length, _dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference([]), 1)

    @staticmethod
    def JobHmac(j):
        source0_ = j
        if True:
            if source0_.is_JExtract:
                d_0_salt_ = source0_.salt
                d_1_ikm_ = source0_.ikm
                return (d_0_salt_, d_1_ikm_)
        if True:
            d_2_prk_ = source0_.prk
            d_3_info_ = source0_.info
            d_4_prev_ = source0_.prev
            d_5_i_ = source0_.i
            return (d_2_prk_, ((d_4_prev_) + (d_3_info_)) + (_dafny.SeqWithoutIsStrInference([d_5_i_])))

    @staticmethod
    def JobStep(j, mac):
        if (len(mac)) != (default__.HashLength):
            return JobOut_JobFailed(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "HMAC returned the wrong length")))
        elif True:
            source0_ = j
            if True:
                if source0_.is_JExtract:
                    return JobOut_Output(mac)
            if True:
                d_0_prk_ = source0_.prk
                d_1_info_ = source0_.info
                d_2_length_ = source0_.length
                d_3_acc_ = source0_.acc
                d_4_i_ = source0_.i
                d_5_grown_ = (d_3_acc_) + (mac)
                if (len(d_5_grown_)) >= (d_2_length_):
                    return JobOut_Output(_dafny.SeqWithoutIsStrInference((d_5_grown_)[:d_2_length_:]))
                elif (d_4_i_) == (255):
                    return JobOut_JobFailed(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "HKDF expand length too large")))
                elif True:
                    return JobOut_Pending(Job_JExpand(d_0_prk_, d_1_info_, d_2_length_, d_5_grown_, mac, (d_4_i_) + (1)))

    @_dafny.classproperty
    def HashLength(instance):
        return 32

class Job:
    @classmethod
    def default(cls, ):
        return lambda: Job_JExtract(_dafny.Seq({}), _dafny.Seq({}))
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_JExtract(self) -> bool:
        return isinstance(self, Job_JExtract)
    @property
    def is_JExpand(self) -> bool:
        return isinstance(self, Job_JExpand)

class Job_JExtract(Job, NamedTuple('JExtract', [('salt', Any), ('ikm', Any)])):
    def __dafnystr__(self) -> str:
        return 'Hkdf.Job.JExtract(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Job_JExtract) and self.salt == __o.salt and self.ikm == __o.ikm
    def __hash__(self) -> int:
        return super().__hash__()

class Job_JExpand(Job, NamedTuple('JExpand', [('prk', Any), ('info', Any), ('length', Any), ('acc', Any), ('prev', Any), ('i', Any)])):
    def __dafnystr__(self) -> str:
        return 'Hkdf.Job.JExpand(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Job_JExpand) and self.prk == __o.prk and self.info == __o.info and self.length == __o.length and self.acc == __o.acc and self.prev == __o.prev and self.i == __o.i
    def __hash__(self) -> int:
        return super().__hash__()


class JobOut:
    @classmethod
    def default(cls, ):
        return lambda: JobOut_Pending(Job.default()())
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_Pending(self) -> bool:
        return isinstance(self, JobOut_Pending)
    @property
    def is_Output(self) -> bool:
        return isinstance(self, JobOut_Output)
    @property
    def is_JobFailed(self) -> bool:
        return isinstance(self, JobOut_JobFailed)

class JobOut_Pending(JobOut, NamedTuple('Pending', [('job', Any)])):
    def __dafnystr__(self) -> str:
        return f'Hkdf.JobOut.Pending({_dafny.string_of(self.job)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, JobOut_Pending) and self.job == __o.job
    def __hash__(self) -> int:
        return super().__hash__()

class JobOut_Output(JobOut, NamedTuple('Output', [('data', Any)])):
    def __dafnystr__(self) -> str:
        return 'Hkdf.JobOut.Output(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, JobOut_Output) and self.data == __o.data
    def __hash__(self) -> int:
        return super().__hash__()

class JobOut_JobFailed(JobOut, NamedTuple('JobFailed', [('message', Any)])):
    def __dafnystr__(self) -> str:
        return f'Hkdf.JobOut.JobFailed({self.message.VerbatimString(True)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, JobOut_JobFailed) and self.message == __o.message
    def __hash__(self) -> int:
        return super().__hash__()

