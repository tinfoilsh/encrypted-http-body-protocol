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
import Kit_Hkdf as Kit_Hkdf
import Kit_Hex as Kit_Hex
import Kit_Json as Kit_Json
import Kit_Utf8 as Kit_Utf8

# Module: Kit_Bytes

class default__:
    def  __init__(self):
        pass

    @staticmethod
    def U16(b, i):
        return (((b)[i]) * (256)) + ((b)[(i) + (1)])

    @staticmethod
    def U32(b, i):
        return ((default__.U16(b, i)) * (65536)) + (default__.U16(b, (i) + (2)))

    @staticmethod
    def BE16(v):
        return _dafny.SeqWithoutIsStrInference([_dafny.euclidian_division(v, 256), _dafny.euclidian_modulus(v, 256)])

    @staticmethod
    def BE32(v):
        return (default__.BE16(_dafny.euclidian_division(v, 65536))) + (default__.BE16(_dafny.euclidian_modulus(v, 65536)))

    @staticmethod
    def IsAscii(s):
        def lambda0_(forall_var_0_):
            d_0_i_: int = forall_var_0_
            return not (((0) <= (d_0_i_)) and ((d_0_i_) < (len(s)))) or ((ord((s)[d_0_i_])) < (128))

        return _dafny.quantifier(_dafny.IntegerRange(0, len(s)), True, lambda0_)

    @staticmethod
    def Ascii(s):
        return _dafny.SeqWithoutIsStrInference([ord((s)[d_0_i_]) for d_0_i_ in range(len(s))])

    @staticmethod
    def Iota(n):
        return _dafny.SeqWithoutIsStrInference([d_0_i_ for d_0_i_ in range(n)])

    @staticmethod
    def Min32(a, b):
        if (a) < (b):
            return a
        elif True:
            return b

    @staticmethod
    def ByteAt(x, k):
        while True:
            with _dafny.label():
                if (k) == (0):
                    return _dafny.euclidian_modulus(x, 256)
                elif True:
                    in0_ = _dafny.euclidian_division(x, 256)
                    in1_ = (k) - (1)
                    x = in0_
                    k = in1_
                    raise _dafny.TailCall()
                break

