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

# Module: Kit_Hex

class default__:
    def  __init__(self):
        pass

    @staticmethod
    def HexDigitValue(c):
        if ((_dafny.CodePoint('0')) <= (c)) and ((c) <= (_dafny.CodePoint('9'))):
            return Std_Wrappers.Option_Some((ord(c)) - (ord(_dafny.CodePoint('0'))))
        elif ((_dafny.CodePoint('a')) <= (c)) and ((c) <= (_dafny.CodePoint('f'))):
            return Std_Wrappers.Option_Some(((ord(c)) - (ord(_dafny.CodePoint('a')))) + (10))
        elif ((_dafny.CodePoint('A')) <= (c)) and ((c) <= (_dafny.CodePoint('F'))):
            return Std_Wrappers.Option_Some(((ord(c)) - (ord(_dafny.CodePoint('A')))) + (10))
        elif True:
            return Std_Wrappers.Option_None()

    @staticmethod
    def IsHex(s):
        def lambda0_(forall_var_0_):
            d_0_i_: int = forall_var_0_
            return not (((0) <= (d_0_i_)) and ((d_0_i_) < (len(s)))) or ((default__.HexDigitValue((s)[d_0_i_])).is_Some)

        return ((_dafny.euclidian_modulus(len(s), 2)) == (0)) and (_dafny.quantifier(_dafny.IntegerRange(0, len(s)), True, lambda0_))

    @staticmethod
    def DecodeHex(s):
        if not(default__.IsHex(s)):
            return Std_Wrappers.Option_None()
        elif True:
            return Std_Wrappers.Option_Some(_dafny.SeqWithoutIsStrInference([(((default__.HexDigitValue((s)[(2) * (d_0_i_)])).value) * (16)) + ((default__.HexDigitValue((s)[((2) * (d_0_i_)) + (1)])).value) for d_0_i_ in range(_dafny.euclidian_division(len(s), 2))]))

    @staticmethod
    def EncodeHex(b):
        return _dafny.SeqWithoutIsStrInference([((default__.HexDigits)[_dafny.euclidian_division((b)[_dafny.euclidian_division(d_0_i_, 2)], 16)] if (_dafny.euclidian_modulus(d_0_i_, 2)) == (0) else (default__.HexDigits)[_dafny.euclidian_modulus((b)[_dafny.euclidian_division(d_0_i_, 2)], 16)]) for d_0_i_ in range((2) * (len(b)))])

    @_dafny.classproperty
    def HexDigits(instance):
        return _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "0123456789abcdef"))
