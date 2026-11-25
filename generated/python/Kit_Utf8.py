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

# Module: Kit_Utf8

class default__:
    def  __init__(self):
        pass

    @staticmethod
    def Cont(b):
        return ((128) <= (b)) and ((b) <= (191))

    @staticmethod
    def DecodeFrom(b, i, acc):
        while True:
            with _dafny.label():
                if (i) == (len(b)):
                    return acc
                elif True:
                    d_0_c_ = (b)[i]
                    if (d_0_c_) < (128):
                        in0_ = b
                        in1_ = (i) + (1)
                        in2_ = (acc) + (_dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(d_0_c_))]))
                        b = in0_
                        i = in1_
                        acc = in2_
                        raise _dafny.TailCall()
                    elif ((((194) <= (d_0_c_)) and ((d_0_c_) <= (223))) and (((i) + (2)) <= (len(b)))) and (default__.Cont((b)[(i) + (1)])):
                        in3_ = b
                        in4_ = (i) + (2)
                        in5_ = (acc) + (_dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr((((d_0_c_) - (192)) * (64)) + (((b)[(i) + (1)]) - (128))))]))
                        b = in3_
                        i = in4_
                        acc = in5_
                        raise _dafny.TailCall()
                    elif (((((224) <= (d_0_c_)) and ((d_0_c_) <= (239))) and (((i) + (3)) <= (len(b)))) and (default__.Cont((b)[(i) + (1)]))) and (default__.Cont((b)[(i) + (2)])):
                        d_1_cp_ = ((((d_0_c_) - (224)) * (4096)) + ((((b)[(i) + (1)]) - (128)) * (64))) + (((b)[(i) + (2)]) - (128))
                        if ((d_1_cp_) < (2048)) or (((55296) <= (d_1_cp_)) and ((d_1_cp_) <= (57343))):
                            in6_ = b
                            in7_ = (i) + (1)
                            in8_ = (acc) + (_dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(65533))]))
                            b = in6_
                            i = in7_
                            acc = in8_
                            raise _dafny.TailCall()
                        elif True:
                            in9_ = b
                            in10_ = (i) + (3)
                            in11_ = (acc) + (_dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(d_1_cp_))]))
                            b = in9_
                            i = in10_
                            acc = in11_
                            raise _dafny.TailCall()
                    elif ((((((240) <= (d_0_c_)) and ((d_0_c_) <= (244))) and (((i) + (4)) <= (len(b)))) and (default__.Cont((b)[(i) + (1)]))) and (default__.Cont((b)[(i) + (2)]))) and (default__.Cont((b)[(i) + (3)])):
                        d_2_cp_ = (((((d_0_c_) - (240)) * (262144)) + ((((b)[(i) + (1)]) - (128)) * (4096))) + ((((b)[(i) + (2)]) - (128)) * (64))) + (((b)[(i) + (3)]) - (128))
                        if ((d_2_cp_) < (65536)) or ((d_2_cp_) > (1114111)):
                            in12_ = b
                            in13_ = (i) + (1)
                            in14_ = (acc) + (_dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(65533))]))
                            b = in12_
                            i = in13_
                            acc = in14_
                            raise _dafny.TailCall()
                        elif True:
                            in15_ = b
                            in16_ = (i) + (4)
                            in17_ = (acc) + (_dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(d_2_cp_))]))
                            b = in15_
                            i = in16_
                            acc = in17_
                            raise _dafny.TailCall()
                    elif True:
                        in18_ = b
                        in19_ = (i) + (1)
                        in20_ = (acc) + (_dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(65533))]))
                        b = in18_
                        i = in19_
                        acc = in20_
                        raise _dafny.TailCall()
                break

    @staticmethod
    def Decode(b):
        hresult_: _dafny.Seq = _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, ""))
        d_0_a_: _dafny.Array
        def lambda0_(d_1___v0_):
            return _dafny.CodePoint(' ')

        init0_ = lambda0_
        nw0_ = _dafny.Array(None, len(b))
        for i0_0_ in range(nw0_.length(0)):
            nw0_[i0_0_] = init0_(i0_0_)
        d_0_a_ = nw0_
        d_2_i_: int
        d_3_n_: int
        rhs0_ = 0
        rhs1_ = 0
        d_2_i_ = rhs0_
        d_3_n_ = rhs1_
        while (d_2_i_) < (len(b)):
            d_4_c_: int
            d_4_c_ = (b)[d_2_i_]
            d_5_cp_: int
            d_6_w_: int
            rhs2_ = 65533
            rhs3_ = 1
            d_5_cp_ = rhs2_
            d_6_w_ = rhs3_
            if (d_4_c_) < (128):
                d_5_cp_ = d_4_c_
            elif ((((194) <= (d_4_c_)) and ((d_4_c_) <= (223))) and (((d_2_i_) + (2)) <= (len(b)))) and (default__.Cont((b)[(d_2_i_) + (1)])):
                rhs4_ = (((d_4_c_) - (192)) * (64)) + (((b)[(d_2_i_) + (1)]) - (128))
                rhs5_ = 2
                d_5_cp_ = rhs4_
                d_6_w_ = rhs5_
            elif (((((224) <= (d_4_c_)) and ((d_4_c_) <= (239))) and (((d_2_i_) + (3)) <= (len(b)))) and (default__.Cont((b)[(d_2_i_) + (1)]))) and (default__.Cont((b)[(d_2_i_) + (2)])):
                d_7_v_: int
                d_7_v_ = ((((d_4_c_) - (224)) * (4096)) + ((((b)[(d_2_i_) + (1)]) - (128)) * (64))) + (((b)[(d_2_i_) + (2)]) - (128))
                if not(((d_7_v_) < (2048)) or (((55296) <= (d_7_v_)) and ((d_7_v_) <= (57343)))):
                    rhs6_ = d_7_v_
                    rhs7_ = 3
                    d_5_cp_ = rhs6_
                    d_6_w_ = rhs7_
            elif ((((((240) <= (d_4_c_)) and ((d_4_c_) <= (244))) and (((d_2_i_) + (4)) <= (len(b)))) and (default__.Cont((b)[(d_2_i_) + (1)]))) and (default__.Cont((b)[(d_2_i_) + (2)]))) and (default__.Cont((b)[(d_2_i_) + (3)])):
                d_8_v_: int
                d_8_v_ = (((((d_4_c_) - (240)) * (262144)) + ((((b)[(d_2_i_) + (1)]) - (128)) * (4096))) + ((((b)[(d_2_i_) + (2)]) - (128)) * (64))) + (((b)[(d_2_i_) + (3)]) - (128))
                if not(((d_8_v_) < (65536)) or ((d_8_v_) > (1114111))):
                    rhs8_ = d_8_v_
                    rhs9_ = 4
                    d_5_cp_ = rhs8_
                    d_6_w_ = rhs9_
            (d_0_a_)[(d_3_n_)] = _dafny.CodePoint(chr(d_5_cp_))
            rhs10_ = (d_2_i_) + (d_6_w_)
            rhs11_ = (d_3_n_) + (1)
            d_2_i_ = rhs10_
            d_3_n_ = rhs11_
        hresult_ = _dafny.SeqWithoutIsStrInference((d_0_a_)[:d_3_n_:])
        return hresult_
        return hresult_

