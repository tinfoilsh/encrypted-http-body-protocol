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

# Module: Kit_Json

class default__:
    def  __init__(self):
        pass

    @staticmethod
    def JsonWs(c):
        return ((((c) == (_dafny.CodePoint(' '))) or ((c) == (_dafny.CodePoint('\t')))) or ((c) == (_dafny.CodePoint('\n')))) or ((c) == (_dafny.CodePoint('\r')))

    @staticmethod
    def IsDigit(c):
        return ((_dafny.CodePoint('0')) <= (c)) and ((c) <= (_dafny.CodePoint('9')))

    @staticmethod
    def SkipWs(s, i):
        while True:
            with _dafny.label():
                if ((i) < (len(s))) and (default__.JsonWs((s)[i])):
                    in0_ = s
                    in1_ = (i) + (1)
                    s = in0_
                    i = in1_
                    raise _dafny.TailCall()
                elif True:
                    return i
                break

    @staticmethod
    def Digits(s, i):
        while True:
            with _dafny.label():
                if ((i) < (len(s))) and (default__.IsDigit((s)[i])):
                    in0_ = s
                    in1_ = (i) + (1)
                    s = in0_
                    i = in1_
                    raise _dafny.TailCall()
                elif True:
                    return i
                break

    @staticmethod
    def Hex4(s, i):
        if ((i) + (4)) > (len(s)):
            return Std_Wrappers.Option_None()
        elif True:
            source0_ = (Kit_Hex.default__.HexDigitValue((s)[i]), Kit_Hex.default__.HexDigitValue((s)[(i) + (1)]), Kit_Hex.default__.HexDigitValue((s)[(i) + (2)]), Kit_Hex.default__.HexDigitValue((s)[(i) + (3)]))
            if True:
                d_00_ = source0_[0]
                if d_00_.is_Some:
                    d_0_a_ = d_00_.value
                    d_10_ = source0_[1]
                    if d_10_.is_Some:
                        d_1_b_ = d_10_.value
                        d_20_ = source0_[2]
                        if d_20_.is_Some:
                            d_2_c_ = d_20_.value
                            d_30_ = source0_[3]
                            if d_30_.is_Some:
                                d_3_d_ = d_30_.value
                                return Std_Wrappers.Option_Some(((((d_0_a_) * (4096)) + ((d_1_b_) * (256))) + ((d_2_c_) * (16))) + (d_3_d_))
            if True:
                return Std_Wrappers.Option_None()

    @staticmethod
    def Keep(acc, add):
        if (len(acc)) >= (default__.MaxJsonStringChars):
            return acc
        elif ((len(acc)) + (len(add))) <= (default__.MaxJsonStringChars):
            return (acc) + (add)
        elif True:
            return (acc) + (_dafny.SeqWithoutIsStrInference((add)[:(default__.MaxJsonStringChars) - (len(acc)):]))

    @staticmethod
    def LiteralEnd(s, i):
        while True:
            with _dafny.label():
                if ((((i) == (len(s))) or (((s)[i]) == (_dafny.CodePoint('"')))) or (((s)[i]) == (_dafny.CodePoint('\\')))) or ((ord((s)[i])) < (32)):
                    return i
                elif True:
                    in0_ = s
                    in1_ = (i) + (1)
                    s = in0_
                    i = in1_
                    raise _dafny.TailCall()
                break

    @staticmethod
    def ParseString(s, i, acc):
        while True:
            with _dafny.label():
                d_0_j_ = default__.LiteralEnd(s, i)
                d_1_run_ = default__.Keep(acc, _dafny.SeqWithoutIsStrInference((s)[i:d_0_j_:]))
                if (d_0_j_) == (len(s)):
                    return Std_Wrappers.Option_None()
                elif ((s)[d_0_j_]) == (_dafny.CodePoint('"')):
                    return Std_Wrappers.Option_Some((d_1_run_, (d_0_j_) + (1)))
                elif (ord((s)[d_0_j_])) < (32):
                    return Std_Wrappers.Option_None()
                elif ((d_0_j_) + (1)) == (len(s)):
                    return Std_Wrappers.Option_None()
                elif True:
                    d_2_c_ = (s)[(d_0_j_) + (1)]
                    if (((d_2_c_) == (_dafny.CodePoint('"'))) or ((d_2_c_) == (_dafny.CodePoint('\\')))) or ((d_2_c_) == (_dafny.CodePoint('/'))):
                        in0_ = s
                        in1_ = (d_0_j_) + (2)
                        in2_ = default__.Keep(d_1_run_, _dafny.SeqWithoutIsStrInference([d_2_c_]))
                        s = in0_
                        i = in1_
                        acc = in2_
                        raise _dafny.TailCall()
                    elif (d_2_c_) == (_dafny.CodePoint('b')):
                        in3_ = s
                        in4_ = (d_0_j_) + (2)
                        in5_ = default__.Keep(d_1_run_, _dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(8))]))
                        s = in3_
                        i = in4_
                        acc = in5_
                        raise _dafny.TailCall()
                    elif (d_2_c_) == (_dafny.CodePoint('f')):
                        in6_ = s
                        in7_ = (d_0_j_) + (2)
                        in8_ = default__.Keep(d_1_run_, _dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(12))]))
                        s = in6_
                        i = in7_
                        acc = in8_
                        raise _dafny.TailCall()
                    elif (d_2_c_) == (_dafny.CodePoint('n')):
                        in9_ = s
                        in10_ = (d_0_j_) + (2)
                        in11_ = default__.Keep(d_1_run_, _dafny.SeqWithoutIsStrInference([_dafny.CodePoint('\n')]))
                        s = in9_
                        i = in10_
                        acc = in11_
                        raise _dafny.TailCall()
                    elif (d_2_c_) == (_dafny.CodePoint('r')):
                        in12_ = s
                        in13_ = (d_0_j_) + (2)
                        in14_ = default__.Keep(d_1_run_, _dafny.SeqWithoutIsStrInference([_dafny.CodePoint('\r')]))
                        s = in12_
                        i = in13_
                        acc = in14_
                        raise _dafny.TailCall()
                    elif (d_2_c_) == (_dafny.CodePoint('t')):
                        in15_ = s
                        in16_ = (d_0_j_) + (2)
                        in17_ = default__.Keep(d_1_run_, _dafny.SeqWithoutIsStrInference([_dafny.CodePoint('\t')]))
                        s = in15_
                        i = in16_
                        acc = in17_
                        raise _dafny.TailCall()
                    elif (d_2_c_) != (_dafny.CodePoint('u')):
                        return Std_Wrappers.Option_None()
                    elif True:
                        source0_ = default__.Hex4(s, (d_0_j_) + (2))
                        if True:
                            if source0_.is_None:
                                return Std_Wrappers.Option_None()
                        if True:
                            d_3_cp_ = source0_.value
                            if ((55296) <= (d_3_cp_)) and ((d_3_cp_) <= (56319)):
                                d_4_lo_ = (default__.Hex4(s, (d_0_j_) + (8)) if ((((d_0_j_) + (8)) <= (len(s))) and (((s)[(d_0_j_) + (6)]) == (_dafny.CodePoint('\\')))) and (((s)[(d_0_j_) + (7)]) == (_dafny.CodePoint('u'))) else Std_Wrappers.Option_None())
                                if ((d_4_lo_).is_Some) and (((56320) <= ((d_4_lo_).value)) and (((d_4_lo_).value) <= (57343))):
                                    in18_ = s
                                    in19_ = (d_0_j_) + (12)
                                    in20_ = default__.Keep(d_1_run_, _dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(((65536) + (((d_3_cp_) - (55296)) * (1024))) + (((d_4_lo_).value) - (56320))))]))
                                    s = in18_
                                    i = in19_
                                    acc = in20_
                                    raise _dafny.TailCall()
                                elif True:
                                    in21_ = s
                                    in22_ = (d_0_j_) + (6)
                                    in23_ = default__.Keep(d_1_run_, _dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(65533))]))
                                    s = in21_
                                    i = in22_
                                    acc = in23_
                                    raise _dafny.TailCall()
                            elif ((56320) <= (d_3_cp_)) and ((d_3_cp_) <= (57343)):
                                in24_ = s
                                in25_ = (d_0_j_) + (6)
                                in26_ = default__.Keep(d_1_run_, _dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(65533))]))
                                s = in24_
                                i = in25_
                                acc = in26_
                                raise _dafny.TailCall()
                            elif True:
                                in27_ = s
                                in28_ = (d_0_j_) + (6)
                                in29_ = default__.Keep(d_1_run_, _dafny.SeqWithoutIsStrInference([_dafny.CodePoint(chr(d_3_cp_))]))
                                s = in27_
                                i = in28_
                                acc = in29_
                                raise _dafny.TailCall()
                break

    @staticmethod
    def Frac(s, i):
        if ((i) < (len(s))) and (((s)[i]) == (_dafny.CodePoint('.'))):
            if (((i) + (1)) < (len(s))) and (default__.IsDigit((s)[(i) + (1)])):
                return Std_Wrappers.Option_Some(default__.Digits(s, (i) + (1)))
            elif True:
                return Std_Wrappers.Option_None()
        elif True:
            return Std_Wrappers.Option_Some(i)

    @staticmethod
    def Exponent(s, i):
        if ((i) < (len(s))) and ((((s)[i]) == (_dafny.CodePoint('e'))) or (((s)[i]) == (_dafny.CodePoint('E')))):
            d_0_j_ = ((i) + (2) if (((i) + (1)) < (len(s))) and ((((s)[(i) + (1)]) == (_dafny.CodePoint('+'))) or (((s)[(i) + (1)]) == (_dafny.CodePoint('-')))) else (i) + (1))
            if ((d_0_j_) < (len(s))) and (default__.IsDigit((s)[d_0_j_])):
                return Std_Wrappers.Option_Some(default__.Digits(s, d_0_j_))
            elif True:
                return Std_Wrappers.Option_None()
        elif True:
            return Std_Wrappers.Option_Some(i)

    @staticmethod
    def ParseNumber(s, i):
        d_0_j_ = ((i) + (1) if ((i) < (len(s))) and (((s)[i]) == (_dafny.CodePoint('-'))) else i)
        if (d_0_j_) == (len(s)):
            return Std_Wrappers.Option_None()
        elif True:
            d_1_k_ = (Std_Wrappers.Option_Some((d_0_j_) + (1)) if ((s)[d_0_j_]) == (_dafny.CodePoint('0')) else (Std_Wrappers.Option_Some(default__.Digits(s, (d_0_j_) + (1))) if default__.IsDigit((s)[d_0_j_]) else Std_Wrappers.Option_None()))
            if (d_1_k_).is_None:
                return Std_Wrappers.Option_None()
            elif True:
                source0_ = default__.Frac(s, (d_1_k_).value)
                if True:
                    if source0_.is_None:
                        return Std_Wrappers.Option_None()
                if True:
                    d_2_f_ = source0_.value
                    source1_ = default__.Exponent(s, d_2_f_)
                    if True:
                        if source1_.is_None:
                            return Std_Wrappers.Option_None()
                    if True:
                        d_3_end_ = source1_.value
                        return Std_Wrappers.Option_Some((Value_JNumber(_dafny.SeqWithoutIsStrInference((s)[i:d_3_end_:])), d_3_end_))

    @staticmethod
    def Literal(s, i, word, value):
        if (((i) + (len(word))) <= (len(s))) and ((_dafny.SeqWithoutIsStrInference((s)[i:(i) + (len(word)):])) == (word)):
            return Std_Wrappers.Option_Some((value, (i) + (len(word))))
        elif True:
            return Std_Wrappers.Option_None()

    @staticmethod
    def ParseValue(s, i, depth):
        if (i) == (len(s)):
            return Std_Wrappers.Option_None()
        elif ((((s)[i]) == (_dafny.CodePoint('{'))) or (((s)[i]) == (_dafny.CodePoint('[')))) and ((depth) >= (default__.MaxJsonDepth)):
            return Std_Wrappers.Option_None()
        elif ((s)[i]) == (_dafny.CodePoint('{')):
            return default__.ParseMembers(s, default__.SkipWs(s, (i) + (1)), (depth) + (1), _dafny.SeqWithoutIsStrInference([]), True)
        elif ((s)[i]) == (_dafny.CodePoint('[')):
            return default__.ParseItems(s, default__.SkipWs(s, (i) + (1)), (depth) + (1), _dafny.SeqWithoutIsStrInference([]), True)
        elif ((s)[i]) == (_dafny.CodePoint('"')):
            source0_ = default__.ParseString(s, (i) + (1), _dafny.SeqWithoutIsStrInference([]))
            if True:
                if source0_.is_None:
                    return Std_Wrappers.Option_None()
            if True:
                value0 = source0_.value
                d_0_str_ = value0[0]
                d_1_j_ = value0[1]
                return Std_Wrappers.Option_Some((Value_JString(d_0_str_), d_1_j_))
        elif ((s)[i]) == (_dafny.CodePoint('t')):
            return default__.Literal(s, i, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "true")), Value_JBool(True))
        elif ((s)[i]) == (_dafny.CodePoint('f')):
            return default__.Literal(s, i, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "false")), Value_JBool(False))
        elif ((s)[i]) == (_dafny.CodePoint('n')):
            return default__.Literal(s, i, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "null")), Value_JNull())
        elif True:
            return default__.ParseNumber(s, i)

    @staticmethod
    def ItemsFrom(s, i, depth, acc, first):
        if (i) == (len(s)):
            return Std_Wrappers.Option_None()
        elif (first) and (((s)[i]) == (_dafny.CodePoint(']'))):
            return Std_Wrappers.Option_Some((Value_JArray(acc), (i) + (1)))
        elif True:
            source0_ = default__.ParseValue(s, i, depth)
            if True:
                if source0_.is_None:
                    return Std_Wrappers.Option_None()
            if True:
                value0 = source0_.value
                d_0_v_ = value0[0]
                d_1_k_ = value0[1]
                d_2_m_ = default__.SkipWs(s, d_1_k_)
                if (d_2_m_) == (len(s)):
                    return Std_Wrappers.Option_None()
                elif ((s)[d_2_m_]) == (_dafny.CodePoint(',')):
                    return default__.ItemsFrom(s, default__.SkipWs(s, (d_2_m_) + (1)), depth, (acc) + (_dafny.SeqWithoutIsStrInference([d_0_v_])), False)
                elif ((s)[d_2_m_]) == (_dafny.CodePoint(']')):
                    return Std_Wrappers.Option_Some((Value_JArray((acc) + (_dafny.SeqWithoutIsStrInference([d_0_v_]))), (d_2_m_) + (1)))
                elif True:
                    return Std_Wrappers.Option_None()

    @staticmethod
    def ParseItems(s, i, depth, acc, first):
        r: Std_Wrappers.Option = Std_Wrappers.Option.default()()
        d_0_a_: _dafny.Array
        def lambda0_(d_1___v1_):
            return Value_JNull()

        init0_ = lambda0_
        nw0_ = _dafny.Array(None, 0)
        for i0_0_ in range(nw0_.length(0)):
            nw0_[i0_0_] = init0_(i0_0_)
        d_0_a_ = nw0_
        d_2_n_: int
        d_3_j_: int
        d_4_f_: bool
        rhs0_ = 0
        rhs1_ = i
        rhs2_ = first
        d_2_n_ = rhs0_
        d_3_j_ = rhs1_
        d_4_f_ = rhs2_
        while True:
            if (d_3_j_) == (len(s)):
                r = Std_Wrappers.Option_None()
                return r
            if (d_4_f_) and (((s)[d_3_j_]) == (_dafny.CodePoint(']'))):
                r = Std_Wrappers.Option_Some((Value_JArray((acc) + (_dafny.SeqWithoutIsStrInference((d_0_a_)[:d_2_n_:]))), (d_3_j_) + (1)))
                return r
            d_5_r_: Std_Wrappers.Option
            d_5_r_ = default__.ParseValue(s, d_3_j_, depth)
            if (d_5_r_).is_None:
                r = Std_Wrappers.Option_None()
                return r
            let_tmp_rhs0_ = (d_5_r_).value
            d_6_v_ = let_tmp_rhs0_[0]
            d_7_k_ = let_tmp_rhs0_[1]
            d_8_m_: int
            d_8_m_ = default__.SkipWs(s, d_7_k_)
            if (d_8_m_) == (len(s)):
                r = Std_Wrappers.Option_None()
                return r
            if ((s)[d_8_m_]) == (_dafny.CodePoint(']')):
                r = Std_Wrappers.Option_Some((Value_JArray(((acc) + (_dafny.SeqWithoutIsStrInference((d_0_a_)[:d_2_n_:]))) + (_dafny.SeqWithoutIsStrInference([d_6_v_]))), (d_8_m_) + (1)))
                return r
            if ((s)[d_8_m_]) != (_dafny.CodePoint(',')):
                r = Std_Wrappers.Option_None()
                return r
            out0_: _dafny.Array
            out0_ = default__.Append(d_0_a_, d_2_n_, d_6_v_)
            d_0_a_ = out0_
            rhs3_ = (d_2_n_) + (1)
            rhs4_ = default__.SkipWs(s, (d_8_m_) + (1))
            rhs5_ = False
            d_2_n_ = rhs3_
            d_3_j_ = rhs4_
            d_4_f_ = rhs5_
        return r

    @staticmethod
    def MembersFrom(s, i, depth, acc, first):
        if (i) == (len(s)):
            return Std_Wrappers.Option_None()
        elif (first) and (((s)[i]) == (_dafny.CodePoint('}'))):
            return Std_Wrappers.Option_Some((Value_JObject(acc), (i) + (1)))
        elif ((s)[i]) != (_dafny.CodePoint('"')):
            return Std_Wrappers.Option_None()
        elif True:
            source0_ = default__.ParseString(s, (i) + (1), _dafny.SeqWithoutIsStrInference([]))
            if True:
                if source0_.is_None:
                    return Std_Wrappers.Option_None()
            if True:
                value0 = source0_.value
                d_0_name_ = value0[0]
                d_1_k_ = value0[1]
                d_2_c_ = default__.SkipWs(s, d_1_k_)
                if ((d_2_c_) == (len(s))) or (((s)[d_2_c_]) != (_dafny.CodePoint(':'))):
                    return Std_Wrappers.Option_None()
                elif True:
                    source1_ = default__.ParseValue(s, default__.SkipWs(s, (d_2_c_) + (1)), depth)
                    if True:
                        if source1_.is_None:
                            return Std_Wrappers.Option_None()
                    if True:
                        value1 = source1_.value
                        d_3_v_ = value1[0]
                        d_4_k2_ = value1[1]
                        d_5_m_ = default__.SkipWs(s, d_4_k2_)
                        if (d_5_m_) == (len(s)):
                            return Std_Wrappers.Option_None()
                        elif ((s)[d_5_m_]) == (_dafny.CodePoint(',')):
                            return default__.MembersFrom(s, default__.SkipWs(s, (d_5_m_) + (1)), depth, (acc) + (_dafny.SeqWithoutIsStrInference([(d_0_name_, d_3_v_)])), False)
                        elif ((s)[d_5_m_]) == (_dafny.CodePoint('}')):
                            return Std_Wrappers.Option_Some((Value_JObject((acc) + (_dafny.SeqWithoutIsStrInference([(d_0_name_, d_3_v_)]))), (d_5_m_) + (1)))
                        elif True:
                            return Std_Wrappers.Option_None()

    @staticmethod
    def ParseMembers(s, i, depth, acc, first):
        r: Std_Wrappers.Option = Std_Wrappers.Option.default()()
        d_0_a_: _dafny.Array
        def lambda0_(d_1___v2_):
            return (_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), Value_JNull())

        init0_ = lambda0_
        nw0_ = _dafny.Array(None, 0)
        for i0_0_ in range(nw0_.length(0)):
            nw0_[i0_0_] = init0_(i0_0_)
        d_0_a_ = nw0_
        d_2_n_: int
        d_3_j_: int
        d_4_f_: bool
        rhs0_ = 0
        rhs1_ = i
        rhs2_ = first
        d_2_n_ = rhs0_
        d_3_j_ = rhs1_
        d_4_f_ = rhs2_
        while True:
            if (d_3_j_) == (len(s)):
                r = Std_Wrappers.Option_None()
                return r
            if (d_4_f_) and (((s)[d_3_j_]) == (_dafny.CodePoint('}'))):
                r = Std_Wrappers.Option_Some((Value_JObject((acc) + (_dafny.SeqWithoutIsStrInference((d_0_a_)[:d_2_n_:]))), (d_3_j_) + (1)))
                return r
            if ((s)[d_3_j_]) != (_dafny.CodePoint('"')):
                r = Std_Wrappers.Option_None()
                return r
            d_5_rn_: Std_Wrappers.Option
            d_5_rn_ = default__.ParseString(s, (d_3_j_) + (1), _dafny.SeqWithoutIsStrInference([]))
            if (d_5_rn_).is_None:
                r = Std_Wrappers.Option_None()
                return r
            let_tmp_rhs0_ = (d_5_rn_).value
            d_6_name_ = let_tmp_rhs0_[0]
            d_7_k_ = let_tmp_rhs0_[1]
            d_8_c_: int
            d_8_c_ = default__.SkipWs(s, d_7_k_)
            if ((d_8_c_) == (len(s))) or (((s)[d_8_c_]) != (_dafny.CodePoint(':'))):
                r = Std_Wrappers.Option_None()
                return r
            d_9_r_: Std_Wrappers.Option
            d_9_r_ = default__.ParseValue(s, default__.SkipWs(s, (d_8_c_) + (1)), depth)
            if (d_9_r_).is_None:
                r = Std_Wrappers.Option_None()
                return r
            let_tmp_rhs1_ = (d_9_r_).value
            d_10_v_ = let_tmp_rhs1_[0]
            d_11_k2_ = let_tmp_rhs1_[1]
            d_12_m_: int
            d_12_m_ = default__.SkipWs(s, d_11_k2_)
            if (d_12_m_) == (len(s)):
                r = Std_Wrappers.Option_None()
                return r
            if ((s)[d_12_m_]) == (_dafny.CodePoint('}')):
                r = Std_Wrappers.Option_Some((Value_JObject(((acc) + (_dafny.SeqWithoutIsStrInference((d_0_a_)[:d_2_n_:]))) + (_dafny.SeqWithoutIsStrInference([(d_6_name_, d_10_v_)]))), (d_12_m_) + (1)))
                return r
            if ((s)[d_12_m_]) != (_dafny.CodePoint(',')):
                r = Std_Wrappers.Option_None()
                return r
            out0_: _dafny.Array
            out0_ = default__.Append(d_0_a_, d_2_n_, (d_6_name_, d_10_v_))
            d_0_a_ = out0_
            rhs3_ = (d_2_n_) + (1)
            rhs4_ = default__.SkipWs(s, (d_12_m_) + (1))
            rhs5_ = False
            d_2_n_ = rhs3_
            d_3_j_ = rhs4_
            d_4_f_ = rhs5_
        return r

    @staticmethod
    def Append(a, n, v):
        b: _dafny.Array = _dafny.Array(None, 0)
        if (n) < ((a).length(0)):
            (a)[(n)] = v
            b = a
            return b
        def lambda0_(d_0_n_, d_1_a_, d_2_v_):
            def lambda1_(d_3_k_):
                return ((d_1_a_)[d_3_k_] if ((0) <= (d_3_k_)) and ((d_3_k_) < (d_0_n_)) else d_2_v_)

            return lambda1_

        init0_ = lambda0_(n, a, v)
        nw0_ = _dafny.Array(None, ((2) * (n)) + (1))
        for i0_0_ in range(nw0_.length(0)):
            nw0_[i0_0_] = init0_(i0_0_)
        b = nw0_
        return b

    @staticmethod
    def ParseJson(s):
        source0_ = default__.ParseValue(s, default__.SkipWs(s, 0), 0)
        if True:
            if source0_.is_None:
                return Std_Wrappers.Option_None()
        if True:
            value0 = source0_.value
            d_0_v_ = value0[0]
            d_1_j_ = value0[1]
            if (default__.SkipWs(s, d_1_j_)) == (len(s)):
                return Std_Wrappers.Option_Some(d_0_v_)
            elif True:
                return Std_Wrappers.Option_None()

    @staticmethod
    def Member(members, name):
        return default__.MemberFrom(members, len(members), name)

    @staticmethod
    def MemberFrom(members, n, name):
        while True:
            with _dafny.label():
                if (n) == (0):
                    return Std_Wrappers.Option_None()
                elif (((members)[(n) - (1)])[0]) == (name):
                    return Std_Wrappers.Option_Some(((members)[(n) - (1)])[1])
                elif True:
                    in0_ = members
                    in1_ = (n) - (1)
                    in2_ = name
                    members = in0_
                    n = in1_
                    name = in2_
                    raise _dafny.TailCall()
                break

    @staticmethod
    def StringMember(members, name):
        source0_ = default__.Member(members, name)
        if True:
            if source0_.is_Some:
                value0 = source0_.value
                if value0.is_JString:
                    d_0_v_ = value0.s
                    return Std_Wrappers.Option_Some(d_0_v_)
        if True:
            return Std_Wrappers.Option_None()

    @staticmethod
    def Escape(s):
        d_0___accumulator_ = _dafny.SeqWithoutIsStrInference([])
        while True:
            with _dafny.label():
                if (len(s)) == (0):
                    return (d_0___accumulator_) + (_dafny.SeqWithoutIsStrInference([]))
                elif True:
                    d_1_c_ = (s)[0]
                    d_0___accumulator_ = (d_0___accumulator_) + ((_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "\\\"")) if (d_1_c_) == (_dafny.CodePoint('"')) else (_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "\\\\")) if (d_1_c_) == (_dafny.CodePoint('\\')) else ((_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "\\u00"))) + (_dafny.SeqWithoutIsStrInference([(Kit_Hex.default__.HexDigits)[_dafny.euclidian_division(ord(d_1_c_), 16)], (Kit_Hex.default__.HexDigits)[_dafny.euclidian_modulus(ord(d_1_c_), 16)]])) if (ord(d_1_c_)) < (32) else _dafny.SeqWithoutIsStrInference([d_1_c_])))))
                    in0_ = _dafny.SeqWithoutIsStrInference((s)[1::])
                    s = in0_
                    raise _dafny.TailCall()
                break

    @_dafny.classproperty
    def MaxJsonStringChars(instance):
        return 1024
    @_dafny.classproperty
    def MaxJsonDepth(instance):
        return 64

class Value:
    @classmethod
    def default(cls, ):
        return lambda: Value_JNull()
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_JNull(self) -> bool:
        return isinstance(self, Value_JNull)
    @property
    def is_JBool(self) -> bool:
        return isinstance(self, Value_JBool)
    @property
    def is_JNumber(self) -> bool:
        return isinstance(self, Value_JNumber)
    @property
    def is_JString(self) -> bool:
        return isinstance(self, Value_JString)
    @property
    def is_JArray(self) -> bool:
        return isinstance(self, Value_JArray)
    @property
    def is_JObject(self) -> bool:
        return isinstance(self, Value_JObject)

class Value_JNull(Value, NamedTuple('JNull', [])):
    def __dafnystr__(self) -> str:
        return f'Json.Value.JNull'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Value_JNull)
    def __hash__(self) -> int:
        return super().__hash__()

class Value_JBool(Value, NamedTuple('JBool', [('b', Any)])):
    def __dafnystr__(self) -> str:
        return f'Json.Value.JBool({_dafny.string_of(self.b)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Value_JBool) and self.b == __o.b
    def __hash__(self) -> int:
        return super().__hash__()

class Value_JNumber(Value, NamedTuple('JNumber', [('raw', Any)])):
    def __dafnystr__(self) -> str:
        return f'Json.Value.JNumber({self.raw.VerbatimString(True)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Value_JNumber) and self.raw == __o.raw
    def __hash__(self) -> int:
        return super().__hash__()

class Value_JString(Value, NamedTuple('JString', [('s', Any)])):
    def __dafnystr__(self) -> str:
        return f'Json.Value.JString({self.s.VerbatimString(True)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Value_JString) and self.s == __o.s
    def __hash__(self) -> int:
        return super().__hash__()

class Value_JArray(Value, NamedTuple('JArray', [('items', Any)])):
    def __dafnystr__(self) -> str:
        return f'Json.Value.JArray({_dafny.string_of(self.items)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Value_JArray) and self.items == __o.items
    def __hash__(self) -> int:
        return super().__hash__()

class Value_JObject(Value, NamedTuple('JObject', [('members', Any)])):
    def __dafnystr__(self) -> str:
        return f'Json.Value.JObject({_dafny.string_of(self.members)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Value_JObject) and self.members == __o.members
    def __hash__(self) -> int:
        return super().__hash__()

