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
import Kit_Bytes as Kit_Bytes
import EHBP as EHBP

# Module: EHBPEvents

class default__:
    def  __init__(self):
        pass

    @staticmethod
    def EndsExchange(a):
        return (((((a).is_Fail) or ((a).is_Finished)) or ((a).is_Passthrough)) or ((a).is_Discovered)) or ((a).is_Close)

    @staticmethod
    def Ends(acts):
        def lambda0_(exists_var_0_):
            d_0_i_: int = exists_var_0_
            return (((0) <= (d_0_i_)) and ((d_0_i_) < (len(acts)))) and (default__.EndsExchange((acts)[d_0_i_]))

        return _dafny.quantifier(_dafny.IntegerRange(0, len(acts)), False, lambda0_)

    @staticmethod
    def NoClear(acts):
        def lambda0_(forall_var_0_):
            d_0_i_: int = forall_var_0_
            return not (((0) <= (d_0_i_)) and ((d_0_i_) < (len(acts)))) or (not(((acts)[d_0_i_]).is_ClearToken))

        return _dafny.quantifier(_dafny.IntegerRange(0, len(acts)), True, lambda0_)

    @staticmethod
    def ClearsOnce(acts, g):
        def lambda0_(exists_var_0_):
            def lambda1_(forall_var_0_):
                d_1_j_: int = forall_var_0_
                return not ((((0) <= (d_1_j_)) and ((d_1_j_) < (len(acts)))) and ((d_1_j_) != (d_0_i_))) or (not(((acts)[d_1_j_]).is_ClearToken))

            d_0_i_: int = exists_var_0_
            return ((((0) <= (d_0_i_)) and ((d_0_i_) < (len(acts)))) and (((acts)[d_0_i_]) == (Action_ClearToken(g)))) and (_dafny.quantifier(_dafny.IntegerRange(0, len(acts)), True, lambda1_))

        return _dafny.quantifier(_dafny.IntegerRange(0, len(acts)), False, lambda0_)

    @staticmethod
    def NoEmit(acts):
        def lambda0_(forall_var_0_):
            d_0_i_: int = forall_var_0_
            return not (((0) <= (d_0_i_)) and ((d_0_i_) < (len(acts)))) or (not(((acts)[d_0_i_]).is_EmitPlaintext))

        return _dafny.quantifier(_dafny.IntegerRange(0, len(acts)), True, lambda0_)

    @staticmethod
    def KindOf(a):
        source0_ = a
        if True:
            if source0_.is_X25519:
                return Kind_KCrypto()
        if True:
            if source0_.is_HmacSha256:
                return Kind_KCrypto()
        if True:
            if source0_.is_AeadSeal:
                return Kind_KCrypto()
        if True:
            if source0_.is_AeadOpen:
                return Kind_KCrypto()
        if True:
            if source0_.is_RandomBytes:
                return Kind_KCrypto()
        if True:
            if source0_.is_Send:
                return Kind_KHttp()
        if True:
            if source0_.is_Write:
                return Kind_KHttp()
        if True:
            if source0_.is_Read:
                return Kind_KHttp()
        if True:
            if source0_.is_Close:
                return Kind_KHttp()
        if True:
            if source0_.is_EmitPlaintext:
                return Kind_KHttp()
        if True:
            if source0_.is_BeginSession:
                return Kind_KSession()
        if True:
            if source0_.is_PublishToken:
                return Kind_KSession()
        if True:
            if source0_.is_ClearToken:
                return Kind_KSession()
        if True:
            if source0_.is_Passthrough:
                return Kind_KTerminal()
        if True:
            if source0_.is_Done:
                return Kind_KTerminal()
        if True:
            if source0_.is_Finished:
                return Kind_KTerminal()
        if True:
            if source0_.is_Discovered:
                return Kind_KTerminal()
        if True:
            return Kind_KTerminal()

    @staticmethod
    def PerformCrypto(c, a):
        r: Performed = Performed.default()()
        source0_ = a
        with _dafny.label("match0"):
            if True:
                if source0_.is_X25519:
                    d_0_scalar_ = source0_.scalar
                    d_1_point_ = source0_.point
                    d_2_shared_: _dafny.Seq
                    out0_: _dafny.Seq
                    out0_ = (c).X25519(d_0_scalar_, d_1_point_)
                    d_2_shared_ = out0_
                    r = Performed_Got(Event_X25519Result(d_2_shared_))
                    return r
                    raise _dafny.Break("match0")
            if True:
                if source0_.is_HmacSha256:
                    d_3_key_ = source0_.key
                    d_4_data_ = source0_.data
                    d_5_mac_: _dafny.Seq
                    out1_: _dafny.Seq
                    out1_ = (c).HmacSha256(d_3_key_, d_4_data_)
                    d_5_mac_ = out1_
                    r = Performed_Got(Event_HmacResult(d_5_mac_))
                    return r
                    raise _dafny.Break("match0")
            if True:
                if source0_.is_AeadSeal:
                    d_6_key_ = source0_.key
                    d_7_nonce_ = source0_.nonce
                    d_8_plaintext_ = source0_.plaintext
                    d_9_ciphertext_: _dafny.Seq
                    out2_: _dafny.Seq
                    out2_ = (c).AeadSeal(d_6_key_, d_7_nonce_, d_8_plaintext_)
                    d_9_ciphertext_ = out2_
                    r = Performed_Got(Event_AeadSealResult(d_9_ciphertext_))
                    return r
                    raise _dafny.Break("match0")
            if True:
                if source0_.is_AeadOpen:
                    d_10_key_ = source0_.key
                    d_11_nonce_ = source0_.nonce
                    d_12_ciphertext_ = source0_.ciphertext
                    d_13_ok_: bool
                    d_14_plaintext_: _dafny.Seq
                    out3_: bool
                    out4_: _dafny.Seq
                    out3_, out4_ = (c).AeadOpen(d_10_key_, d_11_nonce_, d_12_ciphertext_)
                    d_13_ok_ = out3_
                    d_14_plaintext_ = out4_
                    r = Performed_Got(Event_AeadOpenResult(d_13_ok_, d_14_plaintext_))
                    return r
                    raise _dafny.Break("match0")
            if True:
                d_15_length_ = source0_.length
                d_16_data_: _dafny.Seq
                out5_: _dafny.Seq
                out5_ = (c).RandomBytes(d_15_length_)
                d_16_data_ = out5_
                r = Performed_Got(Event_RandomResult(d_16_data_))
                return r
            pass
        return r

    @staticmethod
    def PerformHttp(h, a):
        r: Performed = Performed.default()()
        source0_ = a
        with _dafny.label("match0"):
            if True:
                if source0_.is_Send:
                    d_0_verb_ = source0_.verb
                    d_1_url_ = source0_.url
                    d_2_headers_ = source0_.headers
                    d_3_hasBody_ = source0_.hasBody
                    d_4_ok_: bool
                    d_5_status_: int
                    d_6_head_: _dafny.Seq
                    d_7_redirected_: bool
                    out0_: bool
                    out1_: int
                    out2_: _dafny.Seq
                    out3_: bool
                    out0_, out1_, out2_, out3_ = (h).Send(d_0_verb_, d_1_url_, d_2_headers_, d_3_hasBody_)
                    d_4_ok_ = out0_
                    d_5_status_ = out1_
                    d_6_head_ = out2_
                    d_7_redirected_ = out3_
                    r = Performed_Got((Event_ResponseHead(d_5_status_, d_6_head_, d_7_redirected_) if d_4_ok_ else Event_StreamFailed(Stream_ResponseBody())))
                    return r
                    raise _dafny.Break("match0")
            if True:
                if source0_.is_Write:
                    d_8_data_ = source0_.data
                    d_9_end_ = source0_.end
                    d_10_ok_: bool
                    out4_: bool
                    out4_ = (h).Write(d_8_data_, d_9_end_)
                    d_10_ok_ = out4_
                    if d_10_ok_:
                        r = Performed_Quiet()
                    elif True:
                        r = Performed_Stop()
                    return r
                    raise _dafny.Break("match0")
            if True:
                if source0_.is_Read:
                    d_11_stream_ = source0_.stream
                    d_12_ok_: bool
                    d_13_data_: _dafny.Seq
                    d_14_eof_: bool
                    out5_: bool
                    out6_: _dafny.Seq
                    out7_: bool
                    out5_, out6_, out7_ = (h).Read(d_11_stream_)
                    d_12_ok_ = out5_
                    d_13_data_ = out6_
                    d_14_eof_ = out7_
                    r = Performed_Got((Event_Chunk(d_11_stream_, d_13_data_, d_14_eof_) if d_12_ok_ else Event_StreamFailed(d_11_stream_)))
                    return r
                    raise _dafny.Break("match0")
            if True:
                if source0_.is_Close:
                    d_15_stream_ = source0_.stream
                    (h).Close(d_15_stream_)
                    r = Performed_Quiet()
                    return r
                    raise _dafny.Break("match0")
            if True:
                d_16_data_ = source0_.data
                (h).EmitPlaintext(d_16_data_)
                r = Performed_Quiet()
                return r
            pass
        return r

    @staticmethod
    def PerformSession(s, a):
        r: Performed = Performed.default()()
        source0_ = a
        with _dafny.label("match0"):
            if True:
                if source0_.is_BeginSession:
                    d_0_generation_: int
                    out0_: int
                    out0_ = (s).BeginSession()
                    d_0_generation_ = out0_
                    r = Performed_Got(Event_SessionBegun(d_0_generation_))
                    return r
                    raise _dafny.Break("match0")
            if True:
                if source0_.is_PublishToken:
                    d_1_generation_ = source0_.generation
                    d_2_exportedSecret_ = source0_.exportedSecret
                    d_3_requestEnc_ = source0_.requestEnc
                    (s).PublishToken(d_1_generation_, d_2_exportedSecret_, d_3_requestEnc_)
                    r = Performed_Quiet()
                    return r
                    raise _dafny.Break("match0")
            if True:
                d_4_generation_ = source0_.generation
                (s).ClearToken(d_4_generation_)
                r = Performed_Quiet()
                return r
            pass
        return r

    @staticmethod
    def Perform(c, h, s, a):
        r: Performed = Performed.default()()
        source0_ = default__.KindOf(a)
        with _dafny.label("match0"):
            if True:
                if source0_.is_KCrypto:
                    out0_: Performed
                    out0_ = default__.PerformCrypto(c, a)
                    r = out0_
                    raise _dafny.Break("match0")
            if True:
                if source0_.is_KHttp:
                    out1_: Performed
                    out1_ = default__.PerformHttp(h, a)
                    r = out1_
                    raise _dafny.Break("match0")
            if True:
                if source0_.is_KSession:
                    out2_: Performed
                    out2_ = default__.PerformSession(s, a)
                    r = out2_
                    raise _dafny.Break("match0")
            if True:
                r = Performed_Quiet()
            pass
        return r

    @staticmethod
    def JobAction(j):
        let_tmp_rhs0_ = Kit_Hkdf.default__.JobHmac(j)
        d_0_key_ = let_tmp_rhs0_[0]
        d_1_data_ = let_tmp_rhs0_[1]
        return Action_HmacSha256(d_0_key_, d_1_data_)

    @staticmethod
    def AllZero(b):
        def lambda0_(forall_var_0_):
            d_0_i_: int = forall_var_0_
            return not (((0) <= (d_0_i_)) and ((d_0_i_) < (len(b)))) or (((b)[d_0_i_]) == (0))

        return _dafny.quantifier(_dafny.IntegerRange(0, len(b)), True, lambda0_)

    @staticmethod
    def LabeledExtract(suite, salt, tag, ikm):
        return Kit_Hkdf.default__.Extract(salt, (((default__.HpkeVersion) + (suite)) + (Kit_Bytes.default__.Ascii(tag))) + (ikm))

    @staticmethod
    def LabeledExpand(suite, prk, tag, info, length):
        return Kit_Hkdf.default__.Expand(prk, ((((Kit_Bytes.default__.BE16(length)) + (default__.HpkeVersion)) + (suite)) + (Kit_Bytes.default__.Ascii(tag))) + (info), length)

    @staticmethod
    def SenderStart(pkR, info):
        return (Hpke_HRandom(pkR, info), Action_RandomBytes(32))

    @staticmethod
    def RecipientStart(skR, pkR, enc, info):
        return (Hpke_HDh(enc, pkR, info), Action_X25519(skR, enc))

    @staticmethod
    def Schedule(h, job):
        pat_let_tv0_ = job
        def iife0_(_pat_let1_0):
            def iife1_(d_0_dt__update__tmp_h0_):
                def iife2_(_pat_let2_0):
                    def iife3_(d_1_dt__update_hjob_h0_):
                        return Hpke_HSchedule((d_0_dt__update__tmp_h0_).stage, d_1_dt__update_hjob_h0_, (d_0_dt__update__tmp_h0_).enc, (d_0_dt__update__tmp_h0_).pkR, (d_0_dt__update__tmp_h0_).info, (d_0_dt__update__tmp_h0_).shared, (d_0_dt__update__tmp_h0_).pskIdHash, (d_0_dt__update__tmp_h0_).infoHash, (d_0_dt__update__tmp_h0_).secret, (d_0_dt__update__tmp_h0_).key, (d_0_dt__update__tmp_h0_).baseNonce)
                    return iife3_(_pat_let2_0)
                return iife2_(pat_let_tv0_)
            return iife1_(_pat_let1_0)
        return HpkeOut_HContinue(iife0_(h), default__.JobAction(job))

    @staticmethod
    def HpkeStep(h, e):
        source0_ = h
        if True:
            if source0_.is_HRandom:
                d_0_pkR_ = source0_.pkR
                d_1_info_ = source0_.info
                if not((e).is_RandomResult):
                    return HpkeOut_HFailed(EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "unexpected event")))
                elif (len((e).data)) != (32):
                    return HpkeOut_HFailed(EHBP.Code_HpkeSetupFailed(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "random bytes have the wrong length")))
                elif True:
                    return HpkeOut_HContinue(Hpke_HEnc((e).data, d_0_pkR_, d_1_info_), Action_X25519((e).data, default__.BasePoint))
        if True:
            if source0_.is_HEnc:
                d_2_skE_ = source0_.skE
                d_3_pkR_ = source0_.pkR
                d_4_info_ = source0_.info
                if not((e).is_X25519Result):
                    return HpkeOut_HFailed(EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "unexpected event")))
                elif ((len((e).point)) != (32)) or (default__.AllZero((e).point)):
                    return HpkeOut_HFailed(EHBP.Code_HpkeSetupFailed(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "X25519 failed")))
                elif True:
                    return HpkeOut_HContinue(Hpke_HDh((e).point, d_3_pkR_, d_4_info_), Action_X25519(d_2_skE_, d_3_pkR_))
        if True:
            if source0_.is_HDh:
                d_5_enc_ = source0_.enc
                d_6_pkR_ = source0_.pkR
                d_7_info_ = source0_.info
                if not((e).is_X25519Result):
                    return HpkeOut_HFailed(EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "unexpected event")))
                elif ((len((e).point)) != (32)) or (default__.AllZero((e).point)):
                    return HpkeOut_HFailed(EHBP.Code_HpkeSetupFailed(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "X25519 failed")))
                elif True:
                    return default__.Schedule(Hpke_HSchedule(0, Kit_Hkdf.default__.Extract(_dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference([])), d_5_enc_, d_6_pkR_, d_7_info_, _dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference([])), default__.LabeledExtract(default__.KemSuiteId, _dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "eae_prk")), (e).point))
        if True:
            d_8_stage_ = source0_.stage
            d_9_job_ = source0_.job
            d_10_enc_ = source0_.enc
            d_11_pkR_ = source0_.pkR
            d_12_info_ = source0_.info
            d_13_shared_ = source0_.shared
            d_14_pskIdHash_ = source0_.pskIdHash
            d_15_infoHash_ = source0_.infoHash
            d_16_secret_ = source0_.secret
            d_17_key_ = source0_.key
            d_18_baseNonce_ = source0_.baseNonce
            if not((e).is_HmacResult):
                return HpkeOut_HFailed(EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "unexpected event")))
            elif True:
                source1_ = Kit_Hkdf.default__.JobStep(d_9_job_, (e).mac)
                if True:
                    if source1_.is_JobFailed:
                        d_19_message_ = source1_.message
                        return HpkeOut_HFailed(EHBP.Code_HpkeSetupFailed(), d_19_message_)
                if True:
                    if source1_.is_Pending:
                        d_20_next_ = source1_.job
                        def iife0_(_pat_let3_0):
                            def iife1_(d_21_dt__update__tmp_h0_):
                                def iife2_(_pat_let4_0):
                                    def iife3_(d_22_dt__update_hjob_h0_):
                                        return Hpke_HSchedule((d_21_dt__update__tmp_h0_).stage, d_22_dt__update_hjob_h0_, (d_21_dt__update__tmp_h0_).enc, (d_21_dt__update__tmp_h0_).pkR, (d_21_dt__update__tmp_h0_).info, (d_21_dt__update__tmp_h0_).shared, (d_21_dt__update__tmp_h0_).pskIdHash, (d_21_dt__update__tmp_h0_).infoHash, (d_21_dt__update__tmp_h0_).secret, (d_21_dt__update__tmp_h0_).key, (d_21_dt__update__tmp_h0_).baseNonce)
                                    return iife3_(_pat_let4_0)
                                return iife2_(d_20_next_)
                            return iife1_(_pat_let3_0)
                        return HpkeOut_HContinue(iife0_(h), default__.JobAction(d_20_next_))
                if True:
                    d_23_out_ = source1_.data
                    d_24_ksc_ = ((_dafny.SeqWithoutIsStrInference([0])) + (d_14_pskIdHash_)) + (d_15_infoHash_)
                    if (d_8_stage_) == (0):
                        def iife4_(_pat_let5_0):
                            def iife5_(d_25_dt__update__tmp_h1_):
                                def iife6_(_pat_let6_0):
                                    def iife7_(d_26_dt__update_hstage_h0_):
                                        return Hpke_HSchedule(d_26_dt__update_hstage_h0_, (d_25_dt__update__tmp_h1_).job, (d_25_dt__update__tmp_h1_).enc, (d_25_dt__update__tmp_h1_).pkR, (d_25_dt__update__tmp_h1_).info, (d_25_dt__update__tmp_h1_).shared, (d_25_dt__update__tmp_h1_).pskIdHash, (d_25_dt__update__tmp_h1_).infoHash, (d_25_dt__update__tmp_h1_).secret, (d_25_dt__update__tmp_h1_).key, (d_25_dt__update__tmp_h1_).baseNonce)
                                    return iife7_(_pat_let6_0)
                                return iife6_(1)
                            return iife5_(_pat_let5_0)
                        return default__.Schedule(iife4_(h), default__.LabeledExpand(default__.KemSuiteId, d_23_out_, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "shared_secret")), (d_10_enc_) + (d_11_pkR_), Kit_Hkdf.default__.HashLength))
                    elif (d_8_stage_) == (1):
                        def iife8_(_pat_let7_0):
                            def iife9_(d_27_dt__update__tmp_h2_):
                                def iife10_(_pat_let8_0):
                                    def iife11_(d_28_dt__update_hshared_h0_):
                                        def iife12_(_pat_let9_0):
                                            def iife13_(d_29_dt__update_hstage_h1_):
                                                return Hpke_HSchedule(d_29_dt__update_hstage_h1_, (d_27_dt__update__tmp_h2_).job, (d_27_dt__update__tmp_h2_).enc, (d_27_dt__update__tmp_h2_).pkR, (d_27_dt__update__tmp_h2_).info, d_28_dt__update_hshared_h0_, (d_27_dt__update__tmp_h2_).pskIdHash, (d_27_dt__update__tmp_h2_).infoHash, (d_27_dt__update__tmp_h2_).secret, (d_27_dt__update__tmp_h2_).key, (d_27_dt__update__tmp_h2_).baseNonce)
                                            return iife13_(_pat_let9_0)
                                        return iife12_(2)
                                    return iife11_(_pat_let8_0)
                                return iife10_(d_23_out_)
                            return iife9_(_pat_let7_0)
                        return default__.Schedule(iife8_(h), default__.LabeledExtract(default__.HpkeSuiteId, _dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "psk_id_hash")), _dafny.SeqWithoutIsStrInference([])))
                    elif (d_8_stage_) == (2):
                        def iife14_(_pat_let10_0):
                            def iife15_(d_30_dt__update__tmp_h3_):
                                def iife16_(_pat_let11_0):
                                    def iife17_(d_31_dt__update_hpskIdHash_h0_):
                                        def iife18_(_pat_let12_0):
                                            def iife19_(d_32_dt__update_hstage_h2_):
                                                return Hpke_HSchedule(d_32_dt__update_hstage_h2_, (d_30_dt__update__tmp_h3_).job, (d_30_dt__update__tmp_h3_).enc, (d_30_dt__update__tmp_h3_).pkR, (d_30_dt__update__tmp_h3_).info, (d_30_dt__update__tmp_h3_).shared, d_31_dt__update_hpskIdHash_h0_, (d_30_dt__update__tmp_h3_).infoHash, (d_30_dt__update__tmp_h3_).secret, (d_30_dt__update__tmp_h3_).key, (d_30_dt__update__tmp_h3_).baseNonce)
                                            return iife19_(_pat_let12_0)
                                        return iife18_(3)
                                    return iife17_(_pat_let11_0)
                                return iife16_(d_23_out_)
                            return iife15_(_pat_let10_0)
                        return default__.Schedule(iife14_(h), default__.LabeledExtract(default__.HpkeSuiteId, _dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "info_hash")), d_12_info_))
                    elif (d_8_stage_) == (3):
                        def iife20_(_pat_let13_0):
                            def iife21_(d_33_dt__update__tmp_h4_):
                                def iife22_(_pat_let14_0):
                                    def iife23_(d_34_dt__update_hinfoHash_h0_):
                                        def iife24_(_pat_let15_0):
                                            def iife25_(d_35_dt__update_hstage_h3_):
                                                return Hpke_HSchedule(d_35_dt__update_hstage_h3_, (d_33_dt__update__tmp_h4_).job, (d_33_dt__update__tmp_h4_).enc, (d_33_dt__update__tmp_h4_).pkR, (d_33_dt__update__tmp_h4_).info, (d_33_dt__update__tmp_h4_).shared, (d_33_dt__update__tmp_h4_).pskIdHash, d_34_dt__update_hinfoHash_h0_, (d_33_dt__update__tmp_h4_).secret, (d_33_dt__update__tmp_h4_).key, (d_33_dt__update__tmp_h4_).baseNonce)
                                            return iife25_(_pat_let15_0)
                                        return iife24_(4)
                                    return iife23_(_pat_let14_0)
                                return iife22_(d_23_out_)
                            return iife21_(_pat_let13_0)
                        return default__.Schedule(iife20_(h), default__.LabeledExtract(default__.HpkeSuiteId, d_13_shared_, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "secret")), _dafny.SeqWithoutIsStrInference([])))
                    elif (d_8_stage_) == (4):
                        def iife26_(_pat_let16_0):
                            def iife27_(d_36_dt__update__tmp_h5_):
                                def iife28_(_pat_let17_0):
                                    def iife29_(d_37_dt__update_hsecret_h0_):
                                        def iife30_(_pat_let18_0):
                                            def iife31_(d_38_dt__update_hstage_h4_):
                                                return Hpke_HSchedule(d_38_dt__update_hstage_h4_, (d_36_dt__update__tmp_h5_).job, (d_36_dt__update__tmp_h5_).enc, (d_36_dt__update__tmp_h5_).pkR, (d_36_dt__update__tmp_h5_).info, (d_36_dt__update__tmp_h5_).shared, (d_36_dt__update__tmp_h5_).pskIdHash, (d_36_dt__update__tmp_h5_).infoHash, d_37_dt__update_hsecret_h0_, (d_36_dt__update__tmp_h5_).key, (d_36_dt__update__tmp_h5_).baseNonce)
                                            return iife31_(_pat_let18_0)
                                        return iife30_(5)
                                    return iife29_(_pat_let17_0)
                                return iife28_(d_23_out_)
                            return iife27_(_pat_let16_0)
                        return default__.Schedule(iife26_(h), default__.LabeledExpand(default__.HpkeSuiteId, d_23_out_, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "key")), d_24_ksc_, EHBP.default__.KeyLength))
                    elif (d_8_stage_) == (5):
                        def iife32_(_pat_let19_0):
                            def iife33_(d_39_dt__update__tmp_h6_):
                                def iife34_(_pat_let20_0):
                                    def iife35_(d_40_dt__update_hkey_h0_):
                                        def iife36_(_pat_let21_0):
                                            def iife37_(d_41_dt__update_hstage_h5_):
                                                return Hpke_HSchedule(d_41_dt__update_hstage_h5_, (d_39_dt__update__tmp_h6_).job, (d_39_dt__update__tmp_h6_).enc, (d_39_dt__update__tmp_h6_).pkR, (d_39_dt__update__tmp_h6_).info, (d_39_dt__update__tmp_h6_).shared, (d_39_dt__update__tmp_h6_).pskIdHash, (d_39_dt__update__tmp_h6_).infoHash, (d_39_dt__update__tmp_h6_).secret, d_40_dt__update_hkey_h0_, (d_39_dt__update__tmp_h6_).baseNonce)
                                            return iife37_(_pat_let21_0)
                                        return iife36_(6)
                                    return iife35_(_pat_let20_0)
                                return iife34_(d_23_out_)
                            return iife33_(_pat_let19_0)
                        return default__.Schedule(iife32_(h), default__.LabeledExpand(default__.HpkeSuiteId, d_16_secret_, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "base_nonce")), d_24_ksc_, EHBP.default__.NonceLength))
                    elif (d_8_stage_) == (6):
                        def iife38_(_pat_let22_0):
                            def iife39_(d_42_dt__update__tmp_h7_):
                                def iife40_(_pat_let23_0):
                                    def iife41_(d_43_dt__update_hbaseNonce_h0_):
                                        def iife42_(_pat_let24_0):
                                            def iife43_(d_44_dt__update_hstage_h6_):
                                                return Hpke_HSchedule(d_44_dt__update_hstage_h6_, (d_42_dt__update__tmp_h7_).job, (d_42_dt__update__tmp_h7_).enc, (d_42_dt__update__tmp_h7_).pkR, (d_42_dt__update__tmp_h7_).info, (d_42_dt__update__tmp_h7_).shared, (d_42_dt__update__tmp_h7_).pskIdHash, (d_42_dt__update__tmp_h7_).infoHash, (d_42_dt__update__tmp_h7_).secret, (d_42_dt__update__tmp_h7_).key, d_43_dt__update_hbaseNonce_h0_)
                                            return iife43_(_pat_let24_0)
                                        return iife42_(7)
                                    return iife41_(_pat_let23_0)
                                return iife40_(d_23_out_)
                            return iife39_(_pat_let22_0)
                        return default__.Schedule(iife38_(h), default__.LabeledExpand(default__.HpkeSuiteId, d_16_secret_, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "exp")), d_24_ksc_, Kit_Hkdf.default__.HashLength))
                    elif (((d_8_stage_) == (7)) and ((len(d_17_key_)) == (EHBP.default__.KeyLength))) and ((len(d_18_baseNonce_)) == (EHBP.default__.NonceLength)):
                        d_45_k_ = d_17_key_
                        d_46_n_ = d_18_baseNonce_
                        return HpkeOut_HReady(Ctx_Ctx(d_45_k_, d_46_n_, d_23_out_, 0), d_10_enc_)
                    elif True:
                        return HpkeOut_HFailed(EHBP.Code_HpkeSetupFailed(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "key schedule produced the wrong lengths")))

    @staticmethod
    def SealAction(ctx, plaintext):
        return Action_AeadSeal((ctx).key, EHBP.default__.ComputeNonce((ctx).baseNonce, (ctx).seqNo), plaintext)

    @staticmethod
    def OpenAction(ctx, ciphertext):
        return Action_AeadOpen((ctx).key, EHBP.default__.ComputeNonce((ctx).baseNonce, (ctx).seqNo), ciphertext)

    @staticmethod
    def Bump(ctx):
        d_0_dt__update__tmp_h0_ = ctx
        d_1_dt__update_hseqNo_h0_ = ((ctx).seqNo) + (1)
        return Ctx_Ctx((d_0_dt__update__tmp_h0_).key, (d_0_dt__update__tmp_h0_).baseNonce, (d_0_dt__update__tmp_h0_).exporterSecret, d_1_dt__update_hseqNo_h0_)

    @staticmethod
    def ExportJob(ctx, context, length):
        return default__.LabeledExpand(default__.HpkeSuiteId, (ctx).exporterSecret, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "sec")), context, length)

    @staticmethod
    def RespKdfStart(enc, nonce, secret):
        d_0_job_ = Kit_Hkdf.default__.Extract((enc) + (nonce), secret)
        return (RespKdf_RespKdf(0, d_0_job_, _dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference([])), default__.JobAction(d_0_job_))

    @staticmethod
    def RespKdfStep(k, mac):
        source0_ = Kit_Hkdf.default__.JobStep((k).job, mac)
        if True:
            if source0_.is_JobFailed:
                d_0_message_ = source0_.message
                return RespKdfOut_KFailed(d_0_message_)
        if True:
            if source0_.is_Pending:
                d_1_next_ = source0_.job
                def iife0_(_pat_let25_0):
                    def iife1_(d_2_dt__update__tmp_h0_):
                        def iife2_(_pat_let26_0):
                            def iife3_(d_3_dt__update_hjob_h0_):
                                return RespKdf_RespKdf((d_2_dt__update__tmp_h0_).stage, d_3_dt__update_hjob_h0_, (d_2_dt__update__tmp_h0_).prk, (d_2_dt__update__tmp_h0_).key)
                            return iife3_(_pat_let26_0)
                        return iife2_(d_1_next_)
                    return iife1_(_pat_let25_0)
                return RespKdfOut_KContinue(iife0_(k), default__.JobAction(d_1_next_))
        if True:
            d_4_out_ = source0_.data
            if ((k).stage) == (0):
                d_5_next_ = Kit_Hkdf.default__.Expand(d_4_out_, Kit_Bytes.default__.Ascii(EHBP.default__.ResponseKeyLabel), EHBP.default__.KeyLength)
                return RespKdfOut_KContinue(RespKdf_RespKdf(1, d_5_next_, d_4_out_, _dafny.SeqWithoutIsStrInference([])), default__.JobAction(d_5_next_))
            elif ((k).stage) == (1):
                d_6_next_ = Kit_Hkdf.default__.Expand((k).prk, Kit_Bytes.default__.Ascii(EHBP.default__.ResponseNonceLabel), EHBP.default__.NonceLength)
                return RespKdfOut_KContinue(RespKdf_RespKdf(2, d_6_next_, (k).prk, d_4_out_), default__.JobAction(d_6_next_))
            elif ((len((k).key)) == (EHBP.default__.KeyLength)) and ((len(d_4_out_)) == (EHBP.default__.NonceLength)):
                d_7_key_ = (k).key
                d_8_n_ = d_4_out_
                return RespKdfOut_KReady(Ctx_Ctx(d_7_key_, d_8_n_, _dafny.SeqWithoutIsStrInference([]), 0))
            elif True:
                return RespKdfOut_KFailed(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "HKDF expand returned the wrong length")))

    @staticmethod
    def ParseProblem(body):
        source0_ = Kit_Json.default__.ParseJson(Kit_Utf8.default__.Decode(body))
        if True:
            if source0_.is_Some:
                value0 = source0_.value
                if value0.is_JObject:
                    d_0_members_ = value0.members
                    return (True, Kit_Json.default__.StringMember(d_0_members_, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "type"))), Kit_Json.default__.StringMember(d_0_members_, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "title"))))
        if True:
            return (False, Std_Wrappers.Option_None(), Std_Wrappers.Option_None())

    @staticmethod
    def ParseToken(json):
        source0_ = Kit_Json.default__.ParseJson(json)
        if True:
            if source0_.is_Some:
                value0 = source0_.value
                if value0.is_JObject:
                    d_0_members_ = value0.members
                    return (Kit_Json.default__.StringMember(d_0_members_, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "exportedSecret"))), Kit_Json.default__.StringMember(d_0_members_, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "requestEnc"))))
        if True:
            return (Std_Wrappers.Option_None(), Std_Wrappers.Option_None())

    @staticmethod
    def FormatToken(exportedSecretHex, requestEncHex):
        return ((((_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "{\"exportedSecret\":\""))) + (Kit_Json.default__.Escape(exportedSecretHex))) + (_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "\",\"requestEnc\":\"")))) + (Kit_Json.default__.Escape(requestEncHex))) + (_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "\"}")))

    @staticmethod
    def SessionApply(store, action):
        source0_ = action
        if True:
            if source0_.is_Begin:
                return SessionStore_SessionStore((0 if ((store).generation) == (default__.MaxSeq) else ((store).generation) + (1)), Std_Wrappers.Option_None())
        if True:
            if source0_.is_Publish:
                d_0_generation_ = source0_.generation
                d_1_token_ = source0_.token
                if (d_0_generation_) == ((store).generation):
                    d_2_dt__update__tmp_h0_ = store
                    d_3_dt__update_htoken_h0_ = Std_Wrappers.Option_Some(d_1_token_)
                    return SessionStore_SessionStore((d_2_dt__update__tmp_h0_).generation, d_3_dt__update_htoken_h0_)
                elif True:
                    return store
        if True:
            d_4_generation_ = source0_.generation
            if (d_4_generation_) == ((store).generation):
                d_5_dt__update__tmp_h1_ = store
                d_6_dt__update_htoken_h1_ = Std_Wrappers.Option_None()
                return SessionStore_SessionStore((d_5_dt__update__tmp_h1_).generation, d_6_dt__update_htoken_h1_)
            elif True:
                return store

    @staticmethod
    def Frames(d, buf, i, acc):
        while True:
            with _dafny.label():
                pat_let_tv0_ = buf
                pat_let_tv1_ = i
                pat_let_tv2_ = buf
                pat_let_tv3_ = i
                if ((len(buf)) - (i)) < (4):
                    def iife0_(_pat_let27_0):
                        def iife1_(d_0_dt__update__tmp_h0_):
                            def iife2_(_pat_let28_0):
                                def iife3_(d_1_dt__update_hpending_h0_):
                                    return Dec_Dec(d_1_dt__update_hpending_h0_, (d_0_dt__update__tmp_h0_).next_, (d_0_dt__update__tmp_h0_).framed, (d_0_dt__update__tmp_h0_).requireFrame)
                                return iife3_(_pat_let28_0)
                            return iife2_(_dafny.SeqWithoutIsStrInference((pat_let_tv0_)[pat_let_tv1_::]))
                        return iife1_(_pat_let27_0)
                    return (acc, iife0_(d), Std_Wrappers.Option_None())
                elif True:
                    d_2_length_ = Kit_Bytes.default__.U32(buf, i)
                    if (d_2_length_) == (0):
                        in0_ = d
                        in1_ = buf
                        in2_ = (i) + (4)
                        in3_ = acc
                        d = in0_
                        buf = in1_
                        i = in2_
                        acc = in3_
                        raise _dafny.TailCall()
                    elif (d_2_length_) > (EHBP.default__.MaxChunkBytes):
                        return (acc, d, Std_Wrappers.Option_Some(EHBP.Code_ChunkTooLarge()))
                    elif ((len(buf)) - (i)) < ((4) + (d_2_length_)):
                        def iife4_(_pat_let29_0):
                            def iife5_(d_3_dt__update__tmp_h1_):
                                def iife6_(_pat_let30_0):
                                    def iife7_(d_4_dt__update_hpending_h1_):
                                        return Dec_Dec(d_4_dt__update_hpending_h1_, (d_3_dt__update__tmp_h1_).next_, (d_3_dt__update__tmp_h1_).framed, (d_3_dt__update__tmp_h1_).requireFrame)
                                    return iife7_(_pat_let30_0)
                                return iife6_(_dafny.SeqWithoutIsStrInference((pat_let_tv2_)[pat_let_tv3_::]))
                            return iife5_(_pat_let29_0)
                        return (acc, iife4_(d), Std_Wrappers.Option_None())
                    elif ((d).next_) == (default__.MaxSeq):
                        return (acc, d, Std_Wrappers.Option_Some(EHBP.Code_SequenceOverflow()))
                    elif True:
                        in4_ = Dec_Dec(_dafny.SeqWithoutIsStrInference([]), ((d).next_) + (1), True, (d).requireFrame)
                        in5_ = buf
                        in6_ = ((i) + (4)) + (d_2_length_)
                        in7_ = (acc) + (_dafny.SeqWithoutIsStrInference([EHBP.Framed_Framed((d).next_, _dafny.SeqWithoutIsStrInference((buf)[(i) + (4):((i) + (4)) + (d_2_length_):]))]))
                        d = in4_
                        buf = in5_
                        i = in6_
                        acc = in7_
                        raise _dafny.TailCall()
                break

    @staticmethod
    def FrameNeed(pending):
        if (len(pending)) < (4):
            return (4) - (len(pending))
        elif True:
            d_0_whole_ = (4) + (Kit_Bytes.default__.U32(pending, 0))
            if (d_0_whole_) > (len(pending)):
                return (d_0_whole_) - (len(pending))
            elif True:
                return 1

    @staticmethod
    def Push(d, data):
        return default__.PushFrom(d, data, 0, _dafny.SeqWithoutIsStrInference([]))

    @staticmethod
    def PushFrom(d, data, i, acc):
        while True:
            with _dafny.label():
                if (len((d).pending)) == (0):
                    return default__.Frames(d, data, i, acc)
                elif (i) == (len(data)):
                    return (acc, d, Std_Wrappers.Option_None())
                elif True:
                    d_0_take_ = Std_Math.default__.Min((len(data)) - (i), default__.FrameNeed((d).pending))
                    let_tmp_rhs0_ = default__.Frames(d, ((d).pending) + (_dafny.SeqWithoutIsStrInference((data)[i:(i) + (d_0_take_):])), 0, acc)
                    d_1_frames_ = let_tmp_rhs0_[0]
                    d_2_next_ = let_tmp_rhs0_[1]
                    d_3_err_ = let_tmp_rhs0_[2]
                    if (d_3_err_).is_Some:
                        return (d_1_frames_, d_2_next_, d_3_err_)
                    elif True:
                        in0_ = d_2_next_
                        in1_ = data
                        in2_ = (i) + (d_0_take_)
                        in3_ = d_1_frames_
                        d = in0_
                        data = in1_
                        i = in2_
                        acc = in3_
                        raise _dafny.TailCall()
                break

    @staticmethod
    def Finish(d):
        if ((len((d).pending)) != (0)) or (((d).requireFrame) and (not((d).framed))):
            return Std_Wrappers.Option_Some(EHBP.Code_FramingTruncated())
        elif True:
            return Std_Wrappers.Option_None()

    @staticmethod
    def Initial(origin, publicKey):
        return State_State(Phase_Idle(), origin, publicKey, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), _dafny.SeqWithoutIsStrInference([]), 0, False, EHBP.Token_Token(_dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference([])), default__.NoCtx)

    @staticmethod
    def ResponseOnly(origin, token):
        return State_State(Phase_Exchanging(Upload_UpDone(), Response_AwaitHead(True)), origin, _dafny.SeqWithoutIsStrInference([]), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), _dafny.SeqWithoutIsStrInference([]), 0, False, token, default__.NoCtx)

    @staticmethod
    def DecryptStart(token, status, headers):
        return default__.Step(default__.ResponseOnly(default__.NoOrigin, token), Event_ResponseHead(status, headers, False))

    @staticmethod
    def DeriveStart(token, responseNonce):
        return default__.Step(default__.ResponseOnly(default__.NoOrigin, token), Event_ResponseHead(200, _dafny.SeqWithoutIsStrInference([(EHBP.default__.ResponseNonceHeader, Kit_Hex.default__.EncodeHex(responseNonce))]), False))

    @staticmethod
    def KeysOf(s):
        if (((s).phase).is_Exchanging) and ((((s).phase).response).is_Body):
            return Std_Wrappers.Option_Some((((((s).phase).response).keys).key, ((((s).phase).response).keys).baseNonce))
        elif True:
            return Std_Wrappers.Option_None()

    @staticmethod
    def EmitsOpened(s, e, acts):
        def lambda0_(forall_var_0_):
            d_0_i_: int = forall_var_0_
            return not ((((0) <= (d_0_i_)) and ((d_0_i_) < (len(acts)))) and (((acts)[d_0_i_]).is_EmitPlaintext)) or ((((((e).is_AeadOpenResult) and ((e).ok)) and (((s).phase).is_Exchanging)) and ((((s).phase).response).is_Opening)) and (((((acts)[d_0_i_]).data) == ((e).plaintext)) or ((((acts)[d_0_i_]).data) in ((((s).phase).response).chunks))))

        return _dafny.quantifier(_dafny.IntegerRange(0, len(acts)), True, lambda0_)

    @staticmethod
    def ChunksFromOpens(s, e, r):
        return not ((((r).phase).is_Exchanging) and ((((r).phase).response).is_Opening)) or ((((((r).phase).response).chunks) == (_dafny.SeqWithoutIsStrInference([]))) or (((((s).phase).is_Exchanging) and ((((s).phase).response).is_Opening)) and ((((((r).phase).response).chunks) == ((((s).phase).response).chunks)) or ((((e).is_AeadOpenResult) and ((e).ok)) and (((((r).phase).response).chunks) == (((((s).phase).response).chunks) + (_dafny.SeqWithoutIsStrInference([(e).plaintext]))))))))

    @staticmethod
    def Contract(s, e, r):
        return (((not (default__.Ends((r)[1])) or ((not(((r)[0]).published)) and ((default__.ClearsOnce((r)[1], (s).generation) if (s).published else default__.NoClear((r)[1]))))) and (not (not(default__.Ends((r)[1]))) or (default__.NoClear((r)[1])))) and (default__.EmitsOpened(s, e, (r)[1]))) and (default__.ChunksFromOpens(s, e, (r)[0]))

    @staticmethod
    def Ending(s, r):
        return (((((len((r)[1])) > (0)) and (default__.EndsExchange(((r)[1])[(len((r)[1])) - (1)]))) and (not(((r)[0]).published))) and (default__.NoEmit((r)[1]))) and (((((len((r)[1])) >= (2)) and ((((r)[1])[(len((r)[1])) - (2)]) == (Action_ClearToken((s).generation)))) and (default__.ClearsOnce((r)[1], (s).generation)) if (s).published else default__.NoClear((r)[1])))

    @staticmethod
    def End(s, close, last):
        def lambda0_():
            source0_ = (s).phase
            if True:
                if source0_.is_Exchanging:
                    d_1_up_ = source0_.upload
                    return Phase_Exchanging(d_1_up_, Response_RespEnded())
            if True:
                return Phase_Ended()

        d_0_phase_ = lambda0_()
        d_2_g_ = (s).generation
        d_3_acts_ = (_dafny.SeqWithoutIsStrInference([Action_Close(Stream_ResponseBody()), Action_ClearToken(d_2_g_), last]) if (close) and ((s).published) else (_dafny.SeqWithoutIsStrInference([Action_Close(Stream_ResponseBody()), last]) if close else (_dafny.SeqWithoutIsStrInference([Action_ClearToken(d_2_g_), last]) if (s).published else _dafny.SeqWithoutIsStrInference([last]))))
        def iife0_(_pat_let31_0):
            def iife1_(d_4_dt__update__tmp_h0_):
                def iife2_(_pat_let32_0):
                    def iife3_(d_5_dt__update_hpublished_h0_):
                        def iife4_(_pat_let33_0):
                            def iife5_(d_6_dt__update_hphase_h0_):
                                return State_State(d_6_dt__update_hphase_h0_, (d_4_dt__update__tmp_h0_).origin, (d_4_dt__update__tmp_h0_).publicKey, (d_4_dt__update__tmp_h0_).verb, (d_4_dt__update__tmp_h0_).url, (d_4_dt__update__tmp_h0_).headers, (d_4_dt__update__tmp_h0_).generation, d_5_dt__update_hpublished_h0_, (d_4_dt__update__tmp_h0_).token, (d_4_dt__update__tmp_h0_).ctx)
                            return iife5_(_pat_let33_0)
                        return iife4_(d_0_phase_)
                    return iife3_(_pat_let32_0)
                return iife2_(False)
            return iife1_(_pat_let31_0)
        return (iife0_(s), d_3_acts_)

    @staticmethod
    def Abort(s, close, code, message):
        return default__.End(s, close, Action_Fail(code, message))

    @staticmethod
    def Unexpected(s):
        return default__.Abort(s, False, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "unexpected event")))

    @staticmethod
    def Piece(chunk, at, n):
        if ((at) == (0)) and ((n) == (len(chunk))):
            return chunk
        elif True:
            return _dafny.SeqWithoutIsStrInference((chunk)[at:(at) + (n):])

    @staticmethod
    def FrameWrites(ciphertext, end):
        return _dafny.SeqWithoutIsStrInference([Action_Write(Kit_Bytes.default__.BE32(len(ciphertext)), BodyEnd_More()), Action_Write(ciphertext, end)])

    @staticmethod
    def WithUpload(s, up):
        d_0_dt__update__tmp_h0_ = s
        d_1_dt__update_hphase_h0_ = Phase_Exchanging(up, ((s).phase).response)
        return State_State(d_1_dt__update_hphase_h0_, (d_0_dt__update__tmp_h0_).origin, (d_0_dt__update__tmp_h0_).publicKey, (d_0_dt__update__tmp_h0_).verb, (d_0_dt__update__tmp_h0_).url, (d_0_dt__update__tmp_h0_).headers, (d_0_dt__update__tmp_h0_).generation, (d_0_dt__update__tmp_h0_).published, (d_0_dt__update__tmp_h0_).token, (d_0_dt__update__tmp_h0_).ctx)

    @staticmethod
    def WithResponse(s, rs):
        d_0_dt__update__tmp_h0_ = s
        d_1_dt__update_hphase_h0_ = Phase_Exchanging(((s).phase).upload, rs)
        return State_State(d_1_dt__update_hphase_h0_, (d_0_dt__update__tmp_h0_).origin, (d_0_dt__update__tmp_h0_).publicKey, (d_0_dt__update__tmp_h0_).verb, (d_0_dt__update__tmp_h0_).url, (d_0_dt__update__tmp_h0_).headers, (d_0_dt__update__tmp_h0_).generation, (d_0_dt__update__tmp_h0_).published, (d_0_dt__update__tmp_h0_).token, (d_0_dt__update__tmp_h0_).ctx)

    @staticmethod
    def SendPlain(s):
        def iife0_(_pat_let34_0):
            def iife1_(d_0_dt__update__tmp_h0_):
                def iife2_(_pat_let35_0):
                    def iife3_(d_1_dt__update_hphase_h0_):
                        return State_State(d_1_dt__update_hphase_h0_, (d_0_dt__update__tmp_h0_).origin, (d_0_dt__update__tmp_h0_).publicKey, (d_0_dt__update__tmp_h0_).verb, (d_0_dt__update__tmp_h0_).url, (d_0_dt__update__tmp_h0_).headers, (d_0_dt__update__tmp_h0_).generation, (d_0_dt__update__tmp_h0_).published, (d_0_dt__update__tmp_h0_).token, (d_0_dt__update__tmp_h0_).ctx)
                    return iife3_(_pat_let35_0)
                return iife2_(Phase_Exchanging(Upload_NoUpload(), Response_AwaitHead(False)))
            return iife1_(_pat_let34_0)
        return (iife0_(s), _dafny.SeqWithoutIsStrInference([Action_Send((s).verb, (s).url, (s).headers, False)]))

    @staticmethod
    def ForUpload(e):
        return ((((e).is_Chunk) or ((e).is_StreamFailed)) and (((e).stream).is_RequestBody)) or ((e).is_AeadSealResult)

    @staticmethod
    def AbortUpload(s, code):
        return (default__.WithUpload(s, Upload_UpDone()), _dafny.SeqWithoutIsStrInference([Action_Write(_dafny.SeqWithoutIsStrInference([]), BodyEnd_Aborted(code))]))

    @staticmethod
    def Step(s, e):
        pat_let_tv0_ = e
        if (e).is_CallerClose:
            return default__.End(s, False, Action_Close(Stream_ResponseBody()))
        elif True:
            source0_ = (s).phase
            if True:
                if source0_.is_Idle:
                    if (e).is_Start:
                        return default__.StepStart(s, e)
                    elif (e).is_DiscoverStart:
                        def iife0_(_pat_let36_0):
                            def iife1_(d_0_dt__update__tmp_h0_):
                                def iife2_(_pat_let37_0):
                                    def iife3_(d_1_dt__update_hphase_h0_):
                                        return State_State(d_1_dt__update_hphase_h0_, (d_0_dt__update__tmp_h0_).origin, (d_0_dt__update__tmp_h0_).publicKey, (d_0_dt__update__tmp_h0_).verb, (d_0_dt__update__tmp_h0_).url, (d_0_dt__update__tmp_h0_).headers, (d_0_dt__update__tmp_h0_).generation, (d_0_dt__update__tmp_h0_).published, (d_0_dt__update__tmp_h0_).token, (d_0_dt__update__tmp_h0_).ctx)
                                    return iife3_(_pat_let37_0)
                                return iife2_(Phase_DiscAwaitHead())
                            return iife1_(_pat_let36_0)
                        return (iife0_(s), _dafny.SeqWithoutIsStrInference([Action_Send(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "GET")), (EHBP.default__.OriginUrl((s).origin)) + (EHBP.default__.KeysPath), _dafny.SeqWithoutIsStrInference([]), False)]))
                    elif True:
                        return default__.Unexpected(s)
            if True:
                if source0_.is_AwaitSession:
                    d_2_hasBody_ = source0_.hasBody
                    if not((e).is_SessionBegun):
                        return default__.Unexpected(s)
                    elif True:
                        def iife4_(_pat_let38_0):
                            def iife5_(d_4_dt__update__tmp_h1_):
                                def iife6_(_pat_let39_0):
                                    def iife7_(d_5_dt__update_hgeneration_h0_):
                                        return State_State((d_4_dt__update__tmp_h1_).phase, (d_4_dt__update__tmp_h1_).origin, (d_4_dt__update__tmp_h1_).publicKey, (d_4_dt__update__tmp_h1_).verb, (d_4_dt__update__tmp_h1_).url, (d_4_dt__update__tmp_h1_).headers, d_5_dt__update_hgeneration_h0_, (d_4_dt__update__tmp_h1_).published, (d_4_dt__update__tmp_h1_).token, (d_4_dt__update__tmp_h1_).ctx)
                                    return iife7_(_pat_let39_0)
                                return iife6_((pat_let_tv0_).generation)
                            return iife5_(_pat_let38_0)
                        d_3_begun_ = iife4_(s)
                        if d_2_hasBody_:
                            def iife8_(_pat_let40_0):
                                def iife9_(d_6_dt__update__tmp_h2_):
                                    def iife10_(_pat_let41_0):
                                        def iife11_(d_7_dt__update_hphase_h1_):
                                            return State_State(d_7_dt__update_hphase_h1_, (d_6_dt__update__tmp_h2_).origin, (d_6_dt__update__tmp_h2_).publicKey, (d_6_dt__update__tmp_h2_).verb, (d_6_dt__update__tmp_h2_).url, (d_6_dt__update__tmp_h2_).headers, (d_6_dt__update__tmp_h2_).generation, (d_6_dt__update__tmp_h2_).published, (d_6_dt__update__tmp_h2_).token, (d_6_dt__update__tmp_h2_).ctx)
                                        return iife11_(_pat_let41_0)
                                    return iife10_(Phase_Peeking(0))
                                return iife9_(_pat_let40_0)
                            return (iife8_(d_3_begun_), _dafny.SeqWithoutIsStrInference([Action_Read(Stream_RequestBody())]))
                        elif True:
                            return default__.SendPlain(d_3_begun_)
            if True:
                if source0_.is_Peeking:
                    d_8_empty_ = source0_.empty
                    source1_ = e
                    if True:
                        if source1_.is_StreamFailed:
                            stream0 = source1_.stream
                            if stream0.is_RequestBody:
                                return default__.Abort(s, False, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "failed to read request body")))
                    if True:
                        if source1_.is_Chunk:
                            stream1 = source1_.stream
                            if stream1.is_RequestBody:
                                d_9_data_ = source1_.data
                                d_10_eof_ = source1_.eof
                                if (len(d_9_data_)) > (default__.MaxReadBytes):
                                    return default__.Abort(s, False, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "request body chunk too large")))
                                elif (len(d_9_data_)) > (0):
                                    let_tmp_rhs0_ = default__.SenderStart((s).publicKey, Kit_Bytes.default__.Ascii(EHBP.default__.HpkeRequestInfo))
                                    d_11_h_ = let_tmp_rhs0_[0]
                                    d_12_a_ = let_tmp_rhs0_[1]
                                    def iife12_(_pat_let42_0):
                                        def iife13_(d_13_dt__update__tmp_h3_):
                                            def iife14_(_pat_let43_0):
                                                def iife15_(d_14_dt__update_hphase_h2_):
                                                    return State_State(d_14_dt__update_hphase_h2_, (d_13_dt__update__tmp_h3_).origin, (d_13_dt__update__tmp_h3_).publicKey, (d_13_dt__update__tmp_h3_).verb, (d_13_dt__update__tmp_h3_).url, (d_13_dt__update__tmp_h3_).headers, (d_13_dt__update__tmp_h3_).generation, (d_13_dt__update__tmp_h3_).published, (d_13_dt__update__tmp_h3_).token, (d_13_dt__update__tmp_h3_).ctx)
                                                return iife15_(_pat_let43_0)
                                            return iife14_(Phase_AwaitSetup(d_9_data_, d_10_eof_, d_11_h_))
                                        return iife13_(_pat_let42_0)
                                    return (iife12_(s), _dafny.SeqWithoutIsStrInference([d_12_a_]))
                                elif d_10_eof_:
                                    return default__.SendPlain(s)
                                elif ((d_8_empty_) + (1)) == (EHBP.default__.MaxEmptyReads):
                                    return default__.Abort(s, False, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "request body made no progress")))
                                elif True:
                                    def iife16_(_pat_let44_0):
                                        def iife17_(d_15_dt__update__tmp_h4_):
                                            def iife18_(_pat_let45_0):
                                                def iife19_(d_16_dt__update_hphase_h3_):
                                                    return State_State(d_16_dt__update_hphase_h3_, (d_15_dt__update__tmp_h4_).origin, (d_15_dt__update__tmp_h4_).publicKey, (d_15_dt__update__tmp_h4_).verb, (d_15_dt__update__tmp_h4_).url, (d_15_dt__update__tmp_h4_).headers, (d_15_dt__update__tmp_h4_).generation, (d_15_dt__update__tmp_h4_).published, (d_15_dt__update__tmp_h4_).token, (d_15_dt__update__tmp_h4_).ctx)
                                                return iife19_(_pat_let45_0)
                                            return iife18_(Phase_Peeking((d_8_empty_) + (1)))
                                        return iife17_(_pat_let44_0)
                                    return (iife16_(s), _dafny.SeqWithoutIsStrInference([Action_Read(Stream_RequestBody())]))
                    if True:
                        return default__.Unexpected(s)
            if True:
                if source0_.is_AwaitSetup:
                    d_17_first_ = source0_.first
                    d_18_firstEof_ = source0_.firstEof
                    d_19_h_ = source0_.hpke
                    source2_ = default__.HpkeStep(d_19_h_, e)
                    if True:
                        if source2_.is_HFailed:
                            d_20_code_ = source2_.code
                            d_21_message_ = source2_.message
                            return default__.Abort(s, False, d_20_code_, d_21_message_)
                    if True:
                        if source2_.is_HContinue:
                            d_22_next_ = source2_.h
                            d_23_a_ = source2_.action
                            def iife20_(_pat_let46_0):
                                def iife21_(d_24_dt__update__tmp_h5_):
                                    def iife22_(_pat_let47_0):
                                        def iife23_(d_25_dt__update_hphase_h4_):
                                            return State_State(d_25_dt__update_hphase_h4_, (d_24_dt__update__tmp_h5_).origin, (d_24_dt__update__tmp_h5_).publicKey, (d_24_dt__update__tmp_h5_).verb, (d_24_dt__update__tmp_h5_).url, (d_24_dt__update__tmp_h5_).headers, (d_24_dt__update__tmp_h5_).generation, (d_24_dt__update__tmp_h5_).published, (d_24_dt__update__tmp_h5_).token, (d_24_dt__update__tmp_h5_).ctx)
                                        return iife23_(_pat_let47_0)
                                    return iife22_(Phase_AwaitSetup(d_17_first_, d_18_firstEof_, d_22_next_))
                                return iife21_(_pat_let46_0)
                            return (iife20_(s), _dafny.SeqWithoutIsStrInference([d_23_a_]))
                    if True:
                        d_26_ctx_ = source2_.ctx
                        d_27_enc_ = source2_.enc
                        d_28_job_ = default__.ExportJob(d_26_ctx_, Kit_Bytes.default__.Ascii(EHBP.default__.ExportLabel), EHBP.default__.ExportLength)
                        def iife24_(_pat_let48_0):
                            def iife25_(d_29_dt__update__tmp_h6_):
                                def iife26_(_pat_let49_0):
                                    def iife27_(d_30_dt__update_hctx_h0_):
                                        def iife28_(_pat_let50_0):
                                            def iife29_(d_31_dt__update_hphase_h5_):
                                                return State_State(d_31_dt__update_hphase_h5_, (d_29_dt__update__tmp_h6_).origin, (d_29_dt__update__tmp_h6_).publicKey, (d_29_dt__update__tmp_h6_).verb, (d_29_dt__update__tmp_h6_).url, (d_29_dt__update__tmp_h6_).headers, (d_29_dt__update__tmp_h6_).generation, (d_29_dt__update__tmp_h6_).published, (d_29_dt__update__tmp_h6_).token, d_30_dt__update_hctx_h0_)
                                            return iife29_(_pat_let50_0)
                                        return iife28_(Phase_AwaitExport(d_17_first_, d_18_firstEof_, d_27_enc_, d_28_job_))
                                    return iife27_(_pat_let49_0)
                                return iife26_(d_26_ctx_)
                            return iife25_(_pat_let48_0)
                        return (iife24_(s), _dafny.SeqWithoutIsStrInference([default__.JobAction(d_28_job_)]))
            if True:
                if source0_.is_AwaitExport:
                    d_32_first_ = source0_.first
                    d_33_firstEof_ = source0_.firstEof
                    d_34_enc_ = source0_.enc
                    d_35_job_ = source0_.job
                    if not((e).is_HmacResult):
                        return default__.Unexpected(s)
                    elif True:
                        source3_ = Kit_Hkdf.default__.JobStep(d_35_job_, (e).mac)
                        if True:
                            if source3_.is_JobFailed:
                                d_36_message_ = source3_.message
                                return default__.Abort(s, False, EHBP.Code_HpkeSetupFailed(), d_36_message_)
                        if True:
                            if source3_.is_Pending:
                                d_37_next_ = source3_.job
                                def iife30_(_pat_let51_0):
                                    def iife31_(d_38_dt__update__tmp_h7_):
                                        def iife32_(_pat_let52_0):
                                            def iife33_(d_39_dt__update_hphase_h6_):
                                                return State_State(d_39_dt__update_hphase_h6_, (d_38_dt__update__tmp_h7_).origin, (d_38_dt__update__tmp_h7_).publicKey, (d_38_dt__update__tmp_h7_).verb, (d_38_dt__update__tmp_h7_).url, (d_38_dt__update__tmp_h7_).headers, (d_38_dt__update__tmp_h7_).generation, (d_38_dt__update__tmp_h7_).published, (d_38_dt__update__tmp_h7_).token, (d_38_dt__update__tmp_h7_).ctx)
                                            return iife33_(_pat_let52_0)
                                        return iife32_(Phase_AwaitExport(d_32_first_, d_33_firstEof_, d_34_enc_, d_37_next_))
                                    return iife31_(_pat_let51_0)
                                return (iife30_(s), _dafny.SeqWithoutIsStrInference([default__.JobAction(d_37_next_)]))
                        if True:
                            d_40_secret_ = source3_.data
                            if (len(d_34_enc_)) != (EHBP.default__.RequestEncLength):
                                return default__.Abort(s, False, EHBP.Code_HpkeSetupFailed(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "HPKE sender setup failed")))
                            elif (len(d_40_secret_)) != (EHBP.default__.ExportLength):
                                return default__.Abort(s, False, EHBP.Code_HpkeSetupFailed(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "HPKE export failed")))
                            elif True:
                                d_41_token_ = EHBP.Token_Token(d_40_secret_, d_34_enc_)
                                d_42_headers_ = ((s).headers) + (_dafny.SeqWithoutIsStrInference([(EHBP.default__.EncapsulatedKeyHeader, Kit_Hex.default__.EncodeHex(d_34_enc_))]))
                                def iife34_(_pat_let53_0):
                                    def iife35_(d_43_dt__update__tmp_h8_):
                                        def iife36_(_pat_let54_0):
                                            def iife37_(d_44_dt__update_htoken_h0_):
                                                def iife38_(_pat_let55_0):
                                                    def iife39_(d_45_dt__update_hpublished_h0_):
                                                        def iife40_(_pat_let56_0):
                                                            def iife41_(d_46_dt__update_hphase_h7_):
                                                                return State_State(d_46_dt__update_hphase_h7_, (d_43_dt__update__tmp_h8_).origin, (d_43_dt__update__tmp_h8_).publicKey, (d_43_dt__update__tmp_h8_).verb, (d_43_dt__update__tmp_h8_).url, (d_43_dt__update__tmp_h8_).headers, (d_43_dt__update__tmp_h8_).generation, d_45_dt__update_hpublished_h0_, d_44_dt__update_htoken_h0_, (d_43_dt__update__tmp_h8_).ctx)
                                                            return iife41_(_pat_let56_0)
                                                        return iife40_(Phase_Exchanging(Upload_Sealing(d_32_first_, 0, d_33_firstEof_), Response_AwaitHead(True)))
                                                    return iife39_(_pat_let55_0)
                                                return iife38_(True)
                                            return iife37_(_pat_let54_0)
                                        return iife36_(d_41_token_)
                                    return iife35_(_pat_let53_0)
                                return (iife34_(s), _dafny.SeqWithoutIsStrInference([Action_PublishToken((s).generation, d_40_secret_, d_34_enc_), Action_Send((s).verb, (s).url, d_42_headers_, True), default__.SealAction((s).ctx, default__.Piece(d_32_first_, 0, Kit_Bytes.default__.Min32(len(d_32_first_), EHBP.default__.RequestFrameBytes)))]))
            if True:
                if source0_.is_Exchanging:
                    d_47_up_ = source0_.upload
                    d_48_rs_ = source0_.response
                    if default__.ForUpload(e):
                        return default__.StepUpload(s, d_47_up_, e)
                    elif True:
                        return default__.StepResponse(s, d_48_rs_, e)
            if True:
                if source0_.is_DiscAwaitHead:
                    source4_ = e
                    if True:
                        if source4_.is_StreamFailed:
                            stream2 = source4_.stream
                            if stream2.is_ResponseBody:
                                return default__.Abort(s, False, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "failed to get server public key")))
                    if True:
                        if source4_.is_ResponseHead:
                            d_49_status_ = source4_.status
                            d_50_headers_ = source4_.headers
                            d_51_redirected_ = source4_.redirected
                            if ((d_49_status_) < (100)) or ((d_49_status_) > (599)):
                                return default__.Abort(s, True, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "failed to get server public key")))
                            elif True:
                                source5_ = EHBP.default__.ClassifyDiscovery(EHBP.Head_Head(d_49_status_, d_50_headers_, d_51_redirected_))
                                if True:
                                    if source5_.is_Failure:
                                        error0 = source5_.error
                                        d_52_code_ = error0.code
                                        d_53_message_ = error0.message
                                        return default__.Abort(s, True, d_52_code_, d_53_message_)
                                if True:
                                    def iife42_(_pat_let57_0):
                                        def iife43_(d_54_dt__update__tmp_h9_):
                                            def iife44_(_pat_let58_0):
                                                def iife45_(d_55_dt__update_hphase_h8_):
                                                    return State_State(d_55_dt__update_hphase_h8_, (d_54_dt__update__tmp_h9_).origin, (d_54_dt__update__tmp_h9_).publicKey, (d_54_dt__update__tmp_h9_).verb, (d_54_dt__update__tmp_h9_).url, (d_54_dt__update__tmp_h9_).headers, (d_54_dt__update__tmp_h9_).generation, (d_54_dt__update__tmp_h9_).published, (d_54_dt__update__tmp_h9_).token, (d_54_dt__update__tmp_h9_).ctx)
                                                return iife45_(_pat_let58_0)
                                            return iife44_(Phase_DiscReading(_dafny.SeqWithoutIsStrInference([])))
                                        return iife43_(_pat_let57_0)
                                    return (iife42_(s), _dafny.SeqWithoutIsStrInference([Action_Read(Stream_ResponseBody())]))
                    if True:
                        return default__.Unexpected(s)
            if True:
                if source0_.is_DiscReading:
                    d_56_data_ = source0_.data
                    source6_ = e
                    if True:
                        if source6_.is_StreamFailed:
                            stream3 = source6_.stream
                            if stream3.is_ResponseBody:
                                return default__.Abort(s, True, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "failed to read key configuration")))
                    if True:
                        if source6_.is_Chunk:
                            stream4 = source6_.stream
                            if stream4.is_ResponseBody:
                                d_57_chunk_ = source6_.data
                                d_58_eof_ = source6_.eof
                                d_59_grown_ = (d_56_data_) + (d_57_chunk_)
                                if ((len(d_59_grown_)) <= (EHBP.default__.MaxKeyConfigBytes)) and (not(d_58_eof_)):
                                    def iife46_(_pat_let59_0):
                                        def iife47_(d_60_dt__update__tmp_h10_):
                                            def iife48_(_pat_let60_0):
                                                def iife49_(d_61_dt__update_hphase_h9_):
                                                    return State_State(d_61_dt__update_hphase_h9_, (d_60_dt__update__tmp_h10_).origin, (d_60_dt__update__tmp_h10_).publicKey, (d_60_dt__update__tmp_h10_).verb, (d_60_dt__update__tmp_h10_).url, (d_60_dt__update__tmp_h10_).headers, (d_60_dt__update__tmp_h10_).generation, (d_60_dt__update__tmp_h10_).published, (d_60_dt__update__tmp_h10_).token, (d_60_dt__update__tmp_h10_).ctx)
                                                return iife49_(_pat_let60_0)
                                            return iife48_(Phase_DiscReading(d_59_grown_))
                                        return iife47_(_pat_let59_0)
                                    return (iife46_(s), _dafny.SeqWithoutIsStrInference([Action_Read(Stream_ResponseBody())]))
                                elif True:
                                    source7_ = EHBP.default__.ParseConfig(d_59_grown_)
                                    if True:
                                        if source7_.is_Success:
                                            d_62_pk_ = source7_.value
                                            return default__.End(s, True, Action_Discovered(d_62_pk_))
                                    if True:
                                        error1 = source7_.error
                                        d_63_code_ = error1.code
                                        d_64_message_ = error1.message
                                        return default__.Abort(s, True, d_63_code_, d_64_message_)
                    if True:
                        return default__.Unexpected(s)
            if True:
                return default__.Unexpected(s)

    @staticmethod
    def StepStart(s, e):
        pat_let_tv0_ = e
        pat_let_tv1_ = e
        pat_let_tv2_ = e
        pat_let_tv3_ = e
        d_0_target_ = EHBP.default__.MakeOrigin((e).scheme, (e).host, (Std_Wrappers.Option_Some((e).port) if (e).hasPort else Std_Wrappers.Option_None()), (e).hasUserinfo)
        source0_ = EHBP.default__.ValidateRequest((s).origin, d_0_target_, (e).headers)
        if True:
            if source0_.is_Failure:
                error0 = source0_.error
                d_1_code_ = error0.code
                d_2_message_ = error0.message
                return default__.Abort(s, False, d_1_code_, d_2_message_)
        if True:
            def iife0_(_pat_let61_0):
                def iife1_(d_3_dt__update__tmp_h0_):
                    def iife2_(_pat_let62_0):
                        def iife3_(d_4_dt__update_hheaders_h0_):
                            def iife4_(_pat_let63_0):
                                def iife5_(d_5_dt__update_hurl_h0_):
                                    def iife6_(_pat_let64_0):
                                        def iife7_(d_6_dt__update_hverb_h0_):
                                            def iife8_(_pat_let65_0):
                                                def iife9_(d_7_dt__update_hphase_h0_):
                                                    return State_State(d_7_dt__update_hphase_h0_, (d_3_dt__update__tmp_h0_).origin, (d_3_dt__update__tmp_h0_).publicKey, d_6_dt__update_hverb_h0_, d_5_dt__update_hurl_h0_, d_4_dt__update_hheaders_h0_, (d_3_dt__update__tmp_h0_).generation, (d_3_dt__update__tmp_h0_).published, (d_3_dt__update__tmp_h0_).token, (d_3_dt__update__tmp_h0_).ctx)
                                                return iife9_(_pat_let65_0)
                                            return iife8_(Phase_AwaitSession((pat_let_tv3_).hasBody))
                                        return iife7_(_pat_let64_0)
                                    return iife6_((pat_let_tv2_).verb)
                                return iife5_(_pat_let63_0)
                            return iife4_((pat_let_tv1_).url)
                        return iife3_(_pat_let62_0)
                    return iife2_(EHBP.default__.DropFraming((pat_let_tv0_).headers))
                return iife1_(_pat_let61_0)
            return (iife0_(s), _dafny.SeqWithoutIsStrInference([Action_BeginSession()]))

    @staticmethod
    def StepUpload(s, up, e):
        pat_let_tv0_ = s
        source0_ = up
        if True:
            if source0_.is_Sealing:
                d_0_plaintext_ = source0_.plaintext
                d_1_offset_ = source0_.offset
                d_2_eof_ = source0_.eof
                d_3_size_ = len(d_0_plaintext_)
                d_4_at_ = Kit_Bytes.default__.Min32(d_1_offset_, d_3_size_)
                d_5_n_ = Kit_Bytes.default__.Min32((d_3_size_) - (d_4_at_), EHBP.default__.RequestFrameBytes)
                if not((e).is_AeadSealResult):
                    return default__.AbortUpload(s, EHBP.Code_Transport())
                elif (len((e).ciphertext)) != ((d_5_n_) + (EHBP.default__.AeadTagLength)):
                    return default__.AbortUpload(s, EHBP.Code_HpkeSetupFailed())
                elif (((s).ctx).seqNo) == (default__.MaxSeq):
                    return default__.AbortUpload(s, EHBP.Code_SequenceOverflow())
                elif True:
                    def iife0_(_pat_let66_0):
                        def iife1_(d_7_dt__update__tmp_h0_):
                            def iife2_(_pat_let67_0):
                                def iife3_(d_8_dt__update_hctx_h0_):
                                    return State_State((d_7_dt__update__tmp_h0_).phase, (d_7_dt__update__tmp_h0_).origin, (d_7_dt__update__tmp_h0_).publicKey, (d_7_dt__update__tmp_h0_).verb, (d_7_dt__update__tmp_h0_).url, (d_7_dt__update__tmp_h0_).headers, (d_7_dt__update__tmp_h0_).generation, (d_7_dt__update__tmp_h0_).published, (d_7_dt__update__tmp_h0_).token, d_8_dt__update_hctx_h0_)
                                return iife3_(_pat_let67_0)
                            return iife2_(default__.Bump((pat_let_tv0_).ctx))
                        return iife1_(_pat_let66_0)
                    d_6_bumped_ = iife0_(s)
                    d_9_next_ = (d_4_at_) + (d_5_n_)
                    if (d_9_next_) < (d_3_size_):
                        return (default__.WithUpload(d_6_bumped_, Upload_Sealing(d_0_plaintext_, d_9_next_, d_2_eof_)), (default__.FrameWrites((e).ciphertext, BodyEnd_More())) + (_dafny.SeqWithoutIsStrInference([default__.SealAction((d_6_bumped_).ctx, default__.Piece(d_0_plaintext_, d_9_next_, Kit_Bytes.default__.Min32((d_3_size_) - (d_9_next_), EHBP.default__.RequestFrameBytes)))])))
                    elif d_2_eof_:
                        return (default__.WithUpload(d_6_bumped_, Upload_UpDone()), default__.FrameWrites((e).ciphertext, BodyEnd_Last()))
                    elif True:
                        return (default__.WithUpload(d_6_bumped_, Upload_UpReading(0)), (default__.FrameWrites((e).ciphertext, BodyEnd_More())) + (_dafny.SeqWithoutIsStrInference([Action_Read(Stream_RequestBody())])))
        if True:
            if source0_.is_UpReading:
                d_10_empty_ = source0_.empty
                source1_ = e
                if True:
                    if source1_.is_StreamFailed:
                        stream0 = source1_.stream
                        if stream0.is_RequestBody:
                            return default__.AbortUpload(s, EHBP.Code_Transport())
                if True:
                    if source1_.is_Chunk:
                        stream1 = source1_.stream
                        if stream1.is_RequestBody:
                            d_11_data_ = source1_.data
                            d_12_eof_ = source1_.eof
                            if (len(d_11_data_)) > (default__.MaxReadBytes):
                                return default__.AbortUpload(s, EHBP.Code_Transport())
                            elif (len(d_11_data_)) > (0):
                                return (default__.WithUpload(s, Upload_Sealing(d_11_data_, 0, d_12_eof_)), _dafny.SeqWithoutIsStrInference([default__.SealAction((s).ctx, default__.Piece(d_11_data_, 0, Kit_Bytes.default__.Min32(len(d_11_data_), EHBP.default__.RequestFrameBytes)))]))
                            elif d_12_eof_:
                                return (default__.WithUpload(s, Upload_UpDone()), _dafny.SeqWithoutIsStrInference([Action_Write(_dafny.SeqWithoutIsStrInference([]), BodyEnd_Last())]))
                            elif ((d_10_empty_) + (1)) == (EHBP.default__.MaxEmptyReads):
                                return default__.AbortUpload(s, EHBP.Code_Transport())
                            elif True:
                                return (default__.WithUpload(s, Upload_UpReading((d_10_empty_) + (1))), _dafny.SeqWithoutIsStrInference([Action_Read(Stream_RequestBody())]))
                if True:
                    return default__.AbortUpload(s, EHBP.Code_Transport())
        if True:
            return default__.AbortUpload(s, EHBP.Code_Transport())

    @staticmethod
    def StepResponse(s, rs, e):
        source0_ = rs
        if True:
            if source0_.is_AwaitHead:
                d_0_encrypted_ = source0_.encrypted
                source1_ = e
                if True:
                    if source1_.is_StreamFailed:
                        stream0 = source1_.stream
                        if stream0.is_ResponseBody:
                            return default__.Abort(s, False, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "failed to make request")))
                if True:
                    if source1_.is_ResponseHead:
                        d_1_status_ = source1_.status
                        d_2_headers_ = source1_.headers
                        d_3_redirected_ = source1_.redirected
                        if (not(d_3_redirected_)) and (((d_1_status_) < (100)) or ((d_1_status_) > (599))):
                            return default__.Abort(s, True, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "transport reported an impossible status")))
                        elif True:
                            source2_ = EHBP.default__.Classify(d_0_encrypted_, EHBP.Head_Head(d_1_status_, d_2_headers_, d_3_redirected_))
                            if True:
                                if source2_.is_Passthrough:
                                    return default__.End(s, False, Action_Passthrough(d_1_status_, d_2_headers_, _dafny.SeqWithoutIsStrInference([])))
                            if True:
                                if source2_.is_Refuse:
                                    d_4_code_ = source2_.code
                                    d_5_message_ = source2_.message
                                    return default__.Abort(s, True, d_4_code_, d_5_message_)
                            if True:
                                if source2_.is_NeedProblemBody:
                                    return (default__.WithResponse(s, Response_ProblemReading(d_1_status_, d_2_headers_, _dafny.SeqWithoutIsStrInference([]))), _dafny.SeqWithoutIsStrInference([Action_Read(Stream_ResponseBody())]))
                            if True:
                                d_6_nonce_ = source2_.nonce
                                d_7_requireFrame_ = source2_.requireFrame
                                if not(EHBP.default__.ValidToken((s).token)):
                                    return default__.Abort(s, True, EHBP.Code_InvalidInput(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "token fields must be 32 bytes")))
                                elif True:
                                    let_tmp_rhs0_ = default__.RespKdfStart(((s).token).requestEnc, d_6_nonce_, ((s).token).exportedSecret)
                                    d_8_k_ = let_tmp_rhs0_[0]
                                    d_9_a_ = let_tmp_rhs0_[1]
                                    return (default__.WithResponse(s, Response_AwaitKeys(d_1_status_, d_2_headers_, d_7_requireFrame_, d_8_k_)), _dafny.SeqWithoutIsStrInference([d_9_a_]))
                if True:
                    return default__.Unexpected(s)
        if True:
            if source0_.is_ProblemReading:
                d_10_status_ = source0_.status
                d_11_headers_ = source0_.headers
                d_12_data_ = source0_.data
                source3_ = e
                if True:
                    if source3_.is_StreamFailed:
                        stream1 = source3_.stream
                        if stream1.is_ResponseBody:
                            return default__.Abort(s, True, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "failed to read problem response")))
                if True:
                    if source3_.is_Chunk:
                        stream2 = source3_.stream
                        if stream2.is_ResponseBody:
                            d_13_chunk_ = source3_.data
                            d_14_eof_ = source3_.eof
                            d_15_grown_ = (d_12_data_) + (d_13_chunk_)
                            if ((len(d_15_grown_)) <= ((EHBP.default__.MaxProblemBytes) + (1))) and (not(d_14_eof_)):
                                return (default__.WithResponse(s, Response_ProblemReading(d_10_status_, d_11_headers_, d_15_grown_)), _dafny.SeqWithoutIsStrInference([Action_Read(Stream_ResponseBody())]))
                            elif True:
                                d_16_oversized_ = (len(d_15_grown_)) > (EHBP.default__.MaxProblemBytes)
                                let_tmp_rhs1_ = ((False, Std_Wrappers.Option_None(), Std_Wrappers.Option_None()) if d_16_oversized_ else default__.ParseProblem(d_15_grown_))
                                d_17_isObject_ = let_tmp_rhs1_[0]
                                d_18_typeValue_ = let_tmp_rhs1_[1]
                                d_19_title_ = let_tmp_rhs1_[2]
                                d_20_d_ = EHBP.default__.ClassifyProblem(d_16_oversized_, d_17_isObject_, d_18_typeValue_, d_19_title_)
                                if (d_20_d_).is_Refuse:
                                    return default__.Abort(s, True, (d_20_d_).code, (d_20_d_).message)
                                elif True:
                                    return default__.End(s, False, Action_Passthrough(d_10_status_, d_11_headers_, d_15_grown_))
                if True:
                    return default__.Unexpected(s)
        if True:
            if source0_.is_AwaitKeys:
                d_21_status_ = source0_.status
                d_22_headers_ = source0_.headers
                d_23_requireFrame_ = source0_.requireFrame
                d_24_kdf_ = source0_.kdf
                if not((e).is_HmacResult):
                    return default__.Abort(s, True, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "unexpected event")))
                elif True:
                    source4_ = default__.RespKdfStep(d_24_kdf_, (e).mac)
                    if True:
                        if source4_.is_KFailed:
                            d_25_message_ = source4_.message
                            return default__.Abort(s, True, EHBP.Code_HpkeSetupFailed(), d_25_message_)
                    if True:
                        if source4_.is_KContinue:
                            d_26_next_ = source4_.k
                            d_27_a_ = source4_.action
                            return (default__.WithResponse(s, Response_AwaitKeys(d_21_status_, d_22_headers_, d_23_requireFrame_, d_26_next_)), _dafny.SeqWithoutIsStrInference([d_27_a_]))
                    if True:
                        d_28_ctx_ = source4_.ctx
                        return (default__.WithResponse(s, Response_Body(d_28_ctx_, Dec_Dec(_dafny.SeqWithoutIsStrInference([]), 0, False, d_23_requireFrame_), False)), _dafny.SeqWithoutIsStrInference([Action_Done(d_21_status_, EHBP.default__.DropFraming(d_22_headers_))]))
        if True:
            if source0_.is_Body:
                d_29_keys_ = source0_.keys
                d_30_dec_ = source0_.dec
                d_31_done_ = source0_.done
                if not((e).is_CallerRead):
                    return default__.Unexpected(s)
                elif d_31_done_:
                    return default__.End(s, False, Action_Finished())
                elif True:
                    return (default__.WithResponse(s, Response_BodyReading(d_29_keys_, d_30_dec_)), _dafny.SeqWithoutIsStrInference([Action_Read(Stream_ResponseBody())]))
        if True:
            if source0_.is_BodyReading:
                d_32_keys_ = source0_.keys
                d_33_dec_ = source0_.dec
                source5_ = e
                if True:
                    if source5_.is_StreamFailed:
                        stream3 = source5_.stream
                        if stream3.is_ResponseBody:
                            return default__.Abort(s, False, EHBP.Code_FramingTruncated(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "response body failed")))
                if True:
                    if source5_.is_Chunk:
                        stream4 = source5_.stream
                        if stream4.is_ResponseBody:
                            d_34_data_ = source5_.data
                            d_35_eof_ = source5_.eof
                            if (len(d_34_data_)) > (default__.MaxReadBytes):
                                return default__.Abort(s, False, EHBP.Code_Transport(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "response body chunk too large")))
                            elif True:
                                let_tmp_rhs2_ = default__.Push(d_33_dec_, d_34_data_)
                                d_36_frames_ = let_tmp_rhs2_[0]
                                d_37_next_ = let_tmp_rhs2_[1]
                                d_38_err_ = let_tmp_rhs2_[2]
                                if (d_38_err_).is_Some:
                                    return default__.Abort(s, False, (d_38_err_).value, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "invalid response framing")))
                                elif True:
                                    return default__.OpenNext(s, d_32_keys_, d_37_next_, d_36_frames_, _dafny.SeqWithoutIsStrInference([]), d_35_eof_)
                if True:
                    return default__.Unexpected(s)
        if True:
            if source0_.is_Opening:
                d_39_keys_ = source0_.keys
                d_40_dec_ = source0_.dec
                d_41_frames_ = source0_.frames
                d_42_chunks_ = source0_.chunks
                d_43_eof_ = source0_.eof
                if (not((e).is_AeadOpenResult)) or ((len(d_41_frames_)) == (0)):
                    return default__.Unexpected(s)
                elif not((e).ok):
                    return default__.Abort(s, False, EHBP.Code_AeadDecryptFailed(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "frame failed to authenticate")))
                elif ((len((e).plaintext)) + (EHBP.default__.AeadTagLength)) != (len(((d_41_frames_)[0]).ciphertext)):
                    return default__.Abort(s, False, EHBP.Code_AeadDecryptFailed(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "AEAD returned the wrong length")))
                elif True:
                    return default__.OpenNext(s, d_39_keys_, d_40_dec_, _dafny.SeqWithoutIsStrInference((d_41_frames_)[1::]), ((d_42_chunks_) + (_dafny.SeqWithoutIsStrInference([(e).plaintext])) if (len((e).plaintext)) > (0) else d_42_chunks_), d_43_eof_)
        if True:
            return default__.Unexpected(s)

    @staticmethod
    def Emits(chunks):
        return _dafny.SeqWithoutIsStrInference([Action_EmitPlaintext((chunks)[d_0_i_]) for d_0_i_ in range(len(chunks))])

    @staticmethod
    def OpenNext(s, keys, dec, frames, chunks, eof):
        if (len(frames)) > (0):
            if (len(((frames)[0]).ciphertext)) < (EHBP.default__.AeadTagLength):
                return default__.Abort(s, False, EHBP.Code_AeadDecryptFailed(), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "frame shorter than the AEAD tag")))
            elif True:
                return (default__.WithResponse(s, Response_Opening(keys, dec, frames, chunks, eof)), _dafny.SeqWithoutIsStrInference([Action_AeadOpen((keys).key, EHBP.default__.ComputeNonce((keys).baseNonce, ((frames)[0]).seqNo), ((frames)[0]).ciphertext)]))
        elif eof:
            source0_ = default__.Finish(dec)
            if True:
                if source0_.is_Some:
                    d_0_code_ = source0_.value
                    return default__.Abort(s, False, d_0_code_, _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "truncated response frame")))
            if True:
                if (len(chunks)) > (0):
                    return (default__.WithResponse(s, Response_Body(keys, dec, True)), default__.Emits(chunks))
                elif True:
                    return default__.End(s, False, Action_Finished())
        elif (len(chunks)) > (0):
            return (default__.WithResponse(s, Response_Body(keys, dec, False)), default__.Emits(chunks))
        elif True:
            return (default__.WithResponse(s, Response_BodyReading(keys, dec)), _dafny.SeqWithoutIsStrInference([Action_Read(Stream_ResponseBody())]))

    @staticmethod
    def FromHex(s):
        source0_ = Kit_Hex.default__.DecodeHex(s)
        if True:
            if source0_.is_Some:
                d_0_b_ = source0_.value
                return d_0_b_
        if True:
            return _dafny.SeqWithoutIsStrInference([])

    @staticmethod
    def SelfCheckJudge(results):
        if (len(results)) != (len(default__.SelfCheckActions)):
            return _dafny.SeqWithoutIsStrInference([_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "self-check: wrong number of results"))])
        elif True:
            return (((((((((_dafny.SeqWithoutIsStrInference([_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "HmacSha256: RFC 4231 test case 1"))]) if ((results)[0]) != (Event_HmacResult(default__.HmacTag)) else _dafny.SeqWithoutIsStrInference([]))) + ((_dafny.SeqWithoutIsStrInference([_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "X25519: RFC 7748 base point"))]) if ((results)[1]) != (Event_X25519Result(default__.AlicePk)) else _dafny.SeqWithoutIsStrInference([])))) + ((_dafny.SeqWithoutIsStrInference([_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "X25519: RFC 7748 shared secret"))]) if ((results)[2]) != (Event_X25519Result(default__.AliceBobShared)) else _dafny.SeqWithoutIsStrInference([])))) + ((_dafny.SeqWithoutIsStrInference([_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "AeadSeal: known answer"))]) if ((results)[3]) != (Event_AeadSealResult(default__.GcmCt)) else _dafny.SeqWithoutIsStrInference([])))) + ((_dafny.SeqWithoutIsStrInference([_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "AeadOpen: known answer"))]) if ((results)[4]) != (Event_AeadOpenResult(True, Kit_Bytes.default__.Ascii(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "ehbp"))))) else _dafny.SeqWithoutIsStrInference([])))) + ((_dafny.SeqWithoutIsStrInference([_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "AeadOpen: accepted a tampered tag"))]) if (not(((results)[5]).is_AeadOpenResult)) or (((results)[5]).ok) else _dafny.SeqWithoutIsStrInference([])))) + ((_dafny.SeqWithoutIsStrInference([_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "AeadOpen: accepted a frame shorter than the tag"))]) if (not(((results)[6]).is_AeadOpenResult)) or (((results)[6]).ok) else _dafny.SeqWithoutIsStrInference([])))) + ((_dafny.SeqWithoutIsStrInference([_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "RandomBytes: length"))]) if (((not(((results)[7]).is_RandomResult)) or (not(((results)[8]).is_RandomResult))) or ((len(((results)[7]).data)) != (32))) or ((len(((results)[8]).data)) != (32)) else _dafny.SeqWithoutIsStrInference([])))) + ((_dafny.SeqWithoutIsStrInference([_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "RandomBytes: repeated output"))]) if ((results)[7]) == ((results)[8]) else _dafny.SeqWithoutIsStrInference([])))

    @_dafny.classproperty
    def HpkeVersion(instance):
        return Kit_Bytes.default__.Ascii(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "HPKE-v1")))
    @_dafny.classproperty
    def BasePoint(instance):
        return (_dafny.SeqWithoutIsStrInference([9])) + (Std_Collections_Seq.default__.Repeat(0, 31))
    @_dafny.classproperty
    def KemSuiteId(instance):
        return (Kit_Bytes.default__.Ascii(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "KEM")))) + (Kit_Bytes.default__.BE16(EHBP.default__.KemX25519))
    @_dafny.classproperty
    def HpkeSuiteId(instance):
        return (((Kit_Bytes.default__.Ascii(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "HPKE")))) + (Kit_Bytes.default__.BE16(EHBP.default__.KemX25519))) + (Kit_Bytes.default__.BE16(EHBP.default__.KdfHkdfSha256))) + (Kit_Bytes.default__.BE16(EHBP.default__.AeadAes256Gcm))
    @_dafny.classproperty
    def MaxSeq(instance):
        return 18446744073709551615
    @_dafny.classproperty
    def NewSession(instance):
        return SessionStore_SessionStore(0, Std_Wrappers.Option_None())
    @_dafny.classproperty
    def NoCtx(instance):
        return Ctx_Ctx(Std_Collections_Seq.default__.Repeat(0, 32), Std_Collections_Seq.default__.Repeat(0, 12), _dafny.SeqWithoutIsStrInference([]), 0)
    @_dafny.classproperty
    def MaxReadBytes(instance):
        return 4294967295
    @_dafny.classproperty
    def NoOrigin(instance):
        return EHBP.Origin_Origin(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "https")), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), 443)
    @_dafny.classproperty
    def GcmCt(instance):
        return default__.FromHex(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "226ab46b72d4be2b87fabbe9dbe0bfc2adbce017")))
    @_dafny.classproperty
    def AliceSk(instance):
        return default__.FromHex(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")))
    @_dafny.classproperty
    def AlicePk(instance):
        return default__.FromHex(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")))
    @_dafny.classproperty
    def BobPk(instance):
        return default__.FromHex(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")))
    @_dafny.classproperty
    def AliceBobShared(instance):
        return default__.FromHex(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")))
    @_dafny.classproperty
    def HmacTag(instance):
        return default__.FromHex(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")))
    @_dafny.classproperty
    def HmacKey(instance):
        return Std_Collections_Seq.default__.Repeat(11, 20)
    @_dafny.classproperty
    def GcmKey(instance):
        return Kit_Bytes.default__.Iota(32)
    @_dafny.classproperty
    def GcmNonce(instance):
        return Kit_Bytes.default__.Iota(12)
    @_dafny.classproperty
    def SelfCheckActions(instance):
        return _dafny.SeqWithoutIsStrInference([Action_HmacSha256(default__.HmacKey, Kit_Bytes.default__.Ascii(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "Hi There")))), Action_X25519(default__.AliceSk, default__.BasePoint), Action_X25519(default__.AliceSk, default__.BobPk), Action_AeadSeal(default__.GcmKey, default__.GcmNonce, Kit_Bytes.default__.Ascii(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "ehbp")))), Action_AeadOpen(default__.GcmKey, default__.GcmNonce, default__.GcmCt), Action_AeadOpen(default__.GcmKey, default__.GcmNonce, (_dafny.SeqWithoutIsStrInference((default__.GcmCt)[:(len(default__.GcmCt)) - (1):])) + (_dafny.SeqWithoutIsStrInference([((default__.GcmCt)[(len(default__.GcmCt)) - (1)]) ^ (1)]))), Action_AeadOpen(default__.GcmKey, default__.GcmNonce, _dafny.SeqWithoutIsStrInference((default__.GcmCt)[:8:])), Action_RandomBytes(32), Action_RandomBytes(32)])

class Stream:
    @_dafny.classproperty
    def AllSingletonConstructors(cls):
        return [Stream_RequestBody(), Stream_ResponseBody()]
    @classmethod
    def default(cls, ):
        return lambda: Stream_RequestBody()
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_RequestBody(self) -> bool:
        return isinstance(self, Stream_RequestBody)
    @property
    def is_ResponseBody(self) -> bool:
        return isinstance(self, Stream_ResponseBody)

class Stream_RequestBody(Stream, NamedTuple('RequestBody', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Stream.RequestBody'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Stream_RequestBody)
    def __hash__(self) -> int:
        return super().__hash__()

class Stream_ResponseBody(Stream, NamedTuple('ResponseBody', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Stream.ResponseBody'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Stream_ResponseBody)
    def __hash__(self) -> int:
        return super().__hash__()


class BodyEnd:
    @classmethod
    def default(cls, ):
        return lambda: BodyEnd_More()
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_More(self) -> bool:
        return isinstance(self, BodyEnd_More)
    @property
    def is_Last(self) -> bool:
        return isinstance(self, BodyEnd_Last)
    @property
    def is_Aborted(self) -> bool:
        return isinstance(self, BodyEnd_Aborted)

class BodyEnd_More(BodyEnd, NamedTuple('More', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.BodyEnd.More'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, BodyEnd_More)
    def __hash__(self) -> int:
        return super().__hash__()

class BodyEnd_Last(BodyEnd, NamedTuple('Last', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.BodyEnd.Last'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, BodyEnd_Last)
    def __hash__(self) -> int:
        return super().__hash__()

class BodyEnd_Aborted(BodyEnd, NamedTuple('Aborted', [('code', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.BodyEnd.Aborted({_dafny.string_of(self.code)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, BodyEnd_Aborted) and self.code == __o.code
    def __hash__(self) -> int:
        return super().__hash__()


class Event:
    @classmethod
    def default(cls, ):
        return lambda: Event_Start(_dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), int(0), False, False, _dafny.Seq({}), False)
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_Start(self) -> bool:
        return isinstance(self, Event_Start)
    @property
    def is_DiscoverStart(self) -> bool:
        return isinstance(self, Event_DiscoverStart)
    @property
    def is_SessionBegun(self) -> bool:
        return isinstance(self, Event_SessionBegun)
    @property
    def is_RandomResult(self) -> bool:
        return isinstance(self, Event_RandomResult)
    @property
    def is_X25519Result(self) -> bool:
        return isinstance(self, Event_X25519Result)
    @property
    def is_HmacResult(self) -> bool:
        return isinstance(self, Event_HmacResult)
    @property
    def is_AeadSealResult(self) -> bool:
        return isinstance(self, Event_AeadSealResult)
    @property
    def is_AeadOpenResult(self) -> bool:
        return isinstance(self, Event_AeadOpenResult)
    @property
    def is_ResponseHead(self) -> bool:
        return isinstance(self, Event_ResponseHead)
    @property
    def is_Chunk(self) -> bool:
        return isinstance(self, Event_Chunk)
    @property
    def is_StreamFailed(self) -> bool:
        return isinstance(self, Event_StreamFailed)
    @property
    def is_CallerRead(self) -> bool:
        return isinstance(self, Event_CallerRead)
    @property
    def is_CallerClose(self) -> bool:
        return isinstance(self, Event_CallerClose)

class Event_Start(Event, NamedTuple('Start', [('verb', Any), ('url', Any), ('scheme', Any), ('host', Any), ('port', Any), ('hasPort', Any), ('hasUserinfo', Any), ('headers', Any), ('hasBody', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Event.Start({self.verb.VerbatimString(True)}, {self.url.VerbatimString(True)}, {self.scheme.VerbatimString(True)}, {self.host.VerbatimString(True)}, {_dafny.string_of(self.port)}, {_dafny.string_of(self.hasPort)}, {_dafny.string_of(self.hasUserinfo)}, {_dafny.string_of(self.headers)}, {_dafny.string_of(self.hasBody)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_Start) and self.verb == __o.verb and self.url == __o.url and self.scheme == __o.scheme and self.host == __o.host and self.port == __o.port and self.hasPort == __o.hasPort and self.hasUserinfo == __o.hasUserinfo and self.headers == __o.headers and self.hasBody == __o.hasBody
    def __hash__(self) -> int:
        return super().__hash__()

class Event_DiscoverStart(Event, NamedTuple('DiscoverStart', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Event.DiscoverStart'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_DiscoverStart)
    def __hash__(self) -> int:
        return super().__hash__()

class Event_SessionBegun(Event, NamedTuple('SessionBegun', [('generation', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Event.SessionBegun({_dafny.string_of(self.generation)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_SessionBegun) and self.generation == __o.generation
    def __hash__(self) -> int:
        return super().__hash__()

class Event_RandomResult(Event, NamedTuple('RandomResult', [('data', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.Event.RandomResult(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_RandomResult) and self.data == __o.data
    def __hash__(self) -> int:
        return super().__hash__()

class Event_X25519Result(Event, NamedTuple('X25519Result', [('point', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.Event.X25519Result(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_X25519Result) and self.point == __o.point
    def __hash__(self) -> int:
        return super().__hash__()

class Event_HmacResult(Event, NamedTuple('HmacResult', [('mac', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.Event.HmacResult(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_HmacResult) and self.mac == __o.mac
    def __hash__(self) -> int:
        return super().__hash__()

class Event_AeadSealResult(Event, NamedTuple('AeadSealResult', [('ciphertext', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Event.AeadSealResult({_dafny.string_of(self.ciphertext)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_AeadSealResult) and self.ciphertext == __o.ciphertext
    def __hash__(self) -> int:
        return super().__hash__()

class Event_AeadOpenResult(Event, NamedTuple('AeadOpenResult', [('ok', Any), ('plaintext', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Event.AeadOpenResult({_dafny.string_of(self.ok)}, {_dafny.string_of(self.plaintext)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_AeadOpenResult) and self.ok == __o.ok and self.plaintext == __o.plaintext
    def __hash__(self) -> int:
        return super().__hash__()

class Event_ResponseHead(Event, NamedTuple('ResponseHead', [('status', Any), ('headers', Any), ('redirected', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Event.ResponseHead({_dafny.string_of(self.status)}, {_dafny.string_of(self.headers)}, {_dafny.string_of(self.redirected)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_ResponseHead) and self.status == __o.status and self.headers == __o.headers and self.redirected == __o.redirected
    def __hash__(self) -> int:
        return super().__hash__()

class Event_Chunk(Event, NamedTuple('Chunk', [('stream', Any), ('data', Any), ('eof', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Event.Chunk({_dafny.string_of(self.stream)}, {_dafny.string_of(self.data)}, {_dafny.string_of(self.eof)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_Chunk) and self.stream == __o.stream and self.data == __o.data and self.eof == __o.eof
    def __hash__(self) -> int:
        return super().__hash__()

class Event_StreamFailed(Event, NamedTuple('StreamFailed', [('stream', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Event.StreamFailed({_dafny.string_of(self.stream)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_StreamFailed) and self.stream == __o.stream
    def __hash__(self) -> int:
        return super().__hash__()

class Event_CallerRead(Event, NamedTuple('CallerRead', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Event.CallerRead'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_CallerRead)
    def __hash__(self) -> int:
        return super().__hash__()

class Event_CallerClose(Event, NamedTuple('CallerClose', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Event.CallerClose'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Event_CallerClose)
    def __hash__(self) -> int:
        return super().__hash__()


class Action:
    @classmethod
    def default(cls, ):
        return lambda: Action_BeginSession()
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_BeginSession(self) -> bool:
        return isinstance(self, Action_BeginSession)
    @property
    def is_PublishToken(self) -> bool:
        return isinstance(self, Action_PublishToken)
    @property
    def is_ClearToken(self) -> bool:
        return isinstance(self, Action_ClearToken)
    @property
    def is_RandomBytes(self) -> bool:
        return isinstance(self, Action_RandomBytes)
    @property
    def is_X25519(self) -> bool:
        return isinstance(self, Action_X25519)
    @property
    def is_HmacSha256(self) -> bool:
        return isinstance(self, Action_HmacSha256)
    @property
    def is_AeadSeal(self) -> bool:
        return isinstance(self, Action_AeadSeal)
    @property
    def is_AeadOpen(self) -> bool:
        return isinstance(self, Action_AeadOpen)
    @property
    def is_Send(self) -> bool:
        return isinstance(self, Action_Send)
    @property
    def is_Write(self) -> bool:
        return isinstance(self, Action_Write)
    @property
    def is_Read(self) -> bool:
        return isinstance(self, Action_Read)
    @property
    def is_Close(self) -> bool:
        return isinstance(self, Action_Close)
    @property
    def is_EmitPlaintext(self) -> bool:
        return isinstance(self, Action_EmitPlaintext)
    @property
    def is_Passthrough(self) -> bool:
        return isinstance(self, Action_Passthrough)
    @property
    def is_Done(self) -> bool:
        return isinstance(self, Action_Done)
    @property
    def is_Finished(self) -> bool:
        return isinstance(self, Action_Finished)
    @property
    def is_Discovered(self) -> bool:
        return isinstance(self, Action_Discovered)
    @property
    def is_Fail(self) -> bool:
        return isinstance(self, Action_Fail)

class Action_BeginSession(Action, NamedTuple('BeginSession', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.BeginSession'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_BeginSession)
    def __hash__(self) -> int:
        return super().__hash__()

class Action_PublishToken(Action, NamedTuple('PublishToken', [('generation', Any), ('exportedSecret', Any), ('requestEnc', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.Action.PublishToken(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_PublishToken) and self.generation == __o.generation and self.exportedSecret == __o.exportedSecret and self.requestEnc == __o.requestEnc
    def __hash__(self) -> int:
        return super().__hash__()

class Action_ClearToken(Action, NamedTuple('ClearToken', [('generation', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.ClearToken({_dafny.string_of(self.generation)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_ClearToken) and self.generation == __o.generation
    def __hash__(self) -> int:
        return super().__hash__()

class Action_RandomBytes(Action, NamedTuple('RandomBytes', [('length', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.RandomBytes({_dafny.string_of(self.length)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_RandomBytes) and self.length == __o.length
    def __hash__(self) -> int:
        return super().__hash__()

class Action_X25519(Action, NamedTuple('X25519', [('scalar', Any), ('point', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.Action.X25519(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_X25519) and self.scalar == __o.scalar and self.point == __o.point
    def __hash__(self) -> int:
        return super().__hash__()

class Action_HmacSha256(Action, NamedTuple('HmacSha256', [('key', Any), ('data', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.Action.HmacSha256(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_HmacSha256) and self.key == __o.key and self.data == __o.data
    def __hash__(self) -> int:
        return super().__hash__()

class Action_AeadSeal(Action, NamedTuple('AeadSeal', [('key', Any), ('nonce', Any), ('plaintext', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.Action.AeadSeal(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_AeadSeal) and self.key == __o.key and self.nonce == __o.nonce and self.plaintext == __o.plaintext
    def __hash__(self) -> int:
        return super().__hash__()

class Action_AeadOpen(Action, NamedTuple('AeadOpen', [('key', Any), ('nonce', Any), ('ciphertext', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.Action.AeadOpen(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_AeadOpen) and self.key == __o.key and self.nonce == __o.nonce and self.ciphertext == __o.ciphertext
    def __hash__(self) -> int:
        return super().__hash__()

class Action_Send(Action, NamedTuple('Send', [('verb', Any), ('url', Any), ('headers', Any), ('hasBody', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.Send({self.verb.VerbatimString(True)}, {self.url.VerbatimString(True)}, {_dafny.string_of(self.headers)}, {_dafny.string_of(self.hasBody)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_Send) and self.verb == __o.verb and self.url == __o.url and self.headers == __o.headers and self.hasBody == __o.hasBody
    def __hash__(self) -> int:
        return super().__hash__()

class Action_Write(Action, NamedTuple('Write', [('data', Any), ('end', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.Write({_dafny.string_of(self.data)}, {_dafny.string_of(self.end)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_Write) and self.data == __o.data and self.end == __o.end
    def __hash__(self) -> int:
        return super().__hash__()

class Action_Read(Action, NamedTuple('Read', [('stream', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.Read({_dafny.string_of(self.stream)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_Read) and self.stream == __o.stream
    def __hash__(self) -> int:
        return super().__hash__()

class Action_Close(Action, NamedTuple('Close', [('stream', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.Close({_dafny.string_of(self.stream)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_Close) and self.stream == __o.stream
    def __hash__(self) -> int:
        return super().__hash__()

class Action_EmitPlaintext(Action, NamedTuple('EmitPlaintext', [('data', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.EmitPlaintext({_dafny.string_of(self.data)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_EmitPlaintext) and self.data == __o.data
    def __hash__(self) -> int:
        return super().__hash__()

class Action_Passthrough(Action, NamedTuple('Passthrough', [('status', Any), ('headers', Any), ('prefix', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.Passthrough({_dafny.string_of(self.status)}, {_dafny.string_of(self.headers)}, {_dafny.string_of(self.prefix)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_Passthrough) and self.status == __o.status and self.headers == __o.headers and self.prefix == __o.prefix
    def __hash__(self) -> int:
        return super().__hash__()

class Action_Done(Action, NamedTuple('Done', [('status', Any), ('headers', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.Done({_dafny.string_of(self.status)}, {_dafny.string_of(self.headers)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_Done) and self.status == __o.status and self.headers == __o.headers
    def __hash__(self) -> int:
        return super().__hash__()

class Action_Finished(Action, NamedTuple('Finished', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.Finished'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_Finished)
    def __hash__(self) -> int:
        return super().__hash__()

class Action_Discovered(Action, NamedTuple('Discovered', [('publicKey', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.Discovered({_dafny.string_of(self.publicKey)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_Discovered) and self.publicKey == __o.publicKey
    def __hash__(self) -> int:
        return super().__hash__()

class Action_Fail(Action, NamedTuple('Fail', [('code', Any), ('message', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Action.Fail({_dafny.string_of(self.code)}, {self.message.VerbatimString(True)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Action_Fail) and self.code == __o.code and self.message == __o.message
    def __hash__(self) -> int:
        return super().__hash__()


class Performed:
    @classmethod
    def default(cls, ):
        return lambda: Performed_Quiet()
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_Quiet(self) -> bool:
        return isinstance(self, Performed_Quiet)
    @property
    def is_Got(self) -> bool:
        return isinstance(self, Performed_Got)
    @property
    def is_Stop(self) -> bool:
        return isinstance(self, Performed_Stop)

class Performed_Quiet(Performed, NamedTuple('Quiet', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Performed.Quiet'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Performed_Quiet)
    def __hash__(self) -> int:
        return super().__hash__()

class Performed_Got(Performed, NamedTuple('Got', [('e', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Performed.Got({_dafny.string_of(self.e)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Performed_Got) and self.e == __o.e
    def __hash__(self) -> int:
        return super().__hash__()

class Performed_Stop(Performed, NamedTuple('Stop', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Performed.Stop'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Performed_Stop)
    def __hash__(self) -> int:
        return super().__hash__()


class Crypto:
    pass
    def X25519(self, scalar, point):
        pass

    def HmacSha256(self, key, data):
        pass

    def AeadSeal(self, key, nonce, plaintext):
        pass

    def AeadOpen(self, key, nonce, ciphertext):
        pass

    def RandomBytes(self, length):
        pass


class Http:
    pass
    def Send(self, verb, url, headers, hasBody):
        pass

    def Write(self, data, end):
        pass

    def Read(self, stream):
        pass

    def Close(self, stream):
        pass

    def EmitPlaintext(self, data):
        pass


class Session:
    pass
    def BeginSession(self):
        pass

    def PublishToken(self, generation, exportedSecret, requestEnc):
        pass

    def ClearToken(self, generation):
        pass


class Kind:
    @_dafny.classproperty
    def AllSingletonConstructors(cls):
        return [Kind_KCrypto(), Kind_KHttp(), Kind_KSession(), Kind_KTerminal()]
    @classmethod
    def default(cls, ):
        return lambda: Kind_KCrypto()
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_KCrypto(self) -> bool:
        return isinstance(self, Kind_KCrypto)
    @property
    def is_KHttp(self) -> bool:
        return isinstance(self, Kind_KHttp)
    @property
    def is_KSession(self) -> bool:
        return isinstance(self, Kind_KSession)
    @property
    def is_KTerminal(self) -> bool:
        return isinstance(self, Kind_KTerminal)

class Kind_KCrypto(Kind, NamedTuple('KCrypto', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Kind.KCrypto'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Kind_KCrypto)
    def __hash__(self) -> int:
        return super().__hash__()

class Kind_KHttp(Kind, NamedTuple('KHttp', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Kind.KHttp'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Kind_KHttp)
    def __hash__(self) -> int:
        return super().__hash__()

class Kind_KSession(Kind, NamedTuple('KSession', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Kind.KSession'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Kind_KSession)
    def __hash__(self) -> int:
        return super().__hash__()

class Kind_KTerminal(Kind, NamedTuple('KTerminal', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Kind.KTerminal'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Kind_KTerminal)
    def __hash__(self) -> int:
        return super().__hash__()


class Key:
    def  __init__(self):
        pass

    @staticmethod
    def default():
        return _dafny.SeqWithoutIsStrInference([0 for d_0_i_ in range(32)])
    def _Is(source__):
        d_1_b_: _dafny.Seq = source__
        return (len(d_1_b_)) == (EHBP.default__.KeyLength)

class NonceBase:
    def  __init__(self):
        pass

    @staticmethod
    def default():
        return _dafny.SeqWithoutIsStrInference([0 for d_2_i_ in range(12)])
    def _Is(source__):
        d_3_b_: _dafny.Seq = source__
        return (len(d_3_b_)) == (EHBP.default__.NonceLength)

class Ctx:
    @classmethod
    def default(cls, ):
        return lambda: Ctx_Ctx(Key.default(), NonceBase.default(), _dafny.Seq({}), int(0))
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_Ctx(self) -> bool:
        return isinstance(self, Ctx_Ctx)

class Ctx_Ctx(Ctx, NamedTuple('Ctx', [('key', Any), ('baseNonce', Any), ('exporterSecret', Any), ('seqNo', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.Ctx.Ctx(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Ctx_Ctx) and self.key == __o.key and self.baseNonce == __o.baseNonce and self.exporterSecret == __o.exporterSecret and self.seqNo == __o.seqNo
    def __hash__(self) -> int:
        return super().__hash__()


class Hpke:
    @classmethod
    def default(cls, ):
        return lambda: Hpke_HRandom(_dafny.Seq({}), _dafny.Seq({}))
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_HRandom(self) -> bool:
        return isinstance(self, Hpke_HRandom)
    @property
    def is_HEnc(self) -> bool:
        return isinstance(self, Hpke_HEnc)
    @property
    def is_HDh(self) -> bool:
        return isinstance(self, Hpke_HDh)
    @property
    def is_HSchedule(self) -> bool:
        return isinstance(self, Hpke_HSchedule)

class Hpke_HRandom(Hpke, NamedTuple('HRandom', [('pkR', Any), ('info', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Hpke.HRandom({_dafny.string_of(self.pkR)}, {_dafny.string_of(self.info)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Hpke_HRandom) and self.pkR == __o.pkR and self.info == __o.info
    def __hash__(self) -> int:
        return super().__hash__()

class Hpke_HEnc(Hpke, NamedTuple('HEnc', [('skE', Any), ('pkR', Any), ('info', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.Hpke.HEnc(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Hpke_HEnc) and self.skE == __o.skE and self.pkR == __o.pkR and self.info == __o.info
    def __hash__(self) -> int:
        return super().__hash__()

class Hpke_HDh(Hpke, NamedTuple('HDh', [('enc', Any), ('pkR', Any), ('info', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Hpke.HDh({_dafny.string_of(self.enc)}, {_dafny.string_of(self.pkR)}, {_dafny.string_of(self.info)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Hpke_HDh) and self.enc == __o.enc and self.pkR == __o.pkR and self.info == __o.info
    def __hash__(self) -> int:
        return super().__hash__()

class Hpke_HSchedule(Hpke, NamedTuple('HSchedule', [('stage', Any), ('job', Any), ('enc', Any), ('pkR', Any), ('info', Any), ('shared', Any), ('pskIdHash', Any), ('infoHash', Any), ('secret', Any), ('key', Any), ('baseNonce', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.Hpke.HSchedule(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Hpke_HSchedule) and self.stage == __o.stage and self.job == __o.job and self.enc == __o.enc and self.pkR == __o.pkR and self.info == __o.info and self.shared == __o.shared and self.pskIdHash == __o.pskIdHash and self.infoHash == __o.infoHash and self.secret == __o.secret and self.key == __o.key and self.baseNonce == __o.baseNonce
    def __hash__(self) -> int:
        return super().__hash__()


class HpkeOut:
    @classmethod
    def default(cls, ):
        return lambda: HpkeOut_HContinue(Hpke.default()(), Action.default()())
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_HContinue(self) -> bool:
        return isinstance(self, HpkeOut_HContinue)
    @property
    def is_HReady(self) -> bool:
        return isinstance(self, HpkeOut_HReady)
    @property
    def is_HFailed(self) -> bool:
        return isinstance(self, HpkeOut_HFailed)

class HpkeOut_HContinue(HpkeOut, NamedTuple('HContinue', [('h', Any), ('action', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.HpkeOut.HContinue({_dafny.string_of(self.h)}, {_dafny.string_of(self.action)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, HpkeOut_HContinue) and self.h == __o.h and self.action == __o.action
    def __hash__(self) -> int:
        return super().__hash__()

class HpkeOut_HReady(HpkeOut, NamedTuple('HReady', [('ctx', Any), ('enc', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.HpkeOut.HReady({_dafny.string_of(self.ctx)}, {_dafny.string_of(self.enc)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, HpkeOut_HReady) and self.ctx == __o.ctx and self.enc == __o.enc
    def __hash__(self) -> int:
        return super().__hash__()

class HpkeOut_HFailed(HpkeOut, NamedTuple('HFailed', [('code', Any), ('message', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.HpkeOut.HFailed({_dafny.string_of(self.code)}, {self.message.VerbatimString(True)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, HpkeOut_HFailed) and self.code == __o.code and self.message == __o.message
    def __hash__(self) -> int:
        return super().__hash__()


class RespKdf:
    @classmethod
    def default(cls, ):
        return lambda: RespKdf_RespKdf(int(0), Kit_Hkdf.Job.default()(), _dafny.Seq({}), _dafny.Seq({}))
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_RespKdf(self) -> bool:
        return isinstance(self, RespKdf_RespKdf)

class RespKdf_RespKdf(RespKdf, NamedTuple('RespKdf', [('stage', Any), ('job', Any), ('prk', Any), ('key', Any)])):
    def __dafnystr__(self) -> str:
        return 'EHBPEvents.RespKdf.RespKdf(<redacted>)'
    __repr__ = __dafnystr__
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, RespKdf_RespKdf) and self.stage == __o.stage and self.job == __o.job and self.prk == __o.prk and self.key == __o.key
    def __hash__(self) -> int:
        return super().__hash__()


class RespKdfOut:
    @classmethod
    def default(cls, ):
        return lambda: RespKdfOut_KContinue(RespKdf.default()(), Action.default()())
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_KContinue(self) -> bool:
        return isinstance(self, RespKdfOut_KContinue)
    @property
    def is_KReady(self) -> bool:
        return isinstance(self, RespKdfOut_KReady)
    @property
    def is_KFailed(self) -> bool:
        return isinstance(self, RespKdfOut_KFailed)

class RespKdfOut_KContinue(RespKdfOut, NamedTuple('KContinue', [('k', Any), ('action', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.RespKdfOut.KContinue({_dafny.string_of(self.k)}, {_dafny.string_of(self.action)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, RespKdfOut_KContinue) and self.k == __o.k and self.action == __o.action
    def __hash__(self) -> int:
        return super().__hash__()

class RespKdfOut_KReady(RespKdfOut, NamedTuple('KReady', [('ctx', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.RespKdfOut.KReady({_dafny.string_of(self.ctx)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, RespKdfOut_KReady) and self.ctx == __o.ctx
    def __hash__(self) -> int:
        return super().__hash__()

class RespKdfOut_KFailed(RespKdfOut, NamedTuple('KFailed', [('message', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.RespKdfOut.KFailed({self.message.VerbatimString(True)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, RespKdfOut_KFailed) and self.message == __o.message
    def __hash__(self) -> int:
        return super().__hash__()


class SessionStore:
    @classmethod
    def default(cls, ):
        return lambda: SessionStore_SessionStore(int(0), Std_Wrappers.Option.default()())
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_SessionStore(self) -> bool:
        return isinstance(self, SessionStore_SessionStore)

class SessionStore_SessionStore(SessionStore, NamedTuple('SessionStore', [('generation', Any), ('token', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.SessionStore.SessionStore({_dafny.string_of(self.generation)}, {_dafny.string_of(self.token)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, SessionStore_SessionStore) and self.generation == __o.generation and self.token == __o.token
    def __hash__(self) -> int:
        return super().__hash__()


class SessionAction:
    @classmethod
    def default(cls, ):
        return lambda: SessionAction_Begin()
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_Begin(self) -> bool:
        return isinstance(self, SessionAction_Begin)
    @property
    def is_Publish(self) -> bool:
        return isinstance(self, SessionAction_Publish)
    @property
    def is_Clear(self) -> bool:
        return isinstance(self, SessionAction_Clear)

class SessionAction_Begin(SessionAction, NamedTuple('Begin', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.SessionAction.Begin'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, SessionAction_Begin)
    def __hash__(self) -> int:
        return super().__hash__()

class SessionAction_Publish(SessionAction, NamedTuple('Publish', [('generation', Any), ('token', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.SessionAction.Publish({_dafny.string_of(self.generation)}, {_dafny.string_of(self.token)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, SessionAction_Publish) and self.generation == __o.generation and self.token == __o.token
    def __hash__(self) -> int:
        return super().__hash__()

class SessionAction_Clear(SessionAction, NamedTuple('Clear', [('generation', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.SessionAction.Clear({_dafny.string_of(self.generation)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, SessionAction_Clear) and self.generation == __o.generation
    def __hash__(self) -> int:
        return super().__hash__()


class Dec:
    @classmethod
    def default(cls, ):
        return lambda: Dec_Dec(_dafny.Seq({}), int(0), False, False)
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_Dec(self) -> bool:
        return isinstance(self, Dec_Dec)

class Dec_Dec(Dec, NamedTuple('Dec', [('pending', Any), ('next_', Any), ('framed', Any), ('requireFrame', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Dec.Dec({_dafny.string_of(self.pending)}, {_dafny.string_of(self.next_)}, {_dafny.string_of(self.framed)}, {_dafny.string_of(self.requireFrame)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Dec_Dec) and self.pending == __o.pending and self.next_ == __o.next_ and self.framed == __o.framed and self.requireFrame == __o.requireFrame
    def __hash__(self) -> int:
        return super().__hash__()


class Chunk:
    def  __init__(self):
        pass

    @staticmethod
    def default():
        return _dafny.SeqWithoutIsStrInference([])
    def _Is(source__):
        d_4_b_: _dafny.Seq = source__
        return (len(d_4_b_)) < (4294967296)

class Upload:
    @classmethod
    def default(cls, ):
        return lambda: Upload_NoUpload()
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_NoUpload(self) -> bool:
        return isinstance(self, Upload_NoUpload)
    @property
    def is_Sealing(self) -> bool:
        return isinstance(self, Upload_Sealing)
    @property
    def is_UpReading(self) -> bool:
        return isinstance(self, Upload_UpReading)
    @property
    def is_UpDone(self) -> bool:
        return isinstance(self, Upload_UpDone)

class Upload_NoUpload(Upload, NamedTuple('NoUpload', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Upload.NoUpload'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Upload_NoUpload)
    def __hash__(self) -> int:
        return super().__hash__()

class Upload_Sealing(Upload, NamedTuple('Sealing', [('plaintext', Any), ('offset', Any), ('eof', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Upload.Sealing({_dafny.string_of(self.plaintext)}, {_dafny.string_of(self.offset)}, {_dafny.string_of(self.eof)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Upload_Sealing) and self.plaintext == __o.plaintext and self.offset == __o.offset and self.eof == __o.eof
    def __hash__(self) -> int:
        return super().__hash__()

class Upload_UpReading(Upload, NamedTuple('UpReading', [('empty', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Upload.UpReading({_dafny.string_of(self.empty)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Upload_UpReading) and self.empty == __o.empty
    def __hash__(self) -> int:
        return super().__hash__()

class Upload_UpDone(Upload, NamedTuple('UpDone', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Upload.UpDone'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Upload_UpDone)
    def __hash__(self) -> int:
        return super().__hash__()


class Response:
    @classmethod
    def default(cls, ):
        return lambda: Response_AwaitHead(False)
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_AwaitHead(self) -> bool:
        return isinstance(self, Response_AwaitHead)
    @property
    def is_ProblemReading(self) -> bool:
        return isinstance(self, Response_ProblemReading)
    @property
    def is_AwaitKeys(self) -> bool:
        return isinstance(self, Response_AwaitKeys)
    @property
    def is_Body(self) -> bool:
        return isinstance(self, Response_Body)
    @property
    def is_BodyReading(self) -> bool:
        return isinstance(self, Response_BodyReading)
    @property
    def is_Opening(self) -> bool:
        return isinstance(self, Response_Opening)
    @property
    def is_RespEnded(self) -> bool:
        return isinstance(self, Response_RespEnded)

class Response_AwaitHead(Response, NamedTuple('AwaitHead', [('encrypted', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Response.AwaitHead({_dafny.string_of(self.encrypted)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Response_AwaitHead) and self.encrypted == __o.encrypted
    def __hash__(self) -> int:
        return super().__hash__()

class Response_ProblemReading(Response, NamedTuple('ProblemReading', [('status', Any), ('headers', Any), ('data', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Response.ProblemReading({_dafny.string_of(self.status)}, {_dafny.string_of(self.headers)}, {_dafny.string_of(self.data)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Response_ProblemReading) and self.status == __o.status and self.headers == __o.headers and self.data == __o.data
    def __hash__(self) -> int:
        return super().__hash__()

class Response_AwaitKeys(Response, NamedTuple('AwaitKeys', [('status', Any), ('headers', Any), ('requireFrame', Any), ('kdf', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Response.AwaitKeys({_dafny.string_of(self.status)}, {_dafny.string_of(self.headers)}, {_dafny.string_of(self.requireFrame)}, {_dafny.string_of(self.kdf)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Response_AwaitKeys) and self.status == __o.status and self.headers == __o.headers and self.requireFrame == __o.requireFrame and self.kdf == __o.kdf
    def __hash__(self) -> int:
        return super().__hash__()

class Response_Body(Response, NamedTuple('Body', [('keys', Any), ('dec', Any), ('done', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Response.Body({_dafny.string_of(self.keys)}, {_dafny.string_of(self.dec)}, {_dafny.string_of(self.done)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Response_Body) and self.keys == __o.keys and self.dec == __o.dec and self.done == __o.done
    def __hash__(self) -> int:
        return super().__hash__()

class Response_BodyReading(Response, NamedTuple('BodyReading', [('keys', Any), ('dec', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Response.BodyReading({_dafny.string_of(self.keys)}, {_dafny.string_of(self.dec)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Response_BodyReading) and self.keys == __o.keys and self.dec == __o.dec
    def __hash__(self) -> int:
        return super().__hash__()

class Response_Opening(Response, NamedTuple('Opening', [('keys', Any), ('dec', Any), ('frames', Any), ('chunks', Any), ('eof', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Response.Opening({_dafny.string_of(self.keys)}, {_dafny.string_of(self.dec)}, {_dafny.string_of(self.frames)}, {_dafny.string_of(self.chunks)}, {_dafny.string_of(self.eof)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Response_Opening) and self.keys == __o.keys and self.dec == __o.dec and self.frames == __o.frames and self.chunks == __o.chunks and self.eof == __o.eof
    def __hash__(self) -> int:
        return super().__hash__()

class Response_RespEnded(Response, NamedTuple('RespEnded', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Response.RespEnded'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Response_RespEnded)
    def __hash__(self) -> int:
        return super().__hash__()


class Phase:
    @classmethod
    def default(cls, ):
        return lambda: Phase_Idle()
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_Idle(self) -> bool:
        return isinstance(self, Phase_Idle)
    @property
    def is_AwaitSession(self) -> bool:
        return isinstance(self, Phase_AwaitSession)
    @property
    def is_Peeking(self) -> bool:
        return isinstance(self, Phase_Peeking)
    @property
    def is_AwaitSetup(self) -> bool:
        return isinstance(self, Phase_AwaitSetup)
    @property
    def is_AwaitExport(self) -> bool:
        return isinstance(self, Phase_AwaitExport)
    @property
    def is_Exchanging(self) -> bool:
        return isinstance(self, Phase_Exchanging)
    @property
    def is_DiscAwaitHead(self) -> bool:
        return isinstance(self, Phase_DiscAwaitHead)
    @property
    def is_DiscReading(self) -> bool:
        return isinstance(self, Phase_DiscReading)
    @property
    def is_Ended(self) -> bool:
        return isinstance(self, Phase_Ended)

class Phase_Idle(Phase, NamedTuple('Idle', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Phase.Idle'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Phase_Idle)
    def __hash__(self) -> int:
        return super().__hash__()

class Phase_AwaitSession(Phase, NamedTuple('AwaitSession', [('hasBody', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Phase.AwaitSession({_dafny.string_of(self.hasBody)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Phase_AwaitSession) and self.hasBody == __o.hasBody
    def __hash__(self) -> int:
        return super().__hash__()

class Phase_Peeking(Phase, NamedTuple('Peeking', [('empty', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Phase.Peeking({_dafny.string_of(self.empty)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Phase_Peeking) and self.empty == __o.empty
    def __hash__(self) -> int:
        return super().__hash__()

class Phase_AwaitSetup(Phase, NamedTuple('AwaitSetup', [('first', Any), ('firstEof', Any), ('hpke', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Phase.AwaitSetup({_dafny.string_of(self.first)}, {_dafny.string_of(self.firstEof)}, {_dafny.string_of(self.hpke)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Phase_AwaitSetup) and self.first == __o.first and self.firstEof == __o.firstEof and self.hpke == __o.hpke
    def __hash__(self) -> int:
        return super().__hash__()

class Phase_AwaitExport(Phase, NamedTuple('AwaitExport', [('first', Any), ('firstEof', Any), ('enc', Any), ('job', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Phase.AwaitExport({_dafny.string_of(self.first)}, {_dafny.string_of(self.firstEof)}, {_dafny.string_of(self.enc)}, {_dafny.string_of(self.job)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Phase_AwaitExport) and self.first == __o.first and self.firstEof == __o.firstEof and self.enc == __o.enc and self.job == __o.job
    def __hash__(self) -> int:
        return super().__hash__()

class Phase_Exchanging(Phase, NamedTuple('Exchanging', [('upload', Any), ('response', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Phase.Exchanging({_dafny.string_of(self.upload)}, {_dafny.string_of(self.response)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Phase_Exchanging) and self.upload == __o.upload and self.response == __o.response
    def __hash__(self) -> int:
        return super().__hash__()

class Phase_DiscAwaitHead(Phase, NamedTuple('DiscAwaitHead', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Phase.DiscAwaitHead'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Phase_DiscAwaitHead)
    def __hash__(self) -> int:
        return super().__hash__()

class Phase_DiscReading(Phase, NamedTuple('DiscReading', [('data', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Phase.DiscReading({_dafny.string_of(self.data)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Phase_DiscReading) and self.data == __o.data
    def __hash__(self) -> int:
        return super().__hash__()

class Phase_Ended(Phase, NamedTuple('Ended', [])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.Phase.Ended'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, Phase_Ended)
    def __hash__(self) -> int:
        return super().__hash__()


class State:
    @classmethod
    def default(cls, ):
        return lambda: State_State(Phase.default()(), EHBP.Origin.default()(), _dafny.Seq({}), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, "")), _dafny.Seq({}), int(0), False, EHBP.Token.default()(), Ctx.default()())
    def __ne__(self, __o: object) -> bool:
        return not self.__eq__(__o)
    @property
    def is_State(self) -> bool:
        return isinstance(self, State_State)

class State_State(State, NamedTuple('State', [('phase', Any), ('origin', Any), ('publicKey', Any), ('verb', Any), ('url', Any), ('headers', Any), ('generation', Any), ('published', Any), ('token', Any), ('ctx', Any)])):
    def __dafnystr__(self) -> str:
        return f'EHBPEvents.State.State({_dafny.string_of(self.phase)}, {_dafny.string_of(self.origin)}, {_dafny.string_of(self.publicKey)}, {self.verb.VerbatimString(True)}, {self.url.VerbatimString(True)}, {_dafny.string_of(self.headers)}, {_dafny.string_of(self.generation)}, {_dafny.string_of(self.published)}, {_dafny.string_of(self.token)}, {_dafny.string_of(self.ctx)})'
    def __eq__(self, __o: object) -> bool:
        return isinstance(__o, State_State) and self.phase == __o.phase and self.origin == __o.origin and self.publicKey == __o.publicKey and self.verb == __o.verb and self.url == __o.url and self.headers == __o.headers and self.generation == __o.generation and self.published == __o.published and self.token == __o.token and self.ctx == __o.ctx
    def __hash__(self) -> int:
        return super().__hash__()

