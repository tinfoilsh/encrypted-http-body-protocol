// Class __default
// Dafny class __default compiled into Java
package Kit.Hkdf;

@SuppressWarnings({"unchecked", "deprecation"})
public class __default {
  public __default() {
  }
  public static Job Extract(dafny.DafnySequence<? extends java.lang.Byte> salt, dafny.DafnySequence<? extends java.lang.Byte> ikm)
  {
    return Job.create_JExtract(salt, ikm);
  }
  public static Job Expand(dafny.DafnySequence<? extends java.lang.Byte> prk, dafny.DafnySequence<? extends java.lang.Byte> info, java.math.BigInteger length)
  {
    return Job.create_JExpand(prk, info, length, dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), (byte) 1);
  }
  public static dafny.Tuple2<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>> JobHmac(Job j) {
    Job _source0 = j;
    if (_source0.is_JExtract()) {
      dafny.DafnySequence<? extends java.lang.Byte> _0___mcc_h0 = ((Kit.Hkdf.Job_JExtract)_source0)._salt;
      dafny.DafnySequence<? extends java.lang.Byte> _1___mcc_h1 = ((Kit.Hkdf.Job_JExtract)_source0)._ikm;
      dafny.DafnySequence<? extends java.lang.Byte> _2_ikm = _1___mcc_h1;
      dafny.DafnySequence<? extends java.lang.Byte> _3_salt = _0___mcc_h0;
      return dafny.Tuple2.<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>>create(_3_salt, _2_ikm);
    } else {
      dafny.DafnySequence<? extends java.lang.Byte> _4___mcc_h2 = ((Kit.Hkdf.Job_JExpand)_source0)._prk;
      dafny.DafnySequence<? extends java.lang.Byte> _5___mcc_h3 = ((Kit.Hkdf.Job_JExpand)_source0)._info;
      java.math.BigInteger _6___mcc_h4 = ((Kit.Hkdf.Job_JExpand)_source0)._length;
      dafny.DafnySequence<? extends java.lang.Byte> _7___mcc_h5 = ((Kit.Hkdf.Job_JExpand)_source0)._acc;
      dafny.DafnySequence<? extends java.lang.Byte> _8___mcc_h6 = ((Kit.Hkdf.Job_JExpand)_source0)._prev;
      byte _9___mcc_h7 = ((Kit.Hkdf.Job_JExpand)_source0)._i;
      byte _10_i = _9___mcc_h7;
      dafny.DafnySequence<? extends java.lang.Byte> _11_prev = _8___mcc_h6;
      dafny.DafnySequence<? extends java.lang.Byte> _12_info = _5___mcc_h3;
      dafny.DafnySequence<? extends java.lang.Byte> _13_prk = _4___mcc_h2;
      return dafny.Tuple2.<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>>create(_13_prk, dafny.DafnySequence.<java.lang.Byte>concatenate(dafny.DafnySequence.<java.lang.Byte>concatenate(_11_prev, _12_info), dafny.DafnySequence.<java.lang.Byte> of(_10_i)));
    }
  }
  public static JobOut JobStep(Job j, dafny.DafnySequence<? extends java.lang.Byte> mac)
  {
    if (!java.util.Objects.equals(java.math.BigInteger.valueOf((mac).length()), __default.HashLength())) {
      return JobOut.create_JobFailed(dafny.DafnySequence.asUnicodeString("HMAC returned the wrong length"));
    } else {
      Job _source0 = j;
      if (_source0.is_JExtract()) {
        dafny.DafnySequence<? extends java.lang.Byte> _0___mcc_h0 = ((Kit.Hkdf.Job_JExtract)_source0)._salt;
        dafny.DafnySequence<? extends java.lang.Byte> _1___mcc_h1 = ((Kit.Hkdf.Job_JExtract)_source0)._ikm;
        return JobOut.create_Output(mac);
      } else {
        dafny.DafnySequence<? extends java.lang.Byte> _2___mcc_h2 = ((Kit.Hkdf.Job_JExpand)_source0)._prk;
        dafny.DafnySequence<? extends java.lang.Byte> _3___mcc_h3 = ((Kit.Hkdf.Job_JExpand)_source0)._info;
        java.math.BigInteger _4___mcc_h4 = ((Kit.Hkdf.Job_JExpand)_source0)._length;
        dafny.DafnySequence<? extends java.lang.Byte> _5___mcc_h5 = ((Kit.Hkdf.Job_JExpand)_source0)._acc;
        dafny.DafnySequence<? extends java.lang.Byte> _6___mcc_h6 = ((Kit.Hkdf.Job_JExpand)_source0)._prev;
        byte _7___mcc_h7 = ((Kit.Hkdf.Job_JExpand)_source0)._i;
        byte _8_i = _7___mcc_h7;
        dafny.DafnySequence<? extends java.lang.Byte> _9_acc = _5___mcc_h5;
        java.math.BigInteger _10_length = _4___mcc_h4;
        dafny.DafnySequence<? extends java.lang.Byte> _11_info = _3___mcc_h3;
        dafny.DafnySequence<? extends java.lang.Byte> _12_prk = _2___mcc_h2;
        dafny.DafnySequence<? extends java.lang.Byte> _13_grown = dafny.DafnySequence.<java.lang.Byte>concatenate(_9_acc, mac);
        if ((java.math.BigInteger.valueOf((_13_grown).length())).compareTo(_10_length) >= 0) {
          return JobOut.create_Output((_13_grown).take(_10_length));
        } else if ((_8_i) == ((byte) 255)) {
          return JobOut.create_JobFailed(dafny.DafnySequence.asUnicodeString("HKDF expand length too large"));
        } else {
          return JobOut.create_Pending(Job.create_JExpand(_12_prk, _11_info, _10_length, _13_grown, mac, (byte) (byte) ((byte)((_8_i) + ((byte) 1)))));
        }
      }
    }
  }
  public static java.math.BigInteger HashLength()
  {
    return java.math.BigInteger.valueOf(32L);
  }
  @Override
  public java.lang.String toString() {
    return "Kit.Hkdf._default";
  }
}
