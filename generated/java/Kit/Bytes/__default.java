// Class __default
// Dafny class __default compiled into Java
package Kit.Bytes;

@SuppressWarnings({"unchecked", "deprecation"})
public class __default {
  public __default() {
  }
  public static short U16(dafny.DafnySequence<? extends java.lang.Byte> b, java.math.BigInteger i)
  {
    return (short) (short) ((short)(((short) (short) ((short)(((short) java.lang.Byte.toUnsignedInt(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt((i))))))) * ((short) 256)))) + ((short) java.lang.Byte.toUnsignedInt(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.ONE))))))))));
  }
  public static int U32(dafny.DafnySequence<? extends java.lang.Byte> b, java.math.BigInteger i)
  {
    return (int) (((int) ((java.lang.Short.toUnsignedInt(__default.U16(b, i))) * (65536))) + (java.lang.Short.toUnsignedInt(__default.U16(b, (i).add(java.math.BigInteger.valueOf(2L))))));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> BE16(short v) {
    return dafny.DafnySequence.<java.lang.Byte> of(((byte) (dafny.Helpers.divideUnsignedShort(v, (short) 256))), ((byte) (dafny.Helpers.remainderUnsignedShort(v, (short) 256))));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> BE32(int v) {
    return dafny.DafnySequence.<java.lang.Byte>concatenate(__default.BE16(((short) (java.lang.Integer.divideUnsigned(v, 65536)))), __default.BE16(((short) (java.lang.Integer.remainderUnsigned(v, 65536)))));
  }
  public static boolean IsAscii(dafny.DafnySequence<? extends dafny.CodePoint> s) {
    return ((java.util.function.Function<dafny.DafnySequence<? extends dafny.CodePoint>, Boolean>)(_0_s) -> {return dafny.Helpers.Quantifier(dafny.Helpers.IntegerRange(java.math.BigInteger.ZERO, java.math.BigInteger.valueOf((_0_s).length())), true, ((_forall_var_0_boxed0) -> {
      java.math.BigInteger _forall_var_0 = ((java.math.BigInteger)(java.lang.Object)(_forall_var_0_boxed0));
      java.math.BigInteger _1_i = (java.math.BigInteger)_forall_var_0;
      return !(((_1_i).signum() != -1) && ((_1_i).compareTo(java.math.BigInteger.valueOf((_0_s).length())) < 0)) || ((java.math.BigInteger.valueOf(((dafny.CodePoint)((_0_s).select(dafny.Helpers.toInt((_1_i))))).value())).compareTo(java.math.BigInteger.valueOf(128L)) < 0);
    }));}).apply(s);
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> Ascii(dafny.DafnySequence<? extends dafny.CodePoint> s) {
    return dafny.DafnySequence.Create(Std.BoundedInts.uint8._typeDescriptor(), java.math.BigInteger.valueOf((s).length()), ((java.util.function.Function<dafny.DafnySequence<? extends dafny.CodePoint>, java.util.function.Function<java.math.BigInteger, java.lang.Byte>>)(_0_s) -> {return ((java.util.function.Function<java.math.BigInteger, java.lang.Byte>)(_1_i_boxed0) -> {
      java.math.BigInteger _1_i = ((java.math.BigInteger)(java.lang.Object)(_1_i_boxed0));
      return (java.math.BigInteger.valueOf(((dafny.CodePoint)((_0_s).select(dafny.Helpers.toInt((_1_i))))).value())).byteValue();
    });}).apply(s));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> Iota(java.math.BigInteger n) {
    return dafny.DafnySequence.Create(Std.BoundedInts.uint8._typeDescriptor(), n, ((java.util.function.Function<java.math.BigInteger, java.util.function.Function<java.math.BigInteger, java.lang.Byte>>)(_0_n) -> {return ((java.util.function.Function<java.math.BigInteger, java.lang.Byte>)(_1_i_boxed0) -> {
      java.math.BigInteger _1_i = ((java.math.BigInteger)(java.lang.Object)(_1_i_boxed0));
      return (_1_i).byteValue();
    });}).apply(n));
  }
  public static int Min32(int a, int b)
  {
    if (java.lang.Integer.compareUnsigned(a, b) < 0) {
      return a;
    } else {
      return b;
    }
  }
  public static byte ByteAt(long x, int k)
  {
    TAIL_CALL_START: while (true) {
      if (((k) == 0 ? 0 : 1) == 0) {
        return ((byte) ((long) java.lang.Long.remainderUnsigned(x, (long) 256L)));
      } else {
        long _in0 = (long) java.lang.Long.divideUnsigned(x, (long) 256L);
        int _in1 = (int) ((k) - (1));
        x = _in0;
        k = _in1;
        continue TAIL_CALL_START;
      }
    }
  }
  @Override
  public java.lang.String toString() {
    return "Kit.Bytes._default";
  }
}
