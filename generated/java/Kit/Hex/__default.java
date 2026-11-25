// Class __default
// Dafny class __default compiled into Java
package Kit.Hex;

@SuppressWarnings({"unchecked", "deprecation"})
public class __default {
  public __default() {
  }
  public static Std.Wrappers.Option<java.lang.Byte> HexDigitValue(int c) {
    if ((('0') <= (c)) && ((c) <= ('9'))) {
      return Std.Wrappers.Option.<java.lang.Byte>create_Some(Std.BoundedInts.uint8._typeDescriptor(), ((java.math.BigInteger.valueOf(c)).subtract(java.math.BigInteger.valueOf('0'))).byteValue());
    } else if ((('a') <= (c)) && ((c) <= ('f'))) {
      return Std.Wrappers.Option.<java.lang.Byte>create_Some(Std.BoundedInts.uint8._typeDescriptor(), (((java.math.BigInteger.valueOf(c)).subtract(java.math.BigInteger.valueOf('a'))).add(java.math.BigInteger.valueOf(10L))).byteValue());
    } else if ((('A') <= (c)) && ((c) <= ('F'))) {
      return Std.Wrappers.Option.<java.lang.Byte>create_Some(Std.BoundedInts.uint8._typeDescriptor(), (((java.math.BigInteger.valueOf(c)).subtract(java.math.BigInteger.valueOf('A'))).add(java.math.BigInteger.valueOf(10L))).byteValue());
    } else {
      return Std.Wrappers.Option.<java.lang.Byte>create_None(Std.BoundedInts.uint8._typeDescriptor());
    }
  }
  public static boolean IsHex(dafny.DafnySequence<? extends dafny.CodePoint> s) {
    return ((dafny.DafnyEuclidean.EuclideanModulus(java.math.BigInteger.valueOf((s).length()), java.math.BigInteger.valueOf(2L))).signum() == 0) && (((java.util.function.Function<dafny.DafnySequence<? extends dafny.CodePoint>, Boolean>)(_0_s) -> {return dafny.Helpers.Quantifier(dafny.Helpers.IntegerRange(java.math.BigInteger.ZERO, java.math.BigInteger.valueOf((_0_s).length())), true, ((_forall_var_0_boxed0) -> {
      java.math.BigInteger _forall_var_0 = ((java.math.BigInteger)(java.lang.Object)(_forall_var_0_boxed0));
      java.math.BigInteger _1_i = (java.math.BigInteger)_forall_var_0;
      return !(((_1_i).signum() != -1) && ((_1_i).compareTo(java.math.BigInteger.valueOf((_0_s).length())) < 0)) || ((__default.HexDigitValue(((dafny.CodePoint)((_0_s).select(dafny.Helpers.toInt((_1_i))))).value())).is_Some());
    }));}).apply(s));
  }
  public static Std.Wrappers.Option<dafny.DafnySequence<? extends java.lang.Byte>> DecodeHex(dafny.DafnySequence<? extends dafny.CodePoint> s) {
    if (!(__default.IsHex(s))) {
      return Std.Wrappers.Option.<dafny.DafnySequence<? extends java.lang.Byte>>create_None(dafny.DafnySequence.<java.lang.Byte>_typeDescriptor(Std.BoundedInts.uint8._typeDescriptor()));
    } else {
      return Std.Wrappers.Option.<dafny.DafnySequence<? extends java.lang.Byte>>create_Some(dafny.DafnySequence.<java.lang.Byte>_typeDescriptor(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.Create(Std.BoundedInts.uint8._typeDescriptor(), dafny.DafnyEuclidean.EuclideanDivision(java.math.BigInteger.valueOf((s).length()), java.math.BigInteger.valueOf(2L)), ((java.util.function.Function<dafny.DafnySequence<? extends dafny.CodePoint>, java.util.function.Function<java.math.BigInteger, java.lang.Byte>>)(_0_s) -> {return ((java.util.function.Function<java.math.BigInteger, java.lang.Byte>)(_1_i_boxed0) -> {
  java.math.BigInteger _1_i = ((java.math.BigInteger)(java.lang.Object)(_1_i_boxed0));
  return (byte) (byte) ((byte)(((byte) (byte) ((byte)(((__default.HexDigitValue(((dafny.CodePoint)((_0_s).select(dafny.Helpers.toInt(((java.math.BigInteger.valueOf(2L)).multiply(_1_i)))))).value())).dtor_value()) * ((byte) 16)))) + ((__default.HexDigitValue(((dafny.CodePoint)((_0_s).select(dafny.Helpers.toInt((((java.math.BigInteger.valueOf(2L)).multiply(_1_i)).add(java.math.BigInteger.ONE)))))).value())).dtor_value())));
});}).apply(s)));
    }
  }
  public static dafny.DafnySequence<? extends dafny.CodePoint> EncodeHex(dafny.DafnySequence<? extends java.lang.Byte> b) {
    return dafny.DafnySequence.Create(dafny.TypeDescriptor.UNICODE_CHAR, (java.math.BigInteger.valueOf(2L)).multiply(java.math.BigInteger.valueOf((b).length())), ((java.util.function.Function<dafny.DafnySequence<? extends java.lang.Byte>, java.util.function.Function<java.math.BigInteger, dafny.CodePoint>>)(_0_b) -> {return ((java.util.function.Function<java.math.BigInteger, dafny.CodePoint>)(_1_i_boxed0) -> {
      java.math.BigInteger _1_i = ((java.math.BigInteger)(java.lang.Object)(_1_i_boxed0));
      return dafny.CodePoint.valueOf((((dafny.DafnyEuclidean.EuclideanModulus(_1_i, java.math.BigInteger.valueOf(2L))).signum() == 0) ? (((dafny.CodePoint)((__default.HexDigits()).select(dafny.Helpers.toInt((dafny.DafnyEuclidean.EuclideanDivision(dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((_0_b).select(dafny.Helpers.toInt((dafny.DafnyEuclidean.EuclideanDivision(_1_i, java.math.BigInteger.valueOf(2L)))))))), java.math.BigInteger.valueOf(16L))))))).value()) : (((dafny.CodePoint)((__default.HexDigits()).select(dafny.Helpers.toInt((dafny.DafnyEuclidean.EuclideanModulus(dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((_0_b).select(dafny.Helpers.toInt((dafny.DafnyEuclidean.EuclideanDivision(_1_i, java.math.BigInteger.valueOf(2L)))))))), java.math.BigInteger.valueOf(16L))))))).value())));
    });}).apply(b));
  }
  public static dafny.DafnySequence<? extends dafny.CodePoint> HexDigits()
  {
    return dafny.DafnySequence.asUnicodeString("0123456789abcdef");
  }
  @Override
  public java.lang.String toString() {
    return "Kit.Hex._default";
  }
}
