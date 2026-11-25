// Class __default
// Dafny class __default compiled into Java
package Kit.Utf8;

@SuppressWarnings({"unchecked", "deprecation"})
public class __default {
  public __default() {
  }
  public static boolean Cont(byte b) {
    return (java.lang.Integer.compareUnsigned((byte) 128, b) <= 0) && (java.lang.Integer.compareUnsigned(b, (byte) 191) <= 0);
  }
  public static dafny.DafnySequence<? extends dafny.CodePoint> DecodeFrom(dafny.DafnySequence<? extends java.lang.Byte> b, java.math.BigInteger i, dafny.DafnySequence<? extends dafny.CodePoint> acc)
  {
    TAIL_CALL_START: while (true) {
      if (java.util.Objects.equals(i, java.math.BigInteger.valueOf((b).length()))) {
        return acc;
      } else {
        byte _0_c = ((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt((i)))));
        if (java.lang.Integer.compareUnsigned(_0_c, (byte) 128) < 0) {
          dafny.DafnySequence<? extends java.lang.Byte> _in0 = b;
          java.math.BigInteger _in1 = (i).add(java.math.BigInteger.ONE);
          dafny.DafnySequence<? extends dafny.CodePoint> _in2 = dafny.DafnySequence.<dafny.CodePoint>concatenate(acc, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)java.lang.Byte.toUnsignedInt(_0_c))));
          b = _in0;
          i = _in1;
          acc = _in2;
          continue TAIL_CALL_START;
        } else if ((((java.lang.Integer.compareUnsigned((byte) 194, _0_c) <= 0) && (java.lang.Integer.compareUnsigned(_0_c, (byte) 223) <= 0)) && (((i).add(java.math.BigInteger.valueOf(2L))).compareTo(java.math.BigInteger.valueOf((b).length())) <= 0)) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.ONE))))))))) {
          dafny.DafnySequence<? extends java.lang.Byte> _in3 = b;
          java.math.BigInteger _in4 = (i).add(java.math.BigInteger.valueOf(2L));
          dafny.DafnySequence<? extends dafny.CodePoint> _in5 = dafny.DafnySequence.<dafny.CodePoint>concatenate(acc, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt(((((dafny.Helpers.unsignedToBigInteger(_0_c)).subtract(java.math.BigInteger.valueOf(192L))).multiply(java.math.BigInteger.valueOf(64L))).add((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.ONE)))))))).subtract(java.math.BigInteger.valueOf(128L))))))));
          b = _in3;
          i = _in4;
          acc = _in5;
          continue TAIL_CALL_START;
        } else if (((((java.lang.Integer.compareUnsigned((byte) 224, _0_c) <= 0) && (java.lang.Integer.compareUnsigned(_0_c, (byte) 239) <= 0)) && (((i).add(java.math.BigInteger.valueOf(3L))).compareTo(java.math.BigInteger.valueOf((b).length())) <= 0)) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.ONE))))))))) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.valueOf(2L)))))))))) {
          java.math.BigInteger _1_cp = ((((dafny.Helpers.unsignedToBigInteger(_0_c)).subtract(java.math.BigInteger.valueOf(224L))).multiply(java.math.BigInteger.valueOf(4096L))).add(((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.ONE)))))))).subtract(java.math.BigInteger.valueOf(128L))).multiply(java.math.BigInteger.valueOf(64L)))).add((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.valueOf(2L))))))))).subtract(java.math.BigInteger.valueOf(128L)));
          if (((_1_cp).compareTo(java.math.BigInteger.valueOf(2048L)) < 0) || (((java.math.BigInteger.valueOf(55296L)).compareTo(_1_cp) <= 0) && ((_1_cp).compareTo(java.math.BigInteger.valueOf(57343L)) <= 0))) {
            dafny.DafnySequence<? extends java.lang.Byte> _in6 = b;
            java.math.BigInteger _in7 = (i).add(java.math.BigInteger.ONE);
            dafny.DafnySequence<? extends dafny.CodePoint> _in8 = dafny.DafnySequence.<dafny.CodePoint>concatenate(acc, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt((java.math.BigInteger.valueOf(65533L))))));
            b = _in6;
            i = _in7;
            acc = _in8;
            continue TAIL_CALL_START;
          } else {
            dafny.DafnySequence<? extends java.lang.Byte> _in9 = b;
            java.math.BigInteger _in10 = (i).add(java.math.BigInteger.valueOf(3L));
            dafny.DafnySequence<? extends dafny.CodePoint> _in11 = dafny.DafnySequence.<dafny.CodePoint>concatenate(acc, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt((_1_cp)))));
            b = _in9;
            i = _in10;
            acc = _in11;
            continue TAIL_CALL_START;
          }
        } else if ((((((java.lang.Integer.compareUnsigned((byte) 240, _0_c) <= 0) && (java.lang.Integer.compareUnsigned(_0_c, (byte) 244) <= 0)) && (((i).add(java.math.BigInteger.valueOf(4L))).compareTo(java.math.BigInteger.valueOf((b).length())) <= 0)) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.ONE))))))))) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.valueOf(2L)))))))))) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.valueOf(3L)))))))))) {
          java.math.BigInteger _2_cp = (((((dafny.Helpers.unsignedToBigInteger(_0_c)).subtract(java.math.BigInteger.valueOf(240L))).multiply(java.math.BigInteger.valueOf(262144L))).add(((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.ONE)))))))).subtract(java.math.BigInteger.valueOf(128L))).multiply(java.math.BigInteger.valueOf(4096L)))).add(((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.valueOf(2L))))))))).subtract(java.math.BigInteger.valueOf(128L))).multiply(java.math.BigInteger.valueOf(64L)))).add((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.valueOf(3L))))))))).subtract(java.math.BigInteger.valueOf(128L)));
          if (((_2_cp).compareTo(java.math.BigInteger.valueOf(65536L)) < 0) || ((_2_cp).compareTo(java.math.BigInteger.valueOf(1114111L)) > 0)) {
            dafny.DafnySequence<? extends java.lang.Byte> _in12 = b;
            java.math.BigInteger _in13 = (i).add(java.math.BigInteger.ONE);
            dafny.DafnySequence<? extends dafny.CodePoint> _in14 = dafny.DafnySequence.<dafny.CodePoint>concatenate(acc, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt((java.math.BigInteger.valueOf(65533L))))));
            b = _in12;
            i = _in13;
            acc = _in14;
            continue TAIL_CALL_START;
          } else {
            dafny.DafnySequence<? extends java.lang.Byte> _in15 = b;
            java.math.BigInteger _in16 = (i).add(java.math.BigInteger.valueOf(4L));
            dafny.DafnySequence<? extends dafny.CodePoint> _in17 = dafny.DafnySequence.<dafny.CodePoint>concatenate(acc, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt((_2_cp)))));
            b = _in15;
            i = _in16;
            acc = _in17;
            continue TAIL_CALL_START;
          }
        } else {
          dafny.DafnySequence<? extends java.lang.Byte> _in18 = b;
          java.math.BigInteger _in19 = (i).add(java.math.BigInteger.ONE);
          dafny.DafnySequence<? extends dafny.CodePoint> _in20 = dafny.DafnySequence.<dafny.CodePoint>concatenate(acc, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt((java.math.BigInteger.valueOf(65533L))))));
          b = _in18;
          i = _in19;
          acc = _in20;
          continue TAIL_CALL_START;
        }
      }
    }
  }
  public static dafny.DafnySequence<? extends dafny.CodePoint> Decode(dafny.DafnySequence<? extends java.lang.Byte> b)
  {
    dafny.DafnySequence<? extends dafny.CodePoint> _hresult = dafny.DafnySequence.<dafny.CodePoint> empty(dafny.TypeDescriptor.UNICODE_CHAR);
    int[] _0_a;
    java.util.function.Function<java.math.BigInteger, dafny.CodePoint> _init0 = ((java.util.function.Function<java.math.BigInteger, dafny.CodePoint>)(_1___v0_boxed0) -> {
      java.math.BigInteger _1___v0 = ((java.math.BigInteger)(java.lang.Object)(_1___v0_boxed0));
      return dafny.CodePoint.valueOf(' ');
    });
    int[] _nw0 = (int[]) dafny.TypeDescriptor.UNICODE_CHAR.newArray(dafny.Helpers.toIntChecked((java.math.BigInteger.valueOf((b).length())), "Java arrays may be no larger than the maximum 32-bit signed int"));
    for (java.math.BigInteger _i0_0 = java.math.BigInteger.ZERO; _i0_0.compareTo(java.math.BigInteger.valueOf(java.lang.reflect.Array.getLength(_nw0))) < 0; _i0_0 = _i0_0.add(java.math.BigInteger.ONE)) {
      _nw0[dafny.Helpers.toInt(_i0_0)] = ((dafny.CodePoint)(_init0.apply(_i0_0))).value();
    }
    _0_a = _nw0;
    java.math.BigInteger _2_i = java.math.BigInteger.ZERO;
    java.math.BigInteger _3_n = java.math.BigInteger.ZERO;
    java.math.BigInteger _rhs0 = java.math.BigInteger.ZERO;
    java.math.BigInteger _rhs1 = java.math.BigInteger.ZERO;
    _2_i = _rhs0;
    _3_n = _rhs1;
    while ((_2_i).compareTo(java.math.BigInteger.valueOf((b).length())) < 0) {
      byte _4_c;
      _4_c = ((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt((_2_i)))));
      java.math.BigInteger _5_cp = java.math.BigInteger.ZERO;
      java.math.BigInteger _6_w = java.math.BigInteger.ZERO;
      java.math.BigInteger _rhs2 = java.math.BigInteger.valueOf(65533L);
      java.math.BigInteger _rhs3 = java.math.BigInteger.ONE;
      _5_cp = _rhs2;
      _6_w = _rhs3;
      if (java.lang.Integer.compareUnsigned(_4_c, (byte) 128) < 0) {
        _5_cp = dafny.Helpers.unsignedToBigInteger(_4_c);
      } else if ((((java.lang.Integer.compareUnsigned((byte) 194, _4_c) <= 0) && (java.lang.Integer.compareUnsigned(_4_c, (byte) 223) <= 0)) && (((_2_i).add(java.math.BigInteger.valueOf(2L))).compareTo(java.math.BigInteger.valueOf((b).length())) <= 0)) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.ONE))))))))) {
        java.math.BigInteger _rhs4 = (((dafny.Helpers.unsignedToBigInteger(_4_c)).subtract(java.math.BigInteger.valueOf(192L))).multiply(java.math.BigInteger.valueOf(64L))).add((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.ONE)))))))).subtract(java.math.BigInteger.valueOf(128L)));
        java.math.BigInteger _rhs5 = java.math.BigInteger.valueOf(2L);
        _5_cp = _rhs4;
        _6_w = _rhs5;
      } else if (((((java.lang.Integer.compareUnsigned((byte) 224, _4_c) <= 0) && (java.lang.Integer.compareUnsigned(_4_c, (byte) 239) <= 0)) && (((_2_i).add(java.math.BigInteger.valueOf(3L))).compareTo(java.math.BigInteger.valueOf((b).length())) <= 0)) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.ONE))))))))) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.valueOf(2L)))))))))) {
        java.math.BigInteger _7_v = java.math.BigInteger.ZERO;
        _7_v = ((((dafny.Helpers.unsignedToBigInteger(_4_c)).subtract(java.math.BigInteger.valueOf(224L))).multiply(java.math.BigInteger.valueOf(4096L))).add(((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.ONE)))))))).subtract(java.math.BigInteger.valueOf(128L))).multiply(java.math.BigInteger.valueOf(64L)))).add((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.valueOf(2L))))))))).subtract(java.math.BigInteger.valueOf(128L)));
        if (!(((_7_v).compareTo(java.math.BigInteger.valueOf(2048L)) < 0) || (((java.math.BigInteger.valueOf(55296L)).compareTo(_7_v) <= 0) && ((_7_v).compareTo(java.math.BigInteger.valueOf(57343L)) <= 0)))) {
          java.math.BigInteger _rhs6 = _7_v;
          java.math.BigInteger _rhs7 = java.math.BigInteger.valueOf(3L);
          _5_cp = _rhs6;
          _6_w = _rhs7;
        }
      } else if ((((((java.lang.Integer.compareUnsigned((byte) 240, _4_c) <= 0) && (java.lang.Integer.compareUnsigned(_4_c, (byte) 244) <= 0)) && (((_2_i).add(java.math.BigInteger.valueOf(4L))).compareTo(java.math.BigInteger.valueOf((b).length())) <= 0)) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.ONE))))))))) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.valueOf(2L)))))))))) && (__default.Cont(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.valueOf(3L)))))))))) {
        java.math.BigInteger _8_v = java.math.BigInteger.ZERO;
        _8_v = (((((dafny.Helpers.unsignedToBigInteger(_4_c)).subtract(java.math.BigInteger.valueOf(240L))).multiply(java.math.BigInteger.valueOf(262144L))).add(((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.ONE)))))))).subtract(java.math.BigInteger.valueOf(128L))).multiply(java.math.BigInteger.valueOf(4096L)))).add(((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.valueOf(2L))))))))).subtract(java.math.BigInteger.valueOf(128L))).multiply(java.math.BigInteger.valueOf(64L)))).add((dafny.Helpers.unsignedToBigInteger(((byte)(java.lang.Object)((b).select(dafny.Helpers.toInt(((_2_i).add(java.math.BigInteger.valueOf(3L))))))))).subtract(java.math.BigInteger.valueOf(128L)));
        if (!(((_8_v).compareTo(java.math.BigInteger.valueOf(65536L)) < 0) || ((_8_v).compareTo(java.math.BigInteger.valueOf(1114111L)) > 0))) {
          java.math.BigInteger _rhs8 = _8_v;
          java.math.BigInteger _rhs9 = java.math.BigInteger.valueOf(4L);
          _5_cp = _rhs8;
          _6_w = _rhs9;
        }
      }
      (_0_a)[dafny.Helpers.toInt(((_3_n)).intValue())] = (int)dafny.Helpers.toInt((_5_cp));
      java.math.BigInteger _rhs10 = (_2_i).add(_6_w);
      java.math.BigInteger _rhs11 = (_3_n).add(java.math.BigInteger.ONE);
      _2_i = _rhs10;
      _3_n = _rhs11;
    }
    _hresult = dafny.DafnySequence.fromRawArrayRange(dafny.TypeDescriptor.UNICODE_CHAR, (_0_a), 0, dafny.Helpers.toInt((_3_n)));
    return _hresult;
  }
  @Override
  public java.lang.String toString() {
    return "Kit.Utf8._default";
  }
}
