// Class __default
// Dafny class __default compiled into Java
package Kit.Json;

@SuppressWarnings({"unchecked", "deprecation"})
public class __default {
  public __default() {
  }
  public static boolean JsonWs(int c) {
    return ((((c) == (' ')) || ((c) == ('\t'))) || ((c) == ('\n'))) || ((c) == ('\r'));
  }
  public static boolean IsDigit(int c) {
    return (('0') <= (c)) && ((c) <= ('9'));
  }
  public static java.math.BigInteger SkipWs(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i)
  {
    TAIL_CALL_START: while (true) {
      if (((i).compareTo(java.math.BigInteger.valueOf((s).length())) < 0) && (__default.JsonWs(((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()))) {
        dafny.DafnySequence<? extends dafny.CodePoint> _in0 = s;
        java.math.BigInteger _in1 = (i).add(java.math.BigInteger.ONE);
        s = _in0;
        i = _in1;
        continue TAIL_CALL_START;
      } else {
        return i;
      }
    }
  }
  public static java.math.BigInteger Digits(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i)
  {
    TAIL_CALL_START: while (true) {
      if (((i).compareTo(java.math.BigInteger.valueOf((s).length())) < 0) && (__default.IsDigit(((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()))) {
        dafny.DafnySequence<? extends dafny.CodePoint> _in0 = s;
        java.math.BigInteger _in1 = (i).add(java.math.BigInteger.ONE);
        s = _in0;
        i = _in1;
        continue TAIL_CALL_START;
      } else {
        return i;
      }
    }
  }
  public static Std.Wrappers.Option<java.math.BigInteger> Hex4(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i)
  {
    if (((i).add(java.math.BigInteger.valueOf(4L))).compareTo(java.math.BigInteger.valueOf((s).length())) > 0) {
      return Std.Wrappers.Option.<java.math.BigInteger>create_None(dafny.TypeDescriptor.BIG_INTEGER);
    } else {
      dafny.Tuple4<Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>> _source0 = dafny.Tuple4.<Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>>create(Kit.Hex.__default.HexDigitValue(((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()), Kit.Hex.__default.HexDigitValue(((dafny.CodePoint)((s).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.ONE)))))).value()), Kit.Hex.__default.HexDigitValue(((dafny.CodePoint)((s).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.valueOf(2L))))))).value()), Kit.Hex.__default.HexDigitValue(((dafny.CodePoint)((s).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.valueOf(3L))))))).value()));
      Std.Wrappers.Option<java.lang.Byte> _0___mcc_h0 = ((Std.Wrappers.Option<java.lang.Byte>)(java.lang.Object)(((dafny.Tuple4<Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>>)_source0).dtor__0()));
      Std.Wrappers.Option<java.lang.Byte> _1___mcc_h1 = ((Std.Wrappers.Option<java.lang.Byte>)(java.lang.Object)(((dafny.Tuple4<Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>>)_source0).dtor__1()));
      Std.Wrappers.Option<java.lang.Byte> _2___mcc_h2 = ((Std.Wrappers.Option<java.lang.Byte>)(java.lang.Object)(((dafny.Tuple4<Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>>)_source0).dtor__2()));
      Std.Wrappers.Option<java.lang.Byte> _3___mcc_h3 = ((Std.Wrappers.Option<java.lang.Byte>)(java.lang.Object)(((dafny.Tuple4<Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>, Std.Wrappers.Option<java.lang.Byte>>)_source0).dtor__3()));
      Std.Wrappers.Option<java.lang.Byte> _source1 = _0___mcc_h0;
      if (_source1.is_None()) {
        return Std.Wrappers.Option.<java.math.BigInteger>create_None(dafny.TypeDescriptor.BIG_INTEGER);
      } else {
        byte _4___mcc_h8 = ((Std.Wrappers.Option_Some<java.lang.Byte>)_source1)._value;
        Std.Wrappers.Option<java.lang.Byte> _source2 = _1___mcc_h1;
        if (_source2.is_None()) {
          return Std.Wrappers.Option.<java.math.BigInteger>create_None(dafny.TypeDescriptor.BIG_INTEGER);
        } else {
          byte _5___mcc_h10 = ((Std.Wrappers.Option_Some<java.lang.Byte>)_source2)._value;
          Std.Wrappers.Option<java.lang.Byte> _source3 = _2___mcc_h2;
          if (_source3.is_None()) {
            return Std.Wrappers.Option.<java.math.BigInteger>create_None(dafny.TypeDescriptor.BIG_INTEGER);
          } else {
            byte _6___mcc_h12 = ((Std.Wrappers.Option_Some<java.lang.Byte>)_source3)._value;
            Std.Wrappers.Option<java.lang.Byte> _source4 = _3___mcc_h3;
            if (_source4.is_None()) {
              return Std.Wrappers.Option.<java.math.BigInteger>create_None(dafny.TypeDescriptor.BIG_INTEGER);
            } else {
              byte _7___mcc_h14 = ((Std.Wrappers.Option_Some<java.lang.Byte>)_source4)._value;
              byte _8_d = _7___mcc_h14;
              byte _9_c = _6___mcc_h12;
              byte _10_b = _5___mcc_h10;
              byte _11_a = _4___mcc_h8;
              return Std.Wrappers.Option.<java.math.BigInteger>create_Some(dafny.TypeDescriptor.BIG_INTEGER, ((((dafny.Helpers.unsignedToBigInteger(_11_a)).multiply(java.math.BigInteger.valueOf(4096L))).add((dafny.Helpers.unsignedToBigInteger(_10_b)).multiply(java.math.BigInteger.valueOf(256L)))).add((dafny.Helpers.unsignedToBigInteger(_9_c)).multiply(java.math.BigInteger.valueOf(16L)))).add(dafny.Helpers.unsignedToBigInteger(_8_d)));
            }
          }
        }
      }
    }
  }
  public static dafny.DafnySequence<? extends dafny.CodePoint> Keep(dafny.DafnySequence<? extends dafny.CodePoint> acc, dafny.DafnySequence<? extends dafny.CodePoint> add)
  {
    if ((java.math.BigInteger.valueOf((acc).length())).compareTo(__default.MaxJsonStringChars()) >= 0) {
      return acc;
    } else if (((java.math.BigInteger.valueOf((acc).length())).add(java.math.BigInteger.valueOf((add).length()))).compareTo(__default.MaxJsonStringChars()) <= 0) {
      return dafny.DafnySequence.<dafny.CodePoint>concatenate(acc, add);
    } else {
      return dafny.DafnySequence.<dafny.CodePoint>concatenate(acc, (add).take((__default.MaxJsonStringChars()).subtract(java.math.BigInteger.valueOf((acc).length()))));
    }
  }
  public static java.math.BigInteger LiteralEnd(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i)
  {
    TAIL_CALL_START: while (true) {
      if ((((java.util.Objects.equals(i, java.math.BigInteger.valueOf((s).length()))) || ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('"'))) || ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('\\'))) || ((java.math.BigInteger.valueOf(((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value())).compareTo(java.math.BigInteger.valueOf(32L)) < 0)) {
        return i;
      } else {
        dafny.DafnySequence<? extends dafny.CodePoint> _in0 = s;
        java.math.BigInteger _in1 = (i).add(java.math.BigInteger.ONE);
        s = _in0;
        i = _in1;
        continue TAIL_CALL_START;
      }
    }
  }
  public static Std.Wrappers.Option<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>> ParseString(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i, dafny.DafnySequence<? extends dafny.CodePoint> acc)
  {
    TAIL_CALL_START: while (true) {
      java.math.BigInteger _0_j = __default.LiteralEnd(s, i);
      dafny.DafnySequence<? extends dafny.CodePoint> _1_run = __default.Keep(acc, (s).subsequence(dafny.Helpers.toInt((i)), dafny.Helpers.toInt((_0_j))));
      if (java.util.Objects.equals(_0_j, java.math.BigInteger.valueOf((s).length()))) {
        return Std.Wrappers.Option.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>>create_None(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.TypeDescriptor.BIG_INTEGER));
      } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_0_j))))).value()) == ('"')) {
        return Std.Wrappers.Option.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>>create_Some(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.TypeDescriptor.BIG_INTEGER), dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>create(_1_run, (_0_j).add(java.math.BigInteger.ONE)));
      } else if ((java.math.BigInteger.valueOf(((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_0_j))))).value())).compareTo(java.math.BigInteger.valueOf(32L)) < 0) {
        return Std.Wrappers.Option.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>>create_None(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.TypeDescriptor.BIG_INTEGER));
      } else if (java.util.Objects.equals((_0_j).add(java.math.BigInteger.ONE), java.math.BigInteger.valueOf((s).length()))) {
        return Std.Wrappers.Option.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>>create_None(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.TypeDescriptor.BIG_INTEGER));
      } else {
        int _2_c = ((dafny.CodePoint)((s).select(dafny.Helpers.toInt(((_0_j).add(java.math.BigInteger.ONE)))))).value();
        if ((((_2_c) == ('"')) || ((_2_c) == ('\\'))) || ((_2_c) == ('/'))) {
          dafny.DafnySequence<? extends dafny.CodePoint> _in0 = s;
          java.math.BigInteger _in1 = (_0_j).add(java.math.BigInteger.valueOf(2L));
          dafny.DafnySequence<? extends dafny.CodePoint> _in2 = __default.Keep(_1_run, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf(_2_c)));
          s = _in0;
          i = _in1;
          acc = _in2;
          continue TAIL_CALL_START;
        } else if ((_2_c) == ('b')) {
          dafny.DafnySequence<? extends dafny.CodePoint> _in3 = s;
          java.math.BigInteger _in4 = (_0_j).add(java.math.BigInteger.valueOf(2L));
          dafny.DafnySequence<? extends dafny.CodePoint> _in5 = __default.Keep(_1_run, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt((java.math.BigInteger.valueOf(8L))))));
          s = _in3;
          i = _in4;
          acc = _in5;
          continue TAIL_CALL_START;
        } else if ((_2_c) == ('f')) {
          dafny.DafnySequence<? extends dafny.CodePoint> _in6 = s;
          java.math.BigInteger _in7 = (_0_j).add(java.math.BigInteger.valueOf(2L));
          dafny.DafnySequence<? extends dafny.CodePoint> _in8 = __default.Keep(_1_run, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt((java.math.BigInteger.valueOf(12L))))));
          s = _in6;
          i = _in7;
          acc = _in8;
          continue TAIL_CALL_START;
        } else if ((_2_c) == ('n')) {
          dafny.DafnySequence<? extends dafny.CodePoint> _in9 = s;
          java.math.BigInteger _in10 = (_0_j).add(java.math.BigInteger.valueOf(2L));
          dafny.DafnySequence<? extends dafny.CodePoint> _in11 = __default.Keep(_1_run, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf('\n')));
          s = _in9;
          i = _in10;
          acc = _in11;
          continue TAIL_CALL_START;
        } else if ((_2_c) == ('r')) {
          dafny.DafnySequence<? extends dafny.CodePoint> _in12 = s;
          java.math.BigInteger _in13 = (_0_j).add(java.math.BigInteger.valueOf(2L));
          dafny.DafnySequence<? extends dafny.CodePoint> _in14 = __default.Keep(_1_run, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf('\r')));
          s = _in12;
          i = _in13;
          acc = _in14;
          continue TAIL_CALL_START;
        } else if ((_2_c) == ('t')) {
          dafny.DafnySequence<? extends dafny.CodePoint> _in15 = s;
          java.math.BigInteger _in16 = (_0_j).add(java.math.BigInteger.valueOf(2L));
          dafny.DafnySequence<? extends dafny.CodePoint> _in17 = __default.Keep(_1_run, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf('\t')));
          s = _in15;
          i = _in16;
          acc = _in17;
          continue TAIL_CALL_START;
        } else if ((_2_c) != ('u')) {
          return Std.Wrappers.Option.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>>create_None(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.TypeDescriptor.BIG_INTEGER));
        } else {
          Std.Wrappers.Option<java.math.BigInteger> _source0 = __default.Hex4(s, (_0_j).add(java.math.BigInteger.valueOf(2L)));
          if (_source0.is_None()) {
            return Std.Wrappers.Option.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>>create_None(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.TypeDescriptor.BIG_INTEGER));
          } else {
            java.math.BigInteger _3___mcc_h0 = ((Std.Wrappers.Option_Some<java.math.BigInteger>)_source0)._value;
            java.math.BigInteger _4_cp = _3___mcc_h0;
            if (((java.math.BigInteger.valueOf(55296L)).compareTo(_4_cp) <= 0) && ((_4_cp).compareTo(java.math.BigInteger.valueOf(56319L)) <= 0)) {
              Std.Wrappers.Option<java.math.BigInteger> _5_lo = ((((((_0_j).add(java.math.BigInteger.valueOf(8L))).compareTo(java.math.BigInteger.valueOf((s).length())) <= 0) && ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt(((_0_j).add(java.math.BigInteger.valueOf(6L))))))).value()) == ('\\'))) && ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt(((_0_j).add(java.math.BigInteger.valueOf(7L))))))).value()) == ('u'))) ? (__default.Hex4(s, (_0_j).add(java.math.BigInteger.valueOf(8L)))) : (Std.Wrappers.Option.<java.math.BigInteger>create_None(dafny.TypeDescriptor.BIG_INTEGER)));
              if (((_5_lo).is_Some()) && (((java.math.BigInteger.valueOf(56320L)).compareTo((_5_lo).dtor_value()) <= 0) && (((_5_lo).dtor_value()).compareTo(java.math.BigInteger.valueOf(57343L)) <= 0))) {
                dafny.DafnySequence<? extends dafny.CodePoint> _in18 = s;
                java.math.BigInteger _in19 = (_0_j).add(java.math.BigInteger.valueOf(12L));
                dafny.DafnySequence<? extends dafny.CodePoint> _in20 = __default.Keep(_1_run, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt((((java.math.BigInteger.valueOf(65536L)).add(((_4_cp).subtract(java.math.BigInteger.valueOf(55296L))).multiply(java.math.BigInteger.valueOf(1024L)))).add(((_5_lo).dtor_value()).subtract(java.math.BigInteger.valueOf(56320L))))))));
                s = _in18;
                i = _in19;
                acc = _in20;
                continue TAIL_CALL_START;
              } else {
                dafny.DafnySequence<? extends dafny.CodePoint> _in21 = s;
                java.math.BigInteger _in22 = (_0_j).add(java.math.BigInteger.valueOf(6L));
                dafny.DafnySequence<? extends dafny.CodePoint> _in23 = __default.Keep(_1_run, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt((java.math.BigInteger.valueOf(65533L))))));
                s = _in21;
                i = _in22;
                acc = _in23;
                continue TAIL_CALL_START;
              }
            } else if (((java.math.BigInteger.valueOf(56320L)).compareTo(_4_cp) <= 0) && ((_4_cp).compareTo(java.math.BigInteger.valueOf(57343L)) <= 0)) {
              dafny.DafnySequence<? extends dafny.CodePoint> _in24 = s;
              java.math.BigInteger _in25 = (_0_j).add(java.math.BigInteger.valueOf(6L));
              dafny.DafnySequence<? extends dafny.CodePoint> _in26 = __default.Keep(_1_run, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt((java.math.BigInteger.valueOf(65533L))))));
              s = _in24;
              i = _in25;
              acc = _in26;
              continue TAIL_CALL_START;
            } else {
              dafny.DafnySequence<? extends dafny.CodePoint> _in27 = s;
              java.math.BigInteger _in28 = (_0_j).add(java.math.BigInteger.valueOf(6L));
              dafny.DafnySequence<? extends dafny.CodePoint> _in29 = __default.Keep(_1_run, dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf((int)dafny.Helpers.toInt((_4_cp)))));
              s = _in27;
              i = _in28;
              acc = _in29;
              continue TAIL_CALL_START;
            }
          }
        }
      }
    }
  }
  public static Std.Wrappers.Option<java.math.BigInteger> Frac(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i)
  {
    if (((i).compareTo(java.math.BigInteger.valueOf((s).length())) < 0) && ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('.'))) {
      if ((((i).add(java.math.BigInteger.ONE)).compareTo(java.math.BigInteger.valueOf((s).length())) < 0) && (__default.IsDigit(((dafny.CodePoint)((s).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.ONE)))))).value()))) {
        return Std.Wrappers.Option.<java.math.BigInteger>create_Some(_System.nat._typeDescriptor(), __default.Digits(s, (i).add(java.math.BigInteger.ONE)));
      } else {
        return Std.Wrappers.Option.<java.math.BigInteger>create_None(_System.nat._typeDescriptor());
      }
    } else {
      return Std.Wrappers.Option.<java.math.BigInteger>create_Some(_System.nat._typeDescriptor(), i);
    }
  }
  public static Std.Wrappers.Option<java.math.BigInteger> Exponent(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i)
  {
    if (((i).compareTo(java.math.BigInteger.valueOf((s).length())) < 0) && (((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('e')) || ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('E')))) {
      java.math.BigInteger _0_j = (((((i).add(java.math.BigInteger.ONE)).compareTo(java.math.BigInteger.valueOf((s).length())) < 0) && (((((dafny.CodePoint)((s).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.ONE)))))).value()) == ('+')) || ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt(((i).add(java.math.BigInteger.ONE)))))).value()) == ('-')))) ? ((i).add(java.math.BigInteger.valueOf(2L))) : ((i).add(java.math.BigInteger.ONE)));
      if (((_0_j).compareTo(java.math.BigInteger.valueOf((s).length())) < 0) && (__default.IsDigit(((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_0_j))))).value()))) {
        return Std.Wrappers.Option.<java.math.BigInteger>create_Some(_System.nat._typeDescriptor(), __default.Digits(s, _0_j));
      } else {
        return Std.Wrappers.Option.<java.math.BigInteger>create_None(_System.nat._typeDescriptor());
      }
    } else {
      return Std.Wrappers.Option.<java.math.BigInteger>create_Some(_System.nat._typeDescriptor(), i);
    }
  }
  public static Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> ParseNumber(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i)
  {
    java.math.BigInteger _0_j = ((((i).compareTo(java.math.BigInteger.valueOf((s).length())) < 0) && ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('-'))) ? ((i).add(java.math.BigInteger.ONE)) : (i));
    if (java.util.Objects.equals(_0_j, java.math.BigInteger.valueOf((s).length()))) {
      return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
    } else {
      Std.Wrappers.Option<java.math.BigInteger> _1_k = (((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_0_j))))).value()) == ('0')) ? (Std.Wrappers.Option.<java.math.BigInteger>create_Some(dafny.TypeDescriptor.BIG_INTEGER, (_0_j).add(java.math.BigInteger.ONE))) : (((__default.IsDigit(((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_0_j))))).value())) ? (Std.Wrappers.Option.<java.math.BigInteger>create_Some(dafny.TypeDescriptor.BIG_INTEGER, __default.Digits(s, (_0_j).add(java.math.BigInteger.ONE)))) : (Std.Wrappers.Option.<java.math.BigInteger>create_None(dafny.TypeDescriptor.BIG_INTEGER)))));
      if ((_1_k).is_None()) {
        return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
      } else {
        Std.Wrappers.Option<java.math.BigInteger> _source0 = __default.Frac(s, (_1_k).dtor_value());
        if (_source0.is_None()) {
          return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
        } else {
          java.math.BigInteger _2___mcc_h0 = ((Std.Wrappers.Option_Some<java.math.BigInteger>)_source0)._value;
          java.math.BigInteger _3_f = _2___mcc_h0;
          Std.Wrappers.Option<java.math.BigInteger> _source1 = __default.Exponent(s, _3_f);
          if (_source1.is_None()) {
            return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          } else {
            java.math.BigInteger _4___mcc_h1 = ((Std.Wrappers.Option_Some<java.math.BigInteger>)_source1)._value;
            java.math.BigInteger _5_end = _4___mcc_h1;
            return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_Some(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()), dafny.Tuple2.<Value, java.math.BigInteger>create(Value.create_JNumber((s).subsequence(dafny.Helpers.toInt((i)), dafny.Helpers.toInt((_5_end)))), _5_end));
          }
        }
      }
    }
  }
  public static Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> Literal(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i, dafny.DafnySequence<? extends dafny.CodePoint> word, Value value)
  {
    if ((((i).add(java.math.BigInteger.valueOf((word).length()))).compareTo(java.math.BigInteger.valueOf((s).length())) <= 0) && (((s).subsequence(dafny.Helpers.toInt((i)), dafny.Helpers.toInt(((i).add(java.math.BigInteger.valueOf((word).length())))))).equals(word))) {
      return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_Some(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER), dafny.Tuple2.<Value, java.math.BigInteger>create(value, (i).add(java.math.BigInteger.valueOf((word).length()))));
    } else {
      return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
    }
  }
  public static Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> ParseValue(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i, java.math.BigInteger depth)
  {
    if (java.util.Objects.equals(i, java.math.BigInteger.valueOf((s).length()))) {
      return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
    } else if ((((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('{')) || ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('['))) && ((depth).compareTo(__default.MaxJsonDepth()) >= 0)) {
      return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
    } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('{')) {
      return __default.ParseMembers(s, __default.SkipWs(s, (i).add(java.math.BigInteger.ONE)), (depth).add(java.math.BigInteger.ONE), dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> empty(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), Value._typeDescriptor())), true);
    } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('[')) {
      return __default.ParseItems(s, __default.SkipWs(s, (i).add(java.math.BigInteger.ONE)), (depth).add(java.math.BigInteger.ONE), dafny.DafnySequence.<Value> empty(Value._typeDescriptor()), true);
    } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('"')) {
      Std.Wrappers.Option<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>> _source0 = __default.ParseString(s, (i).add(java.math.BigInteger.ONE), dafny.DafnySequence.<dafny.CodePoint> empty(dafny.TypeDescriptor.UNICODE_CHAR));
      if (_source0.is_None()) {
        return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
      } else {
        dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger> _0___mcc_h0 = ((Std.Wrappers.Option_Some<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>>)_source0)._value;
        dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger> _source1 = _0___mcc_h0;
        dafny.DafnySequence<? extends dafny.CodePoint> _1___mcc_h1 = ((dafny.DafnySequence<? extends dafny.CodePoint>)(java.lang.Object)(((dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>)_source1).dtor__0()));
        java.math.BigInteger _2___mcc_h2 = ((java.math.BigInteger)(java.lang.Object)(((dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>)_source1).dtor__1()));
        java.math.BigInteger _3_j = _2___mcc_h2;
        dafny.DafnySequence<? extends dafny.CodePoint> _4_str = _1___mcc_h1;
        return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_Some(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()), dafny.Tuple2.<Value, java.math.BigInteger>create(Value.create_JString(_4_str), _3_j));
      }
    } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('t')) {
      return __default.Literal(s, i, dafny.DafnySequence.asUnicodeString("true"), Value.create_JBool(true));
    } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('f')) {
      return __default.Literal(s, i, dafny.DafnySequence.asUnicodeString("false"), Value.create_JBool(false));
    } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('n')) {
      return __default.Literal(s, i, dafny.DafnySequence.asUnicodeString("null"), Value.create_JNull());
    } else {
      return __default.ParseNumber(s, i);
    }
  }
  public static Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> ItemsFrom(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i, java.math.BigInteger depth, dafny.DafnySequence<? extends Value> acc, boolean first)
  {
    if (java.util.Objects.equals(i, java.math.BigInteger.valueOf((s).length()))) {
      return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
    } else if ((first) && ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == (']'))) {
      return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_Some(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER), dafny.Tuple2.<Value, java.math.BigInteger>create(Value.create_JArray(acc), (i).add(java.math.BigInteger.ONE)));
    } else {
      Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> _source0 = __default.ParseValue(s, i, depth);
      if (_source0.is_None()) {
        return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
      } else {
        dafny.Tuple2<Value, java.math.BigInteger> _0___mcc_h0 = ((Std.Wrappers.Option_Some<dafny.Tuple2<Value, java.math.BigInteger>>)_source0)._value;
        dafny.Tuple2<Value, java.math.BigInteger> _source1 = _0___mcc_h0;
        Value _1___mcc_h1 = ((Value)(java.lang.Object)(((dafny.Tuple2<Value, java.math.BigInteger>)_source1).dtor__0()));
        java.math.BigInteger _2___mcc_h2 = ((java.math.BigInteger)(java.lang.Object)(((dafny.Tuple2<Value, java.math.BigInteger>)_source1).dtor__1()));
        java.math.BigInteger _3_k = _2___mcc_h2;
        Value _4_v = _1___mcc_h1;
        java.math.BigInteger _5_m = __default.SkipWs(s, _3_k);
        if (java.util.Objects.equals(_5_m, java.math.BigInteger.valueOf((s).length()))) {
          return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
        } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_5_m))))).value()) == (',')) {
          return __default.ItemsFrom(s, __default.SkipWs(s, (_5_m).add(java.math.BigInteger.ONE)), depth, dafny.DafnySequence.<Value>concatenate(acc, dafny.DafnySequence.<Value> of(Value._typeDescriptor(), _4_v)), false);
        } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_5_m))))).value()) == (']')) {
          return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_Some(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER), dafny.Tuple2.<Value, java.math.BigInteger>create(Value.create_JArray(dafny.DafnySequence.<Value>concatenate(acc, dafny.DafnySequence.<Value> of(Value._typeDescriptor(), _4_v))), (_5_m).add(java.math.BigInteger.ONE)));
        } else {
          return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
        }
      }
    }
  }
  public static Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> ParseItems(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i, java.math.BigInteger depth, dafny.DafnySequence<? extends Value> acc, boolean first)
  {
    Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>Default(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
    if(true) {
      Value[] _0_a;
      java.util.function.Function<java.math.BigInteger, Value> _init0 = ((java.util.function.Function<java.math.BigInteger, Value>)(_1___v1_boxed0) -> {
        java.math.BigInteger _1___v1 = ((java.math.BigInteger)(java.lang.Object)(_1___v1_boxed0));
        return Value.create_JNull();
      });
      Value[] _nw0 = (Value[]) Value._typeDescriptor().newArray(dafny.Helpers.toIntChecked((java.math.BigInteger.ZERO), "Java arrays may be no larger than the maximum 32-bit signed int"));
      for (java.math.BigInteger _i0_0 = java.math.BigInteger.ZERO; _i0_0.compareTo(java.math.BigInteger.valueOf(java.lang.reflect.Array.getLength(_nw0))) < 0; _i0_0 = _i0_0.add(java.math.BigInteger.ONE)) {
        _nw0[dafny.Helpers.toInt(_i0_0)] = ((Value)(java.lang.Object)(_init0.apply(_i0_0)));
      }
      _0_a = _nw0;
      java.math.BigInteger _2_n = java.math.BigInteger.ZERO;
      java.math.BigInteger _3_j = java.math.BigInteger.ZERO;
      boolean _4_f;
      java.math.BigInteger _rhs0 = java.math.BigInteger.ZERO;
      java.math.BigInteger _rhs1 = i;
      boolean _rhs2 = first;
      _2_n = _rhs0;
      _3_j = _rhs1;
      _4_f = _rhs2;
      while (true) {
        if (java.util.Objects.equals(_3_j, java.math.BigInteger.valueOf((s).length()))) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          return r;
        }
        if ((_4_f) && ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_3_j))))).value()) == (']'))) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_Some(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER), dafny.Tuple2.<Value, java.math.BigInteger>create(Value.create_JArray(dafny.DafnySequence.<Value>concatenate(acc, dafny.DafnySequence.fromRawArrayRange(Value._typeDescriptor(), (_0_a), 0, dafny.Helpers.toInt((_2_n))))), (_3_j).add(java.math.BigInteger.ONE)));
          return r;
        }
        Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> _5_r;
        _5_r = __default.ParseValue(s, _3_j, depth);
        if ((_5_r).is_None()) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          return r;
        }
        dafny.Tuple2<Value, java.math.BigInteger> _let_tmp_rhs0 = (_5_r).dtor_value();
        Value _6_v = ((Value)(java.lang.Object)(((dafny.Tuple2<Value, java.math.BigInteger>)_let_tmp_rhs0).dtor__0()));
        java.math.BigInteger _7_k = ((java.math.BigInteger)(java.lang.Object)(((dafny.Tuple2<Value, java.math.BigInteger>)_let_tmp_rhs0).dtor__1()));
        java.math.BigInteger _8_m = java.math.BigInteger.ZERO;
        _8_m = __default.SkipWs(s, _7_k);
        if (java.util.Objects.equals(_8_m, java.math.BigInteger.valueOf((s).length()))) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          return r;
        }
        if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_8_m))))).value()) == (']')) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_Some(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()), dafny.Tuple2.<Value, java.math.BigInteger>create(Value.create_JArray(dafny.DafnySequence.<Value>concatenate(dafny.DafnySequence.<Value>concatenate(acc, dafny.DafnySequence.fromRawArrayRange(Value._typeDescriptor(), (_0_a), 0, dafny.Helpers.toInt((_2_n)))), dafny.DafnySequence.<Value> of(Value._typeDescriptor(), _6_v))), (_8_m).add(java.math.BigInteger.ONE)));
          return r;
        }
        if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_8_m))))).value()) != (',')) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          return r;
        }
        Object _out0;
        _out0 = __default.<Value>Append(Value._typeDescriptor(), _0_a, _2_n, _6_v);
        _0_a = ((Value[])(java.lang.Object)(_out0));
        java.math.BigInteger _rhs3 = (_2_n).add(java.math.BigInteger.ONE);
        java.math.BigInteger _rhs4 = __default.SkipWs(s, (_8_m).add(java.math.BigInteger.ONE));
        boolean _rhs5 = false;
        _2_n = _rhs3;
        _3_j = _rhs4;
        _4_f = _rhs5;
      }
    }
    return r;
  }
  public static Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> MembersFrom(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i, java.math.BigInteger depth, dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> acc, boolean first)
  {
    if (java.util.Objects.equals(i, java.math.BigInteger.valueOf((s).length()))) {
      return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
    } else if ((first) && ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) == ('}'))) {
      return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_Some(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER), dafny.Tuple2.<Value, java.math.BigInteger>create(Value.create_JObject(acc), (i).add(java.math.BigInteger.ONE)));
    } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((i))))).value()) != ('"')) {
      return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
    } else {
      Std.Wrappers.Option<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>> _source0 = __default.ParseString(s, (i).add(java.math.BigInteger.ONE), dafny.DafnySequence.<dafny.CodePoint> empty(dafny.TypeDescriptor.UNICODE_CHAR));
      if (_source0.is_None()) {
        return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
      } else {
        dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger> _0___mcc_h0 = ((Std.Wrappers.Option_Some<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>>)_source0)._value;
        dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger> _source1 = _0___mcc_h0;
        dafny.DafnySequence<? extends dafny.CodePoint> _1___mcc_h1 = ((dafny.DafnySequence<? extends dafny.CodePoint>)(java.lang.Object)(((dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>)_source1).dtor__0()));
        java.math.BigInteger _2___mcc_h2 = ((java.math.BigInteger)(java.lang.Object)(((dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>)_source1).dtor__1()));
        java.math.BigInteger _3_k = _2___mcc_h2;
        dafny.DafnySequence<? extends dafny.CodePoint> _4_name = _1___mcc_h1;
        java.math.BigInteger _5_c = __default.SkipWs(s, _3_k);
        if ((java.util.Objects.equals(_5_c, java.math.BigInteger.valueOf((s).length()))) || ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_5_c))))).value()) != (':'))) {
          return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
        } else {
          Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> _source2 = __default.ParseValue(s, __default.SkipWs(s, (_5_c).add(java.math.BigInteger.ONE)), depth);
          if (_source2.is_None()) {
            return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
          } else {
            dafny.Tuple2<Value, java.math.BigInteger> _6___mcc_h3 = ((Std.Wrappers.Option_Some<dafny.Tuple2<Value, java.math.BigInteger>>)_source2)._value;
            dafny.Tuple2<Value, java.math.BigInteger> _source3 = _6___mcc_h3;
            Value _7___mcc_h4 = ((Value)(java.lang.Object)(((dafny.Tuple2<Value, java.math.BigInteger>)_source3).dtor__0()));
            java.math.BigInteger _8___mcc_h5 = ((java.math.BigInteger)(java.lang.Object)(((dafny.Tuple2<Value, java.math.BigInteger>)_source3).dtor__1()));
            java.math.BigInteger _9_k2 = _8___mcc_h5;
            Value _10_v = _7___mcc_h4;
            java.math.BigInteger _11_m = __default.SkipWs(s, _9_k2);
            if (java.util.Objects.equals(_11_m, java.math.BigInteger.valueOf((s).length()))) {
              return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
            } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_11_m))))).value()) == (',')) {
              return __default.MembersFrom(s, __default.SkipWs(s, (_11_m).add(java.math.BigInteger.ONE)), depth, dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>>concatenate(acc, dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> of(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), Value._typeDescriptor()), dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>create(_4_name, _10_v))), false);
            } else if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_11_m))))).value()) == ('}')) {
              return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_Some(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER), dafny.Tuple2.<Value, java.math.BigInteger>create(Value.create_JObject(dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>>concatenate(acc, dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> of(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), Value._typeDescriptor()), dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>create(_4_name, _10_v)))), (_11_m).add(java.math.BigInteger.ONE)));
            } else {
              return Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER));
            }
          }
        }
      }
    }
  }
  public static Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> ParseMembers(dafny.DafnySequence<? extends dafny.CodePoint> s, java.math.BigInteger i, java.math.BigInteger depth, dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> acc, boolean first)
  {
    Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>Default(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
    if(true) {
      dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>[] _0_a;
      java.util.function.Function<java.math.BigInteger, dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> _init0 = ((java.util.function.Function<java.math.BigInteger, dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>>)(_1___v2_boxed0) -> {
        java.math.BigInteger _1___v2 = ((java.math.BigInteger)(java.lang.Object)(_1___v2_boxed0));
        return dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>create(dafny.DafnySequence.asUnicodeString(""), Value.create_JNull());
      });
      dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>[] _nw0 = (dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>[]) dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), Value._typeDescriptor()).newArray(dafny.Helpers.toIntChecked((java.math.BigInteger.ZERO), "Java arrays may be no larger than the maximum 32-bit signed int"));
      for (java.math.BigInteger _i0_0 = java.math.BigInteger.ZERO; _i0_0.compareTo(java.math.BigInteger.valueOf(java.lang.reflect.Array.getLength(_nw0))) < 0; _i0_0 = _i0_0.add(java.math.BigInteger.ONE)) {
        _nw0[dafny.Helpers.toInt(_i0_0)] = ((dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>)(java.lang.Object)(_init0.apply(_i0_0)));
      }
      _0_a = _nw0;
      java.math.BigInteger _2_n = java.math.BigInteger.ZERO;
      java.math.BigInteger _3_j = java.math.BigInteger.ZERO;
      boolean _4_f;
      java.math.BigInteger _rhs0 = java.math.BigInteger.ZERO;
      java.math.BigInteger _rhs1 = i;
      boolean _rhs2 = first;
      _2_n = _rhs0;
      _3_j = _rhs1;
      _4_f = _rhs2;
      while (true) {
        if (java.util.Objects.equals(_3_j, java.math.BigInteger.valueOf((s).length()))) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          return r;
        }
        if ((_4_f) && ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_3_j))))).value()) == ('}'))) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_Some(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), dafny.TypeDescriptor.BIG_INTEGER), dafny.Tuple2.<Value, java.math.BigInteger>create(Value.create_JObject(dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>>concatenate(acc, dafny.DafnySequence.fromRawArrayRange(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), Value._typeDescriptor()), (_0_a), 0, dafny.Helpers.toInt((_2_n))))), (_3_j).add(java.math.BigInteger.ONE)));
          return r;
        }
        if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_3_j))))).value()) != ('"')) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          return r;
        }
        Std.Wrappers.Option<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>> _5_rn;
        _5_rn = __default.ParseString(s, (_3_j).add(java.math.BigInteger.ONE), dafny.DafnySequence.<dafny.CodePoint> empty(dafny.TypeDescriptor.UNICODE_CHAR));
        if ((_5_rn).is_None()) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          return r;
        }
        dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger> _let_tmp_rhs0 = (_5_rn).dtor_value();
        dafny.DafnySequence<? extends dafny.CodePoint> _6_name = ((dafny.DafnySequence<? extends dafny.CodePoint>)(java.lang.Object)(((dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>)_let_tmp_rhs0).dtor__0()));
        java.math.BigInteger _7_k = ((java.math.BigInteger)(java.lang.Object)(((dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, java.math.BigInteger>)_let_tmp_rhs0).dtor__1()));
        java.math.BigInteger _8_c = java.math.BigInteger.ZERO;
        _8_c = __default.SkipWs(s, _7_k);
        if ((java.util.Objects.equals(_8_c, java.math.BigInteger.valueOf((s).length()))) || ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_8_c))))).value()) != (':'))) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          return r;
        }
        Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> _9_r;
        _9_r = __default.ParseValue(s, __default.SkipWs(s, (_8_c).add(java.math.BigInteger.ONE)), depth);
        if ((_9_r).is_None()) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          return r;
        }
        dafny.Tuple2<Value, java.math.BigInteger> _let_tmp_rhs1 = (_9_r).dtor_value();
        Value _10_v = ((Value)(java.lang.Object)(((dafny.Tuple2<Value, java.math.BigInteger>)_let_tmp_rhs1).dtor__0()));
        java.math.BigInteger _11_k2 = ((java.math.BigInteger)(java.lang.Object)(((dafny.Tuple2<Value, java.math.BigInteger>)_let_tmp_rhs1).dtor__1()));
        java.math.BigInteger _12_m = java.math.BigInteger.ZERO;
        _12_m = __default.SkipWs(s, _11_k2);
        if (java.util.Objects.equals(_12_m, java.math.BigInteger.valueOf((s).length()))) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          return r;
        }
        if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_12_m))))).value()) == ('}')) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_Some(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()), dafny.Tuple2.<Value, java.math.BigInteger>create(Value.create_JObject(dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>>concatenate(dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>>concatenate(acc, dafny.DafnySequence.fromRawArrayRange(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), Value._typeDescriptor()), (_0_a), 0, dafny.Helpers.toInt((_2_n)))), dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> of(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), Value._typeDescriptor()), dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>create(_6_name, _10_v)))), (_12_m).add(java.math.BigInteger.ONE)));
          return r;
        }
        if ((((dafny.CodePoint)((s).select(dafny.Helpers.toInt((_12_m))))).value()) != (',')) {
          r = Std.Wrappers.Option.<dafny.Tuple2<Value, java.math.BigInteger>>create_None(dafny.Tuple2.<Value, java.math.BigInteger>_typeDescriptor(Value._typeDescriptor(), _System.nat._typeDescriptor()));
          return r;
        }
        Object _out0;
        _out0 = __default.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>>Append(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), Value._typeDescriptor()), _0_a, _2_n, dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, Value>create(_6_name, _10_v));
        _0_a = ((dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>[])(java.lang.Object)(_out0));
        java.math.BigInteger _rhs3 = (_2_n).add(java.math.BigInteger.ONE);
        java.math.BigInteger _rhs4 = __default.SkipWs(s, (_12_m).add(java.math.BigInteger.ONE));
        boolean _rhs5 = false;
        _2_n = _rhs3;
        _3_j = _rhs4;
        _4_f = _rhs5;
      }
    }
    return r;
  }
  public static <__T> java.lang.Object Append(dafny.TypeDescriptor<__T> _td___T, java.lang.Object a, java.math.BigInteger n, __T v)
  {
    java.lang.Object b = (java.lang.Object)_td___T.newArray(0);
    if(true) {
      if ((n).compareTo(java.math.BigInteger.valueOf(java.lang.reflect.Array.getLength((a)))) < 0) {
        _td___T.setArrayElement((a), dafny.Helpers.toInt(((n)).intValue()), v);
        b = a;
        return b;
      }
      java.util.function.Function<java.math.BigInteger, __T> _init0 = ((dafny.Function3<java.math.BigInteger, java.lang.Object, __T, java.util.function.Function<java.math.BigInteger, __T>>)(_0_n, _1_a, _2_v) -> {return ((java.util.function.Function<java.math.BigInteger, __T>)(_3_k_boxed0) -> {
        java.math.BigInteger _3_k = ((java.math.BigInteger)(java.lang.Object)(_3_k_boxed0));
        return ((((_3_k).signum() != -1) && ((_3_k).compareTo(_0_n) < 0)) ? (_td___T.getArrayElement((_1_a), (dafny.Helpers.toInt((_3_k))))) : (_2_v));
      });}).apply(n, a, v);
      java.lang.Object _nw0 = (java.lang.Object) _td___T.newArray(dafny.Helpers.toIntChecked((((java.math.BigInteger.valueOf(2L)).multiply(n)).add(java.math.BigInteger.ONE)), "Java arrays may be no larger than the maximum 32-bit signed int"));
      for (java.math.BigInteger _i0_0 = java.math.BigInteger.ZERO; _i0_0.compareTo(java.math.BigInteger.valueOf(java.lang.reflect.Array.getLength(_nw0))) < 0; _i0_0 = _i0_0.add(java.math.BigInteger.ONE)) {
        _td___T.setArrayElement(_nw0, dafny.Helpers.toInt(_i0_0), ((__T)(java.lang.Object)(_init0.apply(_i0_0))));
      }
      b = _nw0;
    }
    return b;
  }
  public static Std.Wrappers.Option<Value> ParseJson(dafny.DafnySequence<? extends dafny.CodePoint> s) {
    Std.Wrappers.Option<dafny.Tuple2<Value, java.math.BigInteger>> _source0 = __default.ParseValue(s, __default.SkipWs(s, java.math.BigInteger.ZERO), java.math.BigInteger.ZERO);
    if (_source0.is_None()) {
      return Std.Wrappers.Option.<Value>create_None(Value._typeDescriptor());
    } else {
      dafny.Tuple2<Value, java.math.BigInteger> _0___mcc_h0 = ((Std.Wrappers.Option_Some<dafny.Tuple2<Value, java.math.BigInteger>>)_source0)._value;
      dafny.Tuple2<Value, java.math.BigInteger> _source1 = _0___mcc_h0;
      Value _1___mcc_h1 = ((Value)(java.lang.Object)(((dafny.Tuple2<Value, java.math.BigInteger>)_source1).dtor__0()));
      java.math.BigInteger _2___mcc_h2 = ((java.math.BigInteger)(java.lang.Object)(((dafny.Tuple2<Value, java.math.BigInteger>)_source1).dtor__1()));
      java.math.BigInteger _3_j = _2___mcc_h2;
      Value _4_v = _1___mcc_h1;
      if (java.util.Objects.equals(__default.SkipWs(s, _3_j), java.math.BigInteger.valueOf((s).length()))) {
        return Std.Wrappers.Option.<Value>create_Some(Value._typeDescriptor(), _4_v);
      } else {
        return Std.Wrappers.Option.<Value>create_None(Value._typeDescriptor());
      }
    }
  }
  public static Std.Wrappers.Option<Value> Member(dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> members, dafny.DafnySequence<? extends dafny.CodePoint> name)
  {
    return __default.MemberFrom(members, java.math.BigInteger.valueOf((members).length()), name);
  }
  public static Std.Wrappers.Option<Value> MemberFrom(dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> members, java.math.BigInteger n, dafny.DafnySequence<? extends dafny.CodePoint> name)
  {
    TAIL_CALL_START: while (true) {
      if ((n).signum() == 0) {
        return Std.Wrappers.Option.<Value>create_None(Value._typeDescriptor());
      } else if (((((dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>)(java.lang.Object)((members).select(dafny.Helpers.toInt(((n).subtract(java.math.BigInteger.ONE))))))).dtor__0()).equals(name)) {
        return Std.Wrappers.Option.<Value>create_Some(Value._typeDescriptor(), (((dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>)(java.lang.Object)((members).select(dafny.Helpers.toInt(((n).subtract(java.math.BigInteger.ONE))))))).dtor__1());
      } else {
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> _in0 = members;
        java.math.BigInteger _in1 = (n).subtract(java.math.BigInteger.ONE);
        dafny.DafnySequence<? extends dafny.CodePoint> _in2 = name;
        members = _in0;
        n = _in1;
        name = _in2;
        continue TAIL_CALL_START;
      }
    }
  }
  public static Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>> StringMember(dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> members, dafny.DafnySequence<? extends dafny.CodePoint> name)
  {
    Std.Wrappers.Option<Value> _source0 = __default.Member(members, name);
    if (_source0.is_None()) {
      return Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR));
    } else {
      Value _0___mcc_h0 = ((Std.Wrappers.Option_Some<Value>)_source0)._value;
      Value _source1 = _0___mcc_h0;
      if (_source1.is_JNull()) {
        return Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR));
      } else if (_source1.is_JBool()) {
        boolean _1___mcc_h2 = ((Kit.Json.Value_JBool)_source1)._b;
        return Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR));
      } else if (_source1.is_JNumber()) {
        dafny.DafnySequence<? extends dafny.CodePoint> _2___mcc_h4 = ((Kit.Json.Value_JNumber)_source1)._raw;
        return Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR));
      } else if (_source1.is_JString()) {
        dafny.DafnySequence<? extends dafny.CodePoint> _3___mcc_h6 = ((Kit.Json.Value_JString)_source1)._s;
        dafny.DafnySequence<? extends dafny.CodePoint> _4_v = _3___mcc_h6;
        return Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_Some(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), _4_v);
      } else if (_source1.is_JArray()) {
        dafny.DafnySequence<? extends Value> _5___mcc_h8 = ((Kit.Json.Value_JArray)_source1)._items;
        return Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR));
      } else {
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> _6___mcc_h10 = ((Kit.Json.Value_JObject)_source1)._members;
        return Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR));
      }
    }
  }
  public static dafny.DafnySequence<? extends dafny.CodePoint> Escape(dafny.DafnySequence<? extends dafny.CodePoint> s) {
    dafny.DafnySequence<? extends dafny.CodePoint> _0___accumulator = dafny.DafnySequence.<dafny.CodePoint> empty(dafny.TypeDescriptor.UNICODE_CHAR);
    TAIL_CALL_START: while (true) {
      if ((java.math.BigInteger.valueOf((s).length())).signum() == 0) {
        return dafny.DafnySequence.<dafny.CodePoint>concatenate(_0___accumulator, dafny.DafnySequence.<dafny.CodePoint> empty(dafny.TypeDescriptor.UNICODE_CHAR));
      } else {
        int _1_c = ((dafny.CodePoint)((s).select(dafny.Helpers.toInt((java.math.BigInteger.ZERO))))).value();
        _0___accumulator = dafny.DafnySequence.<dafny.CodePoint>concatenate(_0___accumulator, (((_1_c) == ('"')) ? (dafny.DafnySequence.asUnicodeString("\\\"")) : ((((_1_c) == ('\\')) ? (dafny.DafnySequence.asUnicodeString("\\\\")) : ((((java.math.BigInteger.valueOf(_1_c)).compareTo(java.math.BigInteger.valueOf(32L)) < 0) ? (dafny.DafnySequence.<dafny.CodePoint>concatenate(dafny.DafnySequence.asUnicodeString("\\u00"), dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf(((dafny.CodePoint)((Kit.Hex.__default.HexDigits()).select(dafny.Helpers.toInt((dafny.DafnyEuclidean.EuclideanDivision(java.math.BigInteger.valueOf(_1_c), java.math.BigInteger.valueOf(16L))))))).value()), dafny.CodePoint.valueOf(((dafny.CodePoint)((Kit.Hex.__default.HexDigits()).select(dafny.Helpers.toInt((dafny.DafnyEuclidean.EuclideanModulus(java.math.BigInteger.valueOf(_1_c), java.math.BigInteger.valueOf(16L))))))).value())))) : (dafny.DafnySequence.<dafny.CodePoint> of(dafny.TypeDescriptor.UNICODE_CHAR, dafny.CodePoint.valueOf(_1_c)))))))));
        dafny.DafnySequence<? extends dafny.CodePoint> _in0 = (s).drop(java.math.BigInteger.ONE);
        s = _in0;
        continue TAIL_CALL_START;
      }
    }
  }
  public static java.math.BigInteger MaxJsonStringChars()
  {
    return java.math.BigInteger.valueOf(1024L);
  }
  public static java.math.BigInteger MaxJsonDepth()
  {
    return java.math.BigInteger.valueOf(64L);
  }
  @Override
  public java.lang.String toString() {
    return "Kit.Json._default";
  }
}
