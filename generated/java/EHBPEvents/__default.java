// Class __default
// Dafny class __default compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public class __default {
  public __default() {
  }
  public static boolean EndsExchange(Action a) {
    return (((((a).is_Fail()) || ((a).is_Finished())) || ((a).is_Passthrough())) || ((a).is_Discovered())) || ((a).is_Close());
  }
  public static boolean Ends(dafny.DafnySequence<? extends Action> acts) {
    return ((java.util.function.Function<dafny.DafnySequence<? extends Action>, Boolean>)(_0_acts) -> {return dafny.Helpers.Quantifier(dafny.Helpers.IntegerRange(java.math.BigInteger.ZERO, java.math.BigInteger.valueOf((_0_acts).length())), false, ((_exists_var_0_boxed0) -> {
      java.math.BigInteger _exists_var_0 = ((java.math.BigInteger)(java.lang.Object)(_exists_var_0_boxed0));
      java.math.BigInteger _1_i = (java.math.BigInteger)_exists_var_0;
      return (((_1_i).signum() != -1) && ((_1_i).compareTo(java.math.BigInteger.valueOf((_0_acts).length())) < 0)) && (__default.EndsExchange(((Action)(java.lang.Object)((_0_acts).select(dafny.Helpers.toInt((_1_i)))))));
    }));}).apply(acts);
  }
  public static boolean NoClear(dafny.DafnySequence<? extends Action> acts) {
    return ((java.util.function.Function<dafny.DafnySequence<? extends Action>, Boolean>)(_0_acts) -> {return dafny.Helpers.Quantifier(dafny.Helpers.IntegerRange(java.math.BigInteger.ZERO, java.math.BigInteger.valueOf((_0_acts).length())), true, ((_forall_var_0_boxed0) -> {
      java.math.BigInteger _forall_var_0 = ((java.math.BigInteger)(java.lang.Object)(_forall_var_0_boxed0));
      java.math.BigInteger _1_i = (java.math.BigInteger)_forall_var_0;
      return !(((_1_i).signum() != -1) && ((_1_i).compareTo(java.math.BigInteger.valueOf((_0_acts).length())) < 0)) || (!((((Action)(java.lang.Object)((_0_acts).select(dafny.Helpers.toInt((_1_i)))))).is_ClearToken()));
    }));}).apply(acts);
  }
  public static boolean ClearsOnce(dafny.DafnySequence<? extends Action> acts, long g)
  {
    return ((dafny.Function2<dafny.DafnySequence<? extends Action>, java.lang.Long, Boolean>)(_0_acts, __1_g0) -> {long _1_g = ((long)(java.lang.Object)(__1_g0));
    return dafny.Helpers.Quantifier(dafny.Helpers.IntegerRange(java.math.BigInteger.ZERO, java.math.BigInteger.valueOf((_0_acts).length())), false, ((_exists_var_0_boxed0) -> {
      java.math.BigInteger _exists_var_0 = ((java.math.BigInteger)(java.lang.Object)(_exists_var_0_boxed0));
      java.math.BigInteger _2_i = (java.math.BigInteger)_exists_var_0;
      return ((((_2_i).signum() != -1) && ((_2_i).compareTo(java.math.BigInteger.valueOf((_0_acts).length())) < 0)) && (java.util.Objects.equals(((Action)(java.lang.Object)((_0_acts).select(dafny.Helpers.toInt((_2_i))))), Action.create_ClearToken(_1_g)))) && (((dafny.Function2<dafny.DafnySequence<? extends Action>, java.math.BigInteger, Boolean>)(_3_acts, _4_i) -> {return dafny.Helpers.Quantifier(dafny.Helpers.IntegerRange(java.math.BigInteger.ZERO, java.math.BigInteger.valueOf((_3_acts).length())), true, ((_forall_var_0_boxed0) -> {
        java.math.BigInteger _forall_var_0 = ((java.math.BigInteger)(java.lang.Object)(_forall_var_0_boxed0));
        java.math.BigInteger _5_j = (java.math.BigInteger)_forall_var_0;
        return !((((_5_j).signum() != -1) && ((_5_j).compareTo(java.math.BigInteger.valueOf((_3_acts).length())) < 0)) && (!java.util.Objects.equals(_5_j, _4_i))) || (!((((Action)(java.lang.Object)((_3_acts).select(dafny.Helpers.toInt((_5_j)))))).is_ClearToken()));
      }));}).apply(_0_acts, _2_i));
    }));}).apply(acts, g);
  }
  public static boolean NoEmit(dafny.DafnySequence<? extends Action> acts) {
    return ((java.util.function.Function<dafny.DafnySequence<? extends Action>, Boolean>)(_0_acts) -> {return dafny.Helpers.Quantifier(dafny.Helpers.IntegerRange(java.math.BigInteger.ZERO, java.math.BigInteger.valueOf((_0_acts).length())), true, ((_forall_var_0_boxed0) -> {
      java.math.BigInteger _forall_var_0 = ((java.math.BigInteger)(java.lang.Object)(_forall_var_0_boxed0));
      java.math.BigInteger _1_i = (java.math.BigInteger)_forall_var_0;
      return !(((_1_i).signum() != -1) && ((_1_i).compareTo(java.math.BigInteger.valueOf((_0_acts).length())) < 0)) || (!((((Action)(java.lang.Object)((_0_acts).select(dafny.Helpers.toInt((_1_i)))))).is_EmitPlaintext()));
    }));}).apply(acts);
  }
  public static Kind KindOf(Action a) {
    Action _source0 = a;
    if (_source0.is_BeginSession()) {
      return Kind.create_KSession();
    } else if (_source0.is_PublishToken()) {
      long _0___mcc_h0 = ((EHBPEvents.Action_PublishToken)_source0)._generation;
      dafny.DafnySequence<? extends java.lang.Byte> _1___mcc_h1 = ((EHBPEvents.Action_PublishToken)_source0)._exportedSecret;
      dafny.DafnySequence<? extends java.lang.Byte> _2___mcc_h2 = ((EHBPEvents.Action_PublishToken)_source0)._requestEnc;
      return Kind.create_KSession();
    } else if (_source0.is_ClearToken()) {
      long _3___mcc_h3 = ((EHBPEvents.Action_ClearToken)_source0)._generation;
      return Kind.create_KSession();
    } else if (_source0.is_RandomBytes()) {
      java.math.BigInteger _4___mcc_h4 = ((EHBPEvents.Action_RandomBytes)_source0)._length;
      return Kind.create_KCrypto();
    } else if (_source0.is_X25519()) {
      dafny.DafnySequence<? extends java.lang.Byte> _5___mcc_h5 = ((EHBPEvents.Action_X25519)_source0)._scalar;
      dafny.DafnySequence<? extends java.lang.Byte> _6___mcc_h6 = ((EHBPEvents.Action_X25519)_source0)._point;
      return Kind.create_KCrypto();
    } else if (_source0.is_HmacSha256()) {
      dafny.DafnySequence<? extends java.lang.Byte> _7___mcc_h7 = ((EHBPEvents.Action_HmacSha256)_source0)._key;
      dafny.DafnySequence<? extends java.lang.Byte> _8___mcc_h8 = ((EHBPEvents.Action_HmacSha256)_source0)._data;
      return Kind.create_KCrypto();
    } else if (_source0.is_AeadSeal()) {
      dafny.DafnySequence<? extends java.lang.Byte> _9___mcc_h9 = ((EHBPEvents.Action_AeadSeal)_source0)._key;
      dafny.DafnySequence<? extends java.lang.Byte> _10___mcc_h10 = ((EHBPEvents.Action_AeadSeal)_source0)._nonce;
      dafny.DafnySequence<? extends java.lang.Byte> _11___mcc_h11 = ((EHBPEvents.Action_AeadSeal)_source0)._plaintext;
      return Kind.create_KCrypto();
    } else if (_source0.is_AeadOpen()) {
      dafny.DafnySequence<? extends java.lang.Byte> _12___mcc_h12 = ((EHBPEvents.Action_AeadOpen)_source0)._key;
      dafny.DafnySequence<? extends java.lang.Byte> _13___mcc_h13 = ((EHBPEvents.Action_AeadOpen)_source0)._nonce;
      dafny.DafnySequence<? extends java.lang.Byte> _14___mcc_h14 = ((EHBPEvents.Action_AeadOpen)_source0)._ciphertext;
      return Kind.create_KCrypto();
    } else if (_source0.is_Send()) {
      dafny.DafnySequence<? extends dafny.CodePoint> _15___mcc_h15 = ((EHBPEvents.Action_Send)_source0)._verb;
      dafny.DafnySequence<? extends dafny.CodePoint> _16___mcc_h16 = ((EHBPEvents.Action_Send)_source0)._url;
      dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _17___mcc_h17 = ((EHBPEvents.Action_Send)_source0)._headers;
      boolean _18___mcc_h18 = ((EHBPEvents.Action_Send)_source0)._hasBody;
      return Kind.create_KHttp();
    } else if (_source0.is_Write()) {
      dafny.DafnySequence<? extends java.lang.Byte> _19___mcc_h19 = ((EHBPEvents.Action_Write)_source0)._data;
      BodyEnd _20___mcc_h20 = ((EHBPEvents.Action_Write)_source0)._end;
      return Kind.create_KHttp();
    } else if (_source0.is_Read()) {
      Stream _21___mcc_h21 = ((EHBPEvents.Action_Read)_source0)._stream;
      return Kind.create_KHttp();
    } else if (_source0.is_Close()) {
      Stream _22___mcc_h22 = ((EHBPEvents.Action_Close)_source0)._stream;
      return Kind.create_KHttp();
    } else if (_source0.is_EmitPlaintext()) {
      dafny.DafnySequence<? extends java.lang.Byte> _23___mcc_h23 = ((EHBPEvents.Action_EmitPlaintext)_source0)._data;
      return Kind.create_KHttp();
    } else if (_source0.is_Passthrough()) {
      java.math.BigInteger _24___mcc_h24 = ((EHBPEvents.Action_Passthrough)_source0)._status;
      dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _25___mcc_h25 = ((EHBPEvents.Action_Passthrough)_source0)._headers;
      dafny.DafnySequence<? extends java.lang.Byte> _26___mcc_h26 = ((EHBPEvents.Action_Passthrough)_source0)._prefix;
      return Kind.create_KTerminal();
    } else if (_source0.is_Done()) {
      java.math.BigInteger _27___mcc_h27 = ((EHBPEvents.Action_Done)_source0)._status;
      dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _28___mcc_h28 = ((EHBPEvents.Action_Done)_source0)._headers;
      return Kind.create_KTerminal();
    } else if (_source0.is_Finished()) {
      return Kind.create_KTerminal();
    } else if (_source0.is_Discovered()) {
      dafny.DafnySequence<? extends java.lang.Byte> _29___mcc_h29 = ((EHBPEvents.Action_Discovered)_source0)._publicKey;
      return Kind.create_KTerminal();
    } else {
      EHBP.Code _30___mcc_h30 = ((EHBPEvents.Action_Fail)_source0)._code;
      dafny.DafnySequence<? extends dafny.CodePoint> _31___mcc_h31 = ((EHBPEvents.Action_Fail)_source0)._message;
      return Kind.create_KTerminal();
    }
  }
  public static Performed PerformCrypto(Crypto c, Action a)
  {
    Performed r = Performed.Default();
    if(true) {
      Action _source0 = a;
      if (_source0.is_RandomBytes()) {
        java.math.BigInteger _0___mcc_h4 = ((EHBPEvents.Action_RandomBytes)_source0)._length;
        java.math.BigInteger _1_length = _0___mcc_h4;
        dafny.DafnySequence<? extends java.lang.Byte> _2_data;
        dafny.DafnySequence<? extends java.lang.Byte> _out0;
        _out0 = (c).RandomBytes(_1_length);
        _2_data = _out0;
        r = Performed.create_Got(Event.create_RandomResult(_2_data));
        return r;
      } else if (_source0.is_X25519()) {
        dafny.DafnySequence<? extends java.lang.Byte> _3___mcc_h5 = ((EHBPEvents.Action_X25519)_source0)._scalar;
        dafny.DafnySequence<? extends java.lang.Byte> _4___mcc_h6 = ((EHBPEvents.Action_X25519)_source0)._point;
        dafny.DafnySequence<? extends java.lang.Byte> _5_point = _4___mcc_h6;
        dafny.DafnySequence<? extends java.lang.Byte> _6_scalar = _3___mcc_h5;
        dafny.DafnySequence<? extends java.lang.Byte> _7_shared;
        dafny.DafnySequence<? extends java.lang.Byte> _out1;
        _out1 = (c).X25519(_6_scalar, _5_point);
        _7_shared = _out1;
        r = Performed.create_Got(Event.create_X25519Result(_7_shared));
        return r;
      } else if (_source0.is_HmacSha256()) {
        dafny.DafnySequence<? extends java.lang.Byte> _8___mcc_h7 = ((EHBPEvents.Action_HmacSha256)_source0)._key;
        dafny.DafnySequence<? extends java.lang.Byte> _9___mcc_h8 = ((EHBPEvents.Action_HmacSha256)_source0)._data;
        dafny.DafnySequence<? extends java.lang.Byte> _10_data = _9___mcc_h8;
        dafny.DafnySequence<? extends java.lang.Byte> _11_key = _8___mcc_h7;
        dafny.DafnySequence<? extends java.lang.Byte> _12_mac;
        dafny.DafnySequence<? extends java.lang.Byte> _out2;
        _out2 = (c).HmacSha256(_11_key, _10_data);
        _12_mac = _out2;
        r = Performed.create_Got(Event.create_HmacResult(_12_mac));
        return r;
      } else if (_source0.is_AeadSeal()) {
        dafny.DafnySequence<? extends java.lang.Byte> _13___mcc_h9 = ((EHBPEvents.Action_AeadSeal)_source0)._key;
        dafny.DafnySequence<? extends java.lang.Byte> _14___mcc_h10 = ((EHBPEvents.Action_AeadSeal)_source0)._nonce;
        dafny.DafnySequence<? extends java.lang.Byte> _15___mcc_h11 = ((EHBPEvents.Action_AeadSeal)_source0)._plaintext;
        dafny.DafnySequence<? extends java.lang.Byte> _16_plaintext = _15___mcc_h11;
        dafny.DafnySequence<? extends java.lang.Byte> _17_nonce = _14___mcc_h10;
        dafny.DafnySequence<? extends java.lang.Byte> _18_key = _13___mcc_h9;
        dafny.DafnySequence<? extends java.lang.Byte> _19_ciphertext;
        dafny.DafnySequence<? extends java.lang.Byte> _out3;
        _out3 = (c).AeadSeal(_18_key, _17_nonce, _16_plaintext);
        _19_ciphertext = _out3;
        r = Performed.create_Got(Event.create_AeadSealResult(_19_ciphertext));
        return r;
      } else {
        dafny.DafnySequence<? extends java.lang.Byte> _20___mcc_h12 = ((EHBPEvents.Action_AeadOpen)_source0)._key;
        dafny.DafnySequence<? extends java.lang.Byte> _21___mcc_h13 = ((EHBPEvents.Action_AeadOpen)_source0)._nonce;
        dafny.DafnySequence<? extends java.lang.Byte> _22___mcc_h14 = ((EHBPEvents.Action_AeadOpen)_source0)._ciphertext;
        dafny.DafnySequence<? extends java.lang.Byte> _23_ciphertext = _22___mcc_h14;
        dafny.DafnySequence<? extends java.lang.Byte> _24_nonce = _21___mcc_h13;
        dafny.DafnySequence<? extends java.lang.Byte> _25_key = _20___mcc_h12;
        boolean _26_ok;
        dafny.DafnySequence<? extends java.lang.Byte> _27_plaintext;
        boolean _out4;
        dafny.DafnySequence<? extends java.lang.Byte> _out5;
        dafny.Tuple2<Boolean, dafny.DafnySequence<? extends java.lang.Byte>> _outcollector0 = (c).AeadOpen(_25_key, _24_nonce, _23_ciphertext);
        _out4 = (boolean) (Object) _outcollector0.dtor__0();
        _out5 = (dafny.DafnySequence<? extends java.lang.Byte>) (Object) _outcollector0.dtor__1();
        _26_ok = _out4;
        _27_plaintext = _out5;
        r = Performed.create_Got(Event.create_AeadOpenResult(_26_ok, _27_plaintext));
        return r;
      }
    }
    return r;
  }
  public static Performed PerformHttp(Http h, Action a)
  {
    Performed r = Performed.Default();
    if(true) {
      Action _source0 = a;
      if (_source0.is_Send()) {
        dafny.DafnySequence<? extends dafny.CodePoint> _0___mcc_h15 = ((EHBPEvents.Action_Send)_source0)._verb;
        dafny.DafnySequence<? extends dafny.CodePoint> _1___mcc_h16 = ((EHBPEvents.Action_Send)_source0)._url;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _2___mcc_h17 = ((EHBPEvents.Action_Send)_source0)._headers;
        boolean _3___mcc_h18 = ((EHBPEvents.Action_Send)_source0)._hasBody;
        boolean _4_hasBody = _3___mcc_h18;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _5_headers = _2___mcc_h17;
        dafny.DafnySequence<? extends dafny.CodePoint> _6_url = _1___mcc_h16;
        dafny.DafnySequence<? extends dafny.CodePoint> _7_verb = _0___mcc_h15;
        boolean _8_ok;
        java.math.BigInteger _9_status = java.math.BigInteger.ZERO;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _10_head;
        boolean _11_redirected;
        boolean _out0;
        java.math.BigInteger _out1 = java.math.BigInteger.ZERO;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _out2;
        boolean _out3;
        dafny.Tuple4<Boolean, java.math.BigInteger, dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>>, Boolean> _outcollector0 = (h).Send(_7_verb, _6_url, _5_headers, _4_hasBody);
        _out0 = (boolean) (Object) _outcollector0.dtor__0();
        _out1 = (java.math.BigInteger) (Object) _outcollector0.dtor__1();
        _out2 = (dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>>) (Object) _outcollector0.dtor__2();
        _out3 = (boolean) (Object) _outcollector0.dtor__3();
        _8_ok = _out0;
        _9_status = _out1;
        _10_head = _out2;
        _11_redirected = _out3;
        r = Performed.create_Got(((_8_ok) ? (Event.create_ResponseHead(_9_status, _10_head, _11_redirected)) : (Event.create_StreamFailed(Stream.create_ResponseBody()))));
        return r;
      } else if (_source0.is_Write()) {
        dafny.DafnySequence<? extends java.lang.Byte> _12___mcc_h19 = ((EHBPEvents.Action_Write)_source0)._data;
        BodyEnd _13___mcc_h20 = ((EHBPEvents.Action_Write)_source0)._end;
        BodyEnd _14_end = _13___mcc_h20;
        dafny.DafnySequence<? extends java.lang.Byte> _15_data = _12___mcc_h19;
        boolean _16_ok;
        boolean _out4;
        _out4 = (h).Write(_15_data, _14_end);
        _16_ok = _out4;
        if (_16_ok) {
          r = Performed.create_Quiet();
        } else {
          r = Performed.create_Stop();
        }
        return r;
      } else if (_source0.is_Read()) {
        Stream _17___mcc_h21 = ((EHBPEvents.Action_Read)_source0)._stream;
        Stream _18_stream = _17___mcc_h21;
        boolean _19_ok;
        dafny.DafnySequence<? extends java.lang.Byte> _20_data;
        boolean _21_eof;
        boolean _out5;
        dafny.DafnySequence<? extends java.lang.Byte> _out6;
        boolean _out7;
        dafny.Tuple3<Boolean, dafny.DafnySequence<? extends java.lang.Byte>, Boolean> _outcollector1 = (h).Read(_18_stream);
        _out5 = (boolean) (Object) _outcollector1.dtor__0();
        _out6 = (dafny.DafnySequence<? extends java.lang.Byte>) (Object) _outcollector1.dtor__1();
        _out7 = (boolean) (Object) _outcollector1.dtor__2();
        _19_ok = _out5;
        _20_data = _out6;
        _21_eof = _out7;
        r = Performed.create_Got(((_19_ok) ? (Event.create_Chunk(_18_stream, _20_data, _21_eof)) : (Event.create_StreamFailed(_18_stream))));
        return r;
      } else if (_source0.is_Close()) {
        Stream _22___mcc_h22 = ((EHBPEvents.Action_Close)_source0)._stream;
        Stream _23_stream = _22___mcc_h22;
        (h).Close(_23_stream);
        r = Performed.create_Quiet();
        return r;
      } else {
        dafny.DafnySequence<? extends java.lang.Byte> _24___mcc_h23 = ((EHBPEvents.Action_EmitPlaintext)_source0)._data;
        dafny.DafnySequence<? extends java.lang.Byte> _25_data = _24___mcc_h23;
        (h).EmitPlaintext(_25_data);
        r = Performed.create_Quiet();
        return r;
      }
    }
    return r;
  }
  public static Performed PerformSession(Session s, Action a)
  {
    Performed r = Performed.Default();
    if(true) {
      Action _source0 = a;
      if (_source0.is_BeginSession()) {
        long _0_generation;
        long _out0;
        _out0 = (s).BeginSession();
        _0_generation = _out0;
        r = Performed.create_Got(Event.create_SessionBegun(_0_generation));
        return r;
      } else if (_source0.is_PublishToken()) {
        long _1___mcc_h0 = ((EHBPEvents.Action_PublishToken)_source0)._generation;
        dafny.DafnySequence<? extends java.lang.Byte> _2___mcc_h1 = ((EHBPEvents.Action_PublishToken)_source0)._exportedSecret;
        dafny.DafnySequence<? extends java.lang.Byte> _3___mcc_h2 = ((EHBPEvents.Action_PublishToken)_source0)._requestEnc;
        dafny.DafnySequence<? extends java.lang.Byte> _4_requestEnc = _3___mcc_h2;
        dafny.DafnySequence<? extends java.lang.Byte> _5_exportedSecret = _2___mcc_h1;
        long _6_generation = _1___mcc_h0;
        (s).PublishToken(_6_generation, _5_exportedSecret, _4_requestEnc);
        r = Performed.create_Quiet();
        return r;
      } else {
        long _7___mcc_h3 = ((EHBPEvents.Action_ClearToken)_source0)._generation;
        long _8_generation = _7___mcc_h3;
        (s).ClearToken(_8_generation);
        r = Performed.create_Quiet();
        return r;
      }
    }
    return r;
  }
  public static Performed Perform(Crypto c, Http h, Session s, Action a)
  {
    Performed r = Performed.Default();
    if(true) {
      Kind _source0 = __default.KindOf(a);
      if (_source0.is_KCrypto()) {
        Performed _out0;
        _out0 = __default.PerformCrypto(c, a);
        r = _out0;
      } else if (_source0.is_KHttp()) {
        Performed _out1;
        _out1 = __default.PerformHttp(h, a);
        r = _out1;
      } else if (_source0.is_KSession()) {
        Performed _out2;
        _out2 = __default.PerformSession(s, a);
        r = _out2;
      } else {
        r = Performed.create_Quiet();
      }
    }
    return r;
  }
  public static Action JobAction(Kit.Hkdf.Job j) {
    dafny.Tuple2<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>> _let_tmp_rhs0 = Kit.Hkdf.__default.JobHmac(j);
    dafny.DafnySequence<? extends java.lang.Byte> _0_key = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(((dafny.Tuple2<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>>)_let_tmp_rhs0).dtor__0()));
    dafny.DafnySequence<? extends java.lang.Byte> _1_data = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(((dafny.Tuple2<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>>)_let_tmp_rhs0).dtor__1()));
    return Action.create_HmacSha256(_0_key, _1_data);
  }
  public static boolean AllZero(dafny.DafnySequence<? extends java.lang.Byte> b) {
    return ((java.util.function.Function<dafny.DafnySequence<? extends java.lang.Byte>, Boolean>)(_0_b) -> {return dafny.Helpers.Quantifier(dafny.Helpers.IntegerRange(java.math.BigInteger.ZERO, java.math.BigInteger.valueOf((_0_b).length())), true, ((_forall_var_0_boxed0) -> {
      java.math.BigInteger _forall_var_0 = ((java.math.BigInteger)(java.lang.Object)(_forall_var_0_boxed0));
      java.math.BigInteger _1_i = (java.math.BigInteger)_forall_var_0;
      return !(((_1_i).signum() != -1) && ((_1_i).compareTo(java.math.BigInteger.valueOf((_0_b).length())) < 0)) || (((((byte)(java.lang.Object)((_0_b).select(dafny.Helpers.toInt((_1_i)))))) == 0 ? 0 : 1) == 0);
    }));}).apply(b);
  }
  public static Kit.Hkdf.Job LabeledExtract(dafny.DafnySequence<? extends java.lang.Byte> suite, dafny.DafnySequence<? extends java.lang.Byte> salt, dafny.DafnySequence<? extends dafny.CodePoint> tag, dafny.DafnySequence<? extends java.lang.Byte> ikm)
  {
    return Kit.Hkdf.__default.Extract(salt, dafny.DafnySequence.<java.lang.Byte>concatenate(dafny.DafnySequence.<java.lang.Byte>concatenate(dafny.DafnySequence.<java.lang.Byte>concatenate(__default.HpkeVersion(), suite), Kit.Bytes.__default.Ascii(tag)), ikm));
  }
  public static Kit.Hkdf.Job LabeledExpand(dafny.DafnySequence<? extends java.lang.Byte> suite, dafny.DafnySequence<? extends java.lang.Byte> prk, dafny.DafnySequence<? extends dafny.CodePoint> tag, dafny.DafnySequence<? extends java.lang.Byte> info, java.math.BigInteger length)
  {
    return Kit.Hkdf.__default.Expand(prk, dafny.DafnySequence.<java.lang.Byte>concatenate(dafny.DafnySequence.<java.lang.Byte>concatenate(dafny.DafnySequence.<java.lang.Byte>concatenate(dafny.DafnySequence.<java.lang.Byte>concatenate(Kit.Bytes.__default.BE16((length).shortValue()), __default.HpkeVersion()), suite), Kit.Bytes.__default.Ascii(tag)), info), length);
  }
  public static dafny.Tuple2<Hpke, Action> SenderStart(dafny.DafnySequence<? extends java.lang.Byte> pkR, dafny.DafnySequence<? extends java.lang.Byte> info)
  {
    return dafny.Tuple2.<Hpke, Action>create(Hpke.create_HRandom(pkR, info), Action.create_RandomBytes(java.math.BigInteger.valueOf(32L)));
  }
  public static dafny.Tuple2<Hpke, Action> RecipientStart(dafny.DafnySequence<? extends java.lang.Byte> skR, dafny.DafnySequence<? extends java.lang.Byte> pkR, dafny.DafnySequence<? extends java.lang.Byte> enc, dafny.DafnySequence<? extends java.lang.Byte> info)
  {
    return dafny.Tuple2.<Hpke, Action>create(Hpke.create_HDh(enc, pkR, info), Action.create_X25519(skR, enc));
  }
  public static HpkeOut Schedule(Hpke h, Kit.Hkdf.Job job)
  {
    Kit.Hkdf.Job _pat_let_tv0 = job;
    return HpkeOut.create_HContinue(((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(h, boxed2 -> {
  Hpke _pat_let1_0 = ((Hpke)(java.lang.Object)(boxed2));
  return ((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(_pat_let1_0, boxed3 -> {
    Hpke _0_dt__update__tmp_h0 = ((Hpke)(java.lang.Object)(boxed3));
    return ((Hpke)(java.lang.Object)(dafny.Helpers.<Kit.Hkdf.Job, Hpke>Let(_pat_let_tv0, boxed4 -> {
      Kit.Hkdf.Job _pat_let2_0 = ((Kit.Hkdf.Job)(java.lang.Object)(boxed4));
      return ((Hpke)(java.lang.Object)(dafny.Helpers.<Kit.Hkdf.Job, Hpke>Let(_pat_let2_0, boxed5 -> {
        Kit.Hkdf.Job _1_dt__update_hjob_h0 = ((Kit.Hkdf.Job)(java.lang.Object)(boxed5));
        return Hpke.create_HSchedule((_0_dt__update__tmp_h0).dtor_stage(), _1_dt__update_hjob_h0, (_0_dt__update__tmp_h0).dtor_enc(), (_0_dt__update__tmp_h0).dtor_pkR(), (_0_dt__update__tmp_h0).dtor_info(), (_0_dt__update__tmp_h0).dtor_shared(), (_0_dt__update__tmp_h0).dtor_pskIdHash(), (_0_dt__update__tmp_h0).dtor_infoHash(), (_0_dt__update__tmp_h0).dtor_secret(), (_0_dt__update__tmp_h0).dtor_key(), (_0_dt__update__tmp_h0).dtor_baseNonce());
      }
      )));
    }
    )));
  }
  )));
}
))), __default.JobAction(job));
  }
  public static HpkeOut HpkeStep(Hpke h, Event e)
  {
    Hpke _source0 = h;
    if (_source0.is_HRandom()) {
      dafny.DafnySequence<? extends java.lang.Byte> _0___mcc_h0 = ((EHBPEvents.Hpke_HRandom)_source0)._pkR;
      dafny.DafnySequence<? extends java.lang.Byte> _1___mcc_h1 = ((EHBPEvents.Hpke_HRandom)_source0)._info;
      dafny.DafnySequence<? extends java.lang.Byte> _2_info = _1___mcc_h1;
      dafny.DafnySequence<? extends java.lang.Byte> _3_pkR = _0___mcc_h0;
      if (!((e).is_RandomResult())) {
        return HpkeOut.create_HFailed(EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("unexpected event"));
      } else if (!java.util.Objects.equals(java.math.BigInteger.valueOf(((e).dtor_data()).length()), java.math.BigInteger.valueOf(32L))) {
        return HpkeOut.create_HFailed(EHBP.Code.create_HpkeSetupFailed(), dafny.DafnySequence.asUnicodeString("random bytes have the wrong length"));
      } else {
        return HpkeOut.create_HContinue(Hpke.create_HEnc((e).dtor_data(), _3_pkR, _2_info), Action.create_X25519((e).dtor_data(), __default.BasePoint()));
      }
    } else if (_source0.is_HEnc()) {
      dafny.DafnySequence<? extends java.lang.Byte> _4___mcc_h2 = ((EHBPEvents.Hpke_HEnc)_source0)._skE;
      dafny.DafnySequence<? extends java.lang.Byte> _5___mcc_h3 = ((EHBPEvents.Hpke_HEnc)_source0)._pkR;
      dafny.DafnySequence<? extends java.lang.Byte> _6___mcc_h4 = ((EHBPEvents.Hpke_HEnc)_source0)._info;
      dafny.DafnySequence<? extends java.lang.Byte> _7_info = _6___mcc_h4;
      dafny.DafnySequence<? extends java.lang.Byte> _8_pkR = _5___mcc_h3;
      dafny.DafnySequence<? extends java.lang.Byte> _9_skE = _4___mcc_h2;
      if (!((e).is_X25519Result())) {
        return HpkeOut.create_HFailed(EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("unexpected event"));
      } else if ((!java.util.Objects.equals(java.math.BigInteger.valueOf(((e).dtor_point()).length()), java.math.BigInteger.valueOf(32L))) || (__default.AllZero((e).dtor_point()))) {
        return HpkeOut.create_HFailed(EHBP.Code.create_HpkeSetupFailed(), dafny.DafnySequence.asUnicodeString("X25519 failed"));
      } else {
        return HpkeOut.create_HContinue(Hpke.create_HDh((e).dtor_point(), _8_pkR, _7_info), Action.create_X25519(_9_skE, _8_pkR));
      }
    } else if (_source0.is_HDh()) {
      dafny.DafnySequence<? extends java.lang.Byte> _10___mcc_h5 = ((EHBPEvents.Hpke_HDh)_source0)._enc;
      dafny.DafnySequence<? extends java.lang.Byte> _11___mcc_h6 = ((EHBPEvents.Hpke_HDh)_source0)._pkR;
      dafny.DafnySequence<? extends java.lang.Byte> _12___mcc_h7 = ((EHBPEvents.Hpke_HDh)_source0)._info;
      dafny.DafnySequence<? extends java.lang.Byte> _13_info = _12___mcc_h7;
      dafny.DafnySequence<? extends java.lang.Byte> _14_pkR = _11___mcc_h6;
      dafny.DafnySequence<? extends java.lang.Byte> _15_enc = _10___mcc_h5;
      if (!((e).is_X25519Result())) {
        return HpkeOut.create_HFailed(EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("unexpected event"));
      } else if ((!java.util.Objects.equals(java.math.BigInteger.valueOf(((e).dtor_point()).length()), java.math.BigInteger.valueOf(32L))) || (__default.AllZero((e).dtor_point()))) {
        return HpkeOut.create_HFailed(EHBP.Code.create_HpkeSetupFailed(), dafny.DafnySequence.asUnicodeString("X25519 failed"));
      } else {
        return __default.Schedule(Hpke.create_HSchedule(java.math.BigInteger.ZERO, Kit.Hkdf.__default.Extract(dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor())), _15_enc, _14_pkR, _13_info, dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor())), __default.LabeledExtract(__default.KemSuiteId(), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.asUnicodeString("eae_prk"), (e).dtor_point()));
      }
    } else {
      java.math.BigInteger _16___mcc_h8 = ((EHBPEvents.Hpke_HSchedule)_source0)._stage;
      Kit.Hkdf.Job _17___mcc_h9 = ((EHBPEvents.Hpke_HSchedule)_source0)._job;
      dafny.DafnySequence<? extends java.lang.Byte> _18___mcc_h10 = ((EHBPEvents.Hpke_HSchedule)_source0)._enc;
      dafny.DafnySequence<? extends java.lang.Byte> _19___mcc_h11 = ((EHBPEvents.Hpke_HSchedule)_source0)._pkR;
      dafny.DafnySequence<? extends java.lang.Byte> _20___mcc_h12 = ((EHBPEvents.Hpke_HSchedule)_source0)._info;
      dafny.DafnySequence<? extends java.lang.Byte> _21___mcc_h13 = ((EHBPEvents.Hpke_HSchedule)_source0)._shared;
      dafny.DafnySequence<? extends java.lang.Byte> _22___mcc_h14 = ((EHBPEvents.Hpke_HSchedule)_source0)._pskIdHash;
      dafny.DafnySequence<? extends java.lang.Byte> _23___mcc_h15 = ((EHBPEvents.Hpke_HSchedule)_source0)._infoHash;
      dafny.DafnySequence<? extends java.lang.Byte> _24___mcc_h16 = ((EHBPEvents.Hpke_HSchedule)_source0)._secret;
      dafny.DafnySequence<? extends java.lang.Byte> _25___mcc_h17 = ((EHBPEvents.Hpke_HSchedule)_source0)._key;
      dafny.DafnySequence<? extends java.lang.Byte> _26___mcc_h18 = ((EHBPEvents.Hpke_HSchedule)_source0)._baseNonce;
      dafny.DafnySequence<? extends java.lang.Byte> _27_baseNonce = _26___mcc_h18;
      dafny.DafnySequence<? extends java.lang.Byte> _28_key = _25___mcc_h17;
      dafny.DafnySequence<? extends java.lang.Byte> _29_secret = _24___mcc_h16;
      dafny.DafnySequence<? extends java.lang.Byte> _30_infoHash = _23___mcc_h15;
      dafny.DafnySequence<? extends java.lang.Byte> _31_pskIdHash = _22___mcc_h14;
      dafny.DafnySequence<? extends java.lang.Byte> _32_shared = _21___mcc_h13;
      dafny.DafnySequence<? extends java.lang.Byte> _33_info = _20___mcc_h12;
      dafny.DafnySequence<? extends java.lang.Byte> _34_pkR = _19___mcc_h11;
      dafny.DafnySequence<? extends java.lang.Byte> _35_enc = _18___mcc_h10;
      Kit.Hkdf.Job _36_job = _17___mcc_h9;
      java.math.BigInteger _37_stage = _16___mcc_h8;
      if (!((e).is_HmacResult())) {
        return HpkeOut.create_HFailed(EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("unexpected event"));
      } else {
        Kit.Hkdf.JobOut _source1 = Kit.Hkdf.__default.JobStep(_36_job, (e).dtor_mac());
        if (_source1.is_Pending()) {
          Kit.Hkdf.Job _38___mcc_h19 = ((Kit.Hkdf.JobOut_Pending)_source1)._job;
          Kit.Hkdf.Job _39_next = _38___mcc_h19;
          return HpkeOut.create_HContinue(((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(h, boxed6 -> {
  Hpke _pat_let3_0 = ((Hpke)(java.lang.Object)(boxed6));
  return ((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(_pat_let3_0, boxed7 -> {
    Hpke _40_dt__update__tmp_h0 = ((Hpke)(java.lang.Object)(boxed7));
    return ((Hpke)(java.lang.Object)(dafny.Helpers.<Kit.Hkdf.Job, Hpke>Let(_39_next, boxed8 -> {
      Kit.Hkdf.Job _pat_let4_0 = ((Kit.Hkdf.Job)(java.lang.Object)(boxed8));
      return ((Hpke)(java.lang.Object)(dafny.Helpers.<Kit.Hkdf.Job, Hpke>Let(_pat_let4_0, boxed9 -> {
        Kit.Hkdf.Job _41_dt__update_hjob_h0 = ((Kit.Hkdf.Job)(java.lang.Object)(boxed9));
        return Hpke.create_HSchedule((_40_dt__update__tmp_h0).dtor_stage(), _41_dt__update_hjob_h0, (_40_dt__update__tmp_h0).dtor_enc(), (_40_dt__update__tmp_h0).dtor_pkR(), (_40_dt__update__tmp_h0).dtor_info(), (_40_dt__update__tmp_h0).dtor_shared(), (_40_dt__update__tmp_h0).dtor_pskIdHash(), (_40_dt__update__tmp_h0).dtor_infoHash(), (_40_dt__update__tmp_h0).dtor_secret(), (_40_dt__update__tmp_h0).dtor_key(), (_40_dt__update__tmp_h0).dtor_baseNonce());
      }
      )));
    }
    )));
  }
  )));
}
))), __default.JobAction(_39_next));
        } else if (_source1.is_Output()) {
          dafny.DafnySequence<? extends java.lang.Byte> _42___mcc_h20 = ((Kit.Hkdf.JobOut_Output)_source1)._data;
          dafny.DafnySequence<? extends java.lang.Byte> _43_out = _42___mcc_h20;
          dafny.DafnySequence<? extends java.lang.Byte> _44_ksc = dafny.DafnySequence.<java.lang.Byte>concatenate(dafny.DafnySequence.<java.lang.Byte>concatenate(dafny.DafnySequence.<java.lang.Byte> of((byte) 0), _31_pskIdHash), _30_infoHash);
          if ((_37_stage).signum() == 0) {
            return __default.Schedule(((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(h, boxed10 -> {
              Hpke _pat_let5_0 = ((Hpke)(java.lang.Object)(boxed10));
              return ((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(_pat_let5_0, boxed11 -> {
                Hpke _45_dt__update__tmp_h1 = ((Hpke)(java.lang.Object)(boxed11));
                return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(java.math.BigInteger.ONE, boxed12 -> {
                  java.math.BigInteger _pat_let6_0 = ((java.math.BigInteger)(java.lang.Object)(boxed12));
                  return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(_pat_let6_0, boxed13 -> {
                    java.math.BigInteger _46_dt__update_hstage_h0 = ((java.math.BigInteger)(java.lang.Object)(boxed13));
                    return Hpke.create_HSchedule(_46_dt__update_hstage_h0, (_45_dt__update__tmp_h1).dtor_job(), (_45_dt__update__tmp_h1).dtor_enc(), (_45_dt__update__tmp_h1).dtor_pkR(), (_45_dt__update__tmp_h1).dtor_info(), (_45_dt__update__tmp_h1).dtor_shared(), (_45_dt__update__tmp_h1).dtor_pskIdHash(), (_45_dt__update__tmp_h1).dtor_infoHash(), (_45_dt__update__tmp_h1).dtor_secret(), (_45_dt__update__tmp_h1).dtor_key(), (_45_dt__update__tmp_h1).dtor_baseNonce());
                  }
                  )));
                }
                )));
              }
              )));
            }
            ))), __default.LabeledExpand(__default.KemSuiteId(), _43_out, dafny.DafnySequence.asUnicodeString("shared_secret"), dafny.DafnySequence.<java.lang.Byte>concatenate(_35_enc, _34_pkR), Kit.Hkdf.__default.HashLength()));
          } else if (java.util.Objects.equals(_37_stage, java.math.BigInteger.ONE)) {
            return __default.Schedule(((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(h, boxed14 -> {
              Hpke _pat_let7_0 = ((Hpke)(java.lang.Object)(boxed14));
              return ((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(_pat_let7_0, boxed15 -> {
                Hpke _47_dt__update__tmp_h2 = ((Hpke)(java.lang.Object)(boxed15));
                return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_43_out, boxed16 -> {
                  dafny.DafnySequence<? extends java.lang.Byte> _pat_let8_0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed16));
                  return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_pat_let8_0, boxed17 -> {
                    dafny.DafnySequence<? extends java.lang.Byte> _48_dt__update_hshared_h0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed17));
                    return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(java.math.BigInteger.valueOf(2L), boxed18 -> {
                      java.math.BigInteger _pat_let9_0 = ((java.math.BigInteger)(java.lang.Object)(boxed18));
                      return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(_pat_let9_0, boxed19 -> {
                        java.math.BigInteger _49_dt__update_hstage_h1 = ((java.math.BigInteger)(java.lang.Object)(boxed19));
                        return Hpke.create_HSchedule(_49_dt__update_hstage_h1, (_47_dt__update__tmp_h2).dtor_job(), (_47_dt__update__tmp_h2).dtor_enc(), (_47_dt__update__tmp_h2).dtor_pkR(), (_47_dt__update__tmp_h2).dtor_info(), _48_dt__update_hshared_h0, (_47_dt__update__tmp_h2).dtor_pskIdHash(), (_47_dt__update__tmp_h2).dtor_infoHash(), (_47_dt__update__tmp_h2).dtor_secret(), (_47_dt__update__tmp_h2).dtor_key(), (_47_dt__update__tmp_h2).dtor_baseNonce());
                      }
                      )));
                    }
                    )));
                  }
                  )));
                }
                )));
              }
              )));
            }
            ))), __default.LabeledExtract(__default.HpkeSuiteId(), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.asUnicodeString("psk_id_hash"), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor())));
          } else if (java.util.Objects.equals(_37_stage, java.math.BigInteger.valueOf(2L))) {
            return __default.Schedule(((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(h, boxed20 -> {
              Hpke _pat_let10_0 = ((Hpke)(java.lang.Object)(boxed20));
              return ((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(_pat_let10_0, boxed21 -> {
                Hpke _50_dt__update__tmp_h3 = ((Hpke)(java.lang.Object)(boxed21));
                return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_43_out, boxed22 -> {
                  dafny.DafnySequence<? extends java.lang.Byte> _pat_let11_0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed22));
                  return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_pat_let11_0, boxed23 -> {
                    dafny.DafnySequence<? extends java.lang.Byte> _51_dt__update_hpskIdHash_h0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed23));
                    return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(java.math.BigInteger.valueOf(3L), boxed24 -> {
                      java.math.BigInteger _pat_let12_0 = ((java.math.BigInteger)(java.lang.Object)(boxed24));
                      return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(_pat_let12_0, boxed25 -> {
                        java.math.BigInteger _52_dt__update_hstage_h2 = ((java.math.BigInteger)(java.lang.Object)(boxed25));
                        return Hpke.create_HSchedule(_52_dt__update_hstage_h2, (_50_dt__update__tmp_h3).dtor_job(), (_50_dt__update__tmp_h3).dtor_enc(), (_50_dt__update__tmp_h3).dtor_pkR(), (_50_dt__update__tmp_h3).dtor_info(), (_50_dt__update__tmp_h3).dtor_shared(), _51_dt__update_hpskIdHash_h0, (_50_dt__update__tmp_h3).dtor_infoHash(), (_50_dt__update__tmp_h3).dtor_secret(), (_50_dt__update__tmp_h3).dtor_key(), (_50_dt__update__tmp_h3).dtor_baseNonce());
                      }
                      )));
                    }
                    )));
                  }
                  )));
                }
                )));
              }
              )));
            }
            ))), __default.LabeledExtract(__default.HpkeSuiteId(), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.asUnicodeString("info_hash"), _33_info));
          } else if (java.util.Objects.equals(_37_stage, java.math.BigInteger.valueOf(3L))) {
            return __default.Schedule(((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(h, boxed26 -> {
              Hpke _pat_let13_0 = ((Hpke)(java.lang.Object)(boxed26));
              return ((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(_pat_let13_0, boxed27 -> {
                Hpke _53_dt__update__tmp_h4 = ((Hpke)(java.lang.Object)(boxed27));
                return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_43_out, boxed28 -> {
                  dafny.DafnySequence<? extends java.lang.Byte> _pat_let14_0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed28));
                  return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_pat_let14_0, boxed29 -> {
                    dafny.DafnySequence<? extends java.lang.Byte> _54_dt__update_hinfoHash_h0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed29));
                    return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(java.math.BigInteger.valueOf(4L), boxed30 -> {
                      java.math.BigInteger _pat_let15_0 = ((java.math.BigInteger)(java.lang.Object)(boxed30));
                      return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(_pat_let15_0, boxed31 -> {
                        java.math.BigInteger _55_dt__update_hstage_h3 = ((java.math.BigInteger)(java.lang.Object)(boxed31));
                        return Hpke.create_HSchedule(_55_dt__update_hstage_h3, (_53_dt__update__tmp_h4).dtor_job(), (_53_dt__update__tmp_h4).dtor_enc(), (_53_dt__update__tmp_h4).dtor_pkR(), (_53_dt__update__tmp_h4).dtor_info(), (_53_dt__update__tmp_h4).dtor_shared(), (_53_dt__update__tmp_h4).dtor_pskIdHash(), _54_dt__update_hinfoHash_h0, (_53_dt__update__tmp_h4).dtor_secret(), (_53_dt__update__tmp_h4).dtor_key(), (_53_dt__update__tmp_h4).dtor_baseNonce());
                      }
                      )));
                    }
                    )));
                  }
                  )));
                }
                )));
              }
              )));
            }
            ))), __default.LabeledExtract(__default.HpkeSuiteId(), _32_shared, dafny.DafnySequence.asUnicodeString("secret"), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor())));
          } else if (java.util.Objects.equals(_37_stage, java.math.BigInteger.valueOf(4L))) {
            return __default.Schedule(((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(h, boxed32 -> {
              Hpke _pat_let16_0 = ((Hpke)(java.lang.Object)(boxed32));
              return ((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(_pat_let16_0, boxed33 -> {
                Hpke _56_dt__update__tmp_h5 = ((Hpke)(java.lang.Object)(boxed33));
                return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_43_out, boxed34 -> {
                  dafny.DafnySequence<? extends java.lang.Byte> _pat_let17_0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed34));
                  return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_pat_let17_0, boxed35 -> {
                    dafny.DafnySequence<? extends java.lang.Byte> _57_dt__update_hsecret_h0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed35));
                    return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(java.math.BigInteger.valueOf(5L), boxed36 -> {
                      java.math.BigInteger _pat_let18_0 = ((java.math.BigInteger)(java.lang.Object)(boxed36));
                      return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(_pat_let18_0, boxed37 -> {
                        java.math.BigInteger _58_dt__update_hstage_h4 = ((java.math.BigInteger)(java.lang.Object)(boxed37));
                        return Hpke.create_HSchedule(_58_dt__update_hstage_h4, (_56_dt__update__tmp_h5).dtor_job(), (_56_dt__update__tmp_h5).dtor_enc(), (_56_dt__update__tmp_h5).dtor_pkR(), (_56_dt__update__tmp_h5).dtor_info(), (_56_dt__update__tmp_h5).dtor_shared(), (_56_dt__update__tmp_h5).dtor_pskIdHash(), (_56_dt__update__tmp_h5).dtor_infoHash(), _57_dt__update_hsecret_h0, (_56_dt__update__tmp_h5).dtor_key(), (_56_dt__update__tmp_h5).dtor_baseNonce());
                      }
                      )));
                    }
                    )));
                  }
                  )));
                }
                )));
              }
              )));
            }
            ))), __default.LabeledExpand(__default.HpkeSuiteId(), _43_out, dafny.DafnySequence.asUnicodeString("key"), _44_ksc, EHBP.__default.KeyLength()));
          } else if (java.util.Objects.equals(_37_stage, java.math.BigInteger.valueOf(5L))) {
            return __default.Schedule(((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(h, boxed38 -> {
              Hpke _pat_let19_0 = ((Hpke)(java.lang.Object)(boxed38));
              return ((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(_pat_let19_0, boxed39 -> {
                Hpke _59_dt__update__tmp_h6 = ((Hpke)(java.lang.Object)(boxed39));
                return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_43_out, boxed40 -> {
                  dafny.DafnySequence<? extends java.lang.Byte> _pat_let20_0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed40));
                  return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_pat_let20_0, boxed41 -> {
                    dafny.DafnySequence<? extends java.lang.Byte> _60_dt__update_hkey_h0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed41));
                    return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(java.math.BigInteger.valueOf(6L), boxed42 -> {
                      java.math.BigInteger _pat_let21_0 = ((java.math.BigInteger)(java.lang.Object)(boxed42));
                      return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(_pat_let21_0, boxed43 -> {
                        java.math.BigInteger _61_dt__update_hstage_h5 = ((java.math.BigInteger)(java.lang.Object)(boxed43));
                        return Hpke.create_HSchedule(_61_dt__update_hstage_h5, (_59_dt__update__tmp_h6).dtor_job(), (_59_dt__update__tmp_h6).dtor_enc(), (_59_dt__update__tmp_h6).dtor_pkR(), (_59_dt__update__tmp_h6).dtor_info(), (_59_dt__update__tmp_h6).dtor_shared(), (_59_dt__update__tmp_h6).dtor_pskIdHash(), (_59_dt__update__tmp_h6).dtor_infoHash(), (_59_dt__update__tmp_h6).dtor_secret(), _60_dt__update_hkey_h0, (_59_dt__update__tmp_h6).dtor_baseNonce());
                      }
                      )));
                    }
                    )));
                  }
                  )));
                }
                )));
              }
              )));
            }
            ))), __default.LabeledExpand(__default.HpkeSuiteId(), _29_secret, dafny.DafnySequence.asUnicodeString("base_nonce"), _44_ksc, EHBP.__default.NonceLength()));
          } else if (java.util.Objects.equals(_37_stage, java.math.BigInteger.valueOf(6L))) {
            return __default.Schedule(((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(h, boxed44 -> {
              Hpke _pat_let22_0 = ((Hpke)(java.lang.Object)(boxed44));
              return ((Hpke)(java.lang.Object)(dafny.Helpers.<Hpke, Hpke>Let(_pat_let22_0, boxed45 -> {
                Hpke _62_dt__update__tmp_h7 = ((Hpke)(java.lang.Object)(boxed45));
                return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_43_out, boxed46 -> {
                  dafny.DafnySequence<? extends java.lang.Byte> _pat_let23_0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed46));
                  return ((Hpke)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Hpke>Let(_pat_let23_0, boxed47 -> {
                    dafny.DafnySequence<? extends java.lang.Byte> _63_dt__update_hbaseNonce_h0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed47));
                    return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(java.math.BigInteger.valueOf(7L), boxed48 -> {
                      java.math.BigInteger _pat_let24_0 = ((java.math.BigInteger)(java.lang.Object)(boxed48));
                      return ((Hpke)(java.lang.Object)(dafny.Helpers.<java.math.BigInteger, Hpke>Let(_pat_let24_0, boxed49 -> {
                        java.math.BigInteger _64_dt__update_hstage_h6 = ((java.math.BigInteger)(java.lang.Object)(boxed49));
                        return Hpke.create_HSchedule(_64_dt__update_hstage_h6, (_62_dt__update__tmp_h7).dtor_job(), (_62_dt__update__tmp_h7).dtor_enc(), (_62_dt__update__tmp_h7).dtor_pkR(), (_62_dt__update__tmp_h7).dtor_info(), (_62_dt__update__tmp_h7).dtor_shared(), (_62_dt__update__tmp_h7).dtor_pskIdHash(), (_62_dt__update__tmp_h7).dtor_infoHash(), (_62_dt__update__tmp_h7).dtor_secret(), (_62_dt__update__tmp_h7).dtor_key(), _63_dt__update_hbaseNonce_h0);
                      }
                      )));
                    }
                    )));
                  }
                  )));
                }
                )));
              }
              )));
            }
            ))), __default.LabeledExpand(__default.HpkeSuiteId(), _29_secret, dafny.DafnySequence.asUnicodeString("exp"), _44_ksc, Kit.Hkdf.__default.HashLength()));
          } else if (((java.util.Objects.equals(_37_stage, java.math.BigInteger.valueOf(7L))) && (java.util.Objects.equals(java.math.BigInteger.valueOf((_28_key).length()), EHBP.__default.KeyLength()))) && (java.util.Objects.equals(java.math.BigInteger.valueOf((_27_baseNonce).length()), EHBP.__default.NonceLength()))) {
            dafny.DafnySequence<? extends java.lang.Byte> _65_k = _28_key;
            dafny.DafnySequence<? extends java.lang.Byte> _66_n = _27_baseNonce;
            return HpkeOut.create_HReady(Ctx.create(_65_k, _66_n, _43_out, (long) 0L), _35_enc);
          } else {
            return HpkeOut.create_HFailed(EHBP.Code.create_HpkeSetupFailed(), dafny.DafnySequence.asUnicodeString("key schedule produced the wrong lengths"));
          }
        } else {
          dafny.DafnySequence<? extends dafny.CodePoint> _67___mcc_h21 = ((Kit.Hkdf.JobOut_JobFailed)_source1)._message;
          dafny.DafnySequence<? extends dafny.CodePoint> _68_message = _67___mcc_h21;
          return HpkeOut.create_HFailed(EHBP.Code.create_HpkeSetupFailed(), _68_message);
        }
      }
    }
  }
  public static Action SealAction(Ctx ctx, dafny.DafnySequence<? extends java.lang.Byte> plaintext)
  {
    return Action.create_AeadSeal((ctx).dtor_key(), EHBP.__default.ComputeNonce((ctx).dtor_baseNonce(), (ctx).dtor_seqNo()), plaintext);
  }
  public static Action OpenAction(Ctx ctx, dafny.DafnySequence<? extends java.lang.Byte> ciphertext)
  {
    return Action.create_AeadOpen((ctx).dtor_key(), EHBP.__default.ComputeNonce((ctx).dtor_baseNonce(), (ctx).dtor_seqNo()), ciphertext);
  }
  public static Ctx Bump(Ctx ctx) {
    Ctx _0_dt__update__tmp_h0 = ctx;
    long _1_dt__update_hseqNo_h0 = (long) (long) (((ctx).dtor_seqNo()) + ((long) 1L));
    return Ctx.create((_0_dt__update__tmp_h0).dtor_key(), (_0_dt__update__tmp_h0).dtor_baseNonce(), (_0_dt__update__tmp_h0).dtor_exporterSecret(), _1_dt__update_hseqNo_h0);
  }
  public static Kit.Hkdf.Job ExportJob(Ctx ctx, dafny.DafnySequence<? extends java.lang.Byte> context, java.math.BigInteger length)
  {
    return __default.LabeledExpand(__default.HpkeSuiteId(), (ctx).dtor_exporterSecret(), dafny.DafnySequence.asUnicodeString("sec"), context, length);
  }
  public static dafny.Tuple2<RespKdf, Action> RespKdfStart(dafny.DafnySequence<? extends java.lang.Byte> enc, dafny.DafnySequence<? extends java.lang.Byte> nonce, dafny.DafnySequence<? extends java.lang.Byte> secret)
  {
    Kit.Hkdf.Job _0_job = Kit.Hkdf.__default.Extract(dafny.DafnySequence.<java.lang.Byte>concatenate(enc, nonce), secret);
    return dafny.Tuple2.<RespKdf, Action>create(RespKdf.create(java.math.BigInteger.ZERO, _0_job, dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor())), __default.JobAction(_0_job));
  }
  public static RespKdfOut RespKdfStep(RespKdf k, dafny.DafnySequence<? extends java.lang.Byte> mac)
  {
    Kit.Hkdf.JobOut _source0 = Kit.Hkdf.__default.JobStep((k).dtor_job(), mac);
    if (_source0.is_Pending()) {
      Kit.Hkdf.Job _0___mcc_h0 = ((Kit.Hkdf.JobOut_Pending)_source0)._job;
      Kit.Hkdf.Job _1_next = _0___mcc_h0;
      return RespKdfOut.create_KContinue(((RespKdf)(java.lang.Object)(dafny.Helpers.<RespKdf, RespKdf>Let(k, boxed50 -> {
  RespKdf _pat_let25_0 = ((RespKdf)(java.lang.Object)(boxed50));
  return ((RespKdf)(java.lang.Object)(dafny.Helpers.<RespKdf, RespKdf>Let(_pat_let25_0, boxed51 -> {
    RespKdf _2_dt__update__tmp_h0 = ((RespKdf)(java.lang.Object)(boxed51));
    return ((RespKdf)(java.lang.Object)(dafny.Helpers.<Kit.Hkdf.Job, RespKdf>Let(_1_next, boxed52 -> {
      Kit.Hkdf.Job _pat_let26_0 = ((Kit.Hkdf.Job)(java.lang.Object)(boxed52));
      return ((RespKdf)(java.lang.Object)(dafny.Helpers.<Kit.Hkdf.Job, RespKdf>Let(_pat_let26_0, boxed53 -> {
        Kit.Hkdf.Job _3_dt__update_hjob_h0 = ((Kit.Hkdf.Job)(java.lang.Object)(boxed53));
        return RespKdf.create((_2_dt__update__tmp_h0).dtor_stage(), _3_dt__update_hjob_h0, (_2_dt__update__tmp_h0).dtor_prk(), (_2_dt__update__tmp_h0).dtor_key());
      }
      )));
    }
    )));
  }
  )));
}
))), __default.JobAction(_1_next));
    } else if (_source0.is_Output()) {
      dafny.DafnySequence<? extends java.lang.Byte> _4___mcc_h1 = ((Kit.Hkdf.JobOut_Output)_source0)._data;
      dafny.DafnySequence<? extends java.lang.Byte> _5_out = _4___mcc_h1;
      if (((k).dtor_stage()).signum() == 0) {
        Kit.Hkdf.Job _6_next = Kit.Hkdf.__default.Expand(_5_out, Kit.Bytes.__default.Ascii(EHBP.__default.ResponseKeyLabel()), EHBP.__default.KeyLength());
        return RespKdfOut.create_KContinue(RespKdf.create(java.math.BigInteger.ONE, _6_next, _5_out, dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor())), __default.JobAction(_6_next));
      } else if (java.util.Objects.equals((k).dtor_stage(), java.math.BigInteger.ONE)) {
        Kit.Hkdf.Job _7_next = Kit.Hkdf.__default.Expand((k).dtor_prk(), Kit.Bytes.__default.Ascii(EHBP.__default.ResponseNonceLabel()), EHBP.__default.NonceLength());
        return RespKdfOut.create_KContinue(RespKdf.create(java.math.BigInteger.valueOf(2L), _7_next, (k).dtor_prk(), _5_out), __default.JobAction(_7_next));
      } else if ((java.util.Objects.equals(java.math.BigInteger.valueOf(((k).dtor_key()).length()), EHBP.__default.KeyLength())) && (java.util.Objects.equals(java.math.BigInteger.valueOf((_5_out).length()), EHBP.__default.NonceLength()))) {
        dafny.DafnySequence<? extends java.lang.Byte> _8_key = (k).dtor_key();
        dafny.DafnySequence<? extends java.lang.Byte> _9_n = _5_out;
        return RespKdfOut.create_KReady(Ctx.create(_8_key, _9_n, dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), (long) 0L));
      } else {
        return RespKdfOut.create_KFailed(dafny.DafnySequence.asUnicodeString("HKDF expand returned the wrong length"));
      }
    } else {
      dafny.DafnySequence<? extends dafny.CodePoint> _10___mcc_h2 = ((Kit.Hkdf.JobOut_JobFailed)_source0)._message;
      dafny.DafnySequence<? extends dafny.CodePoint> _11_message = _10___mcc_h2;
      return RespKdfOut.create_KFailed(_11_message);
    }
  }
  public static dafny.Tuple3<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>> ParseProblem(dafny.DafnySequence<? extends java.lang.Byte> body) {
    Std.Wrappers.Option<Kit.Json.Value> _source0 = Kit.Json.__default.ParseJson(Kit.Utf8.__default.Decode(body));
    if (_source0.is_None()) {
      return dafny.Tuple3.<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(false, Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
    } else {
      Kit.Json.Value _0___mcc_h0 = ((Std.Wrappers.Option_Some<Kit.Json.Value>)_source0)._value;
      Kit.Json.Value _source1 = _0___mcc_h0;
      if (_source1.is_JNull()) {
        return dafny.Tuple3.<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(false, Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
      } else if (_source1.is_JBool()) {
        boolean _1___mcc_h2 = ((Kit.Json.Value_JBool)_source1)._b;
        return dafny.Tuple3.<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(false, Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
      } else if (_source1.is_JNumber()) {
        dafny.DafnySequence<? extends dafny.CodePoint> _2___mcc_h4 = ((Kit.Json.Value_JNumber)_source1)._raw;
        return dafny.Tuple3.<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(false, Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
      } else if (_source1.is_JString()) {
        dafny.DafnySequence<? extends dafny.CodePoint> _3___mcc_h6 = ((Kit.Json.Value_JString)_source1)._s;
        return dafny.Tuple3.<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(false, Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
      } else if (_source1.is_JArray()) {
        dafny.DafnySequence<? extends Kit.Json.Value> _4___mcc_h8 = ((Kit.Json.Value_JArray)_source1)._items;
        return dafny.Tuple3.<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(false, Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
      } else {
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Kit.Json.Value>> _5___mcc_h10 = ((Kit.Json.Value_JObject)_source1)._members;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Kit.Json.Value>> _6_members = _5___mcc_h10;
        return dafny.Tuple3.<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(true, Kit.Json.__default.StringMember(_6_members, dafny.DafnySequence.asUnicodeString("type")), Kit.Json.__default.StringMember(_6_members, dafny.DafnySequence.asUnicodeString("title")));
      }
    }
  }
  public static dafny.Tuple2<Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>> ParseToken(dafny.DafnySequence<? extends dafny.CodePoint> json) {
    Std.Wrappers.Option<Kit.Json.Value> _source0 = Kit.Json.__default.ParseJson(json);
    if (_source0.is_None()) {
      return dafny.Tuple2.<Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
    } else {
      Kit.Json.Value _0___mcc_h0 = ((Std.Wrappers.Option_Some<Kit.Json.Value>)_source0)._value;
      Kit.Json.Value _source1 = _0___mcc_h0;
      if (_source1.is_JNull()) {
        return dafny.Tuple2.<Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
      } else if (_source1.is_JBool()) {
        boolean _1___mcc_h2 = ((Kit.Json.Value_JBool)_source1)._b;
        return dafny.Tuple2.<Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
      } else if (_source1.is_JNumber()) {
        dafny.DafnySequence<? extends dafny.CodePoint> _2___mcc_h4 = ((Kit.Json.Value_JNumber)_source1)._raw;
        return dafny.Tuple2.<Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
      } else if (_source1.is_JString()) {
        dafny.DafnySequence<? extends dafny.CodePoint> _3___mcc_h6 = ((Kit.Json.Value_JString)_source1)._s;
        return dafny.Tuple2.<Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
      } else if (_source1.is_JArray()) {
        dafny.DafnySequence<? extends Kit.Json.Value> _4___mcc_h8 = ((Kit.Json.Value_JArray)_source1)._items;
        return dafny.Tuple2.<Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)));
      } else {
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Kit.Json.Value>> _5___mcc_h10 = ((Kit.Json.Value_JObject)_source1)._members;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Kit.Json.Value>> _6_members = _5___mcc_h10;
        return dafny.Tuple2.<Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(Kit.Json.__default.StringMember(_6_members, dafny.DafnySequence.asUnicodeString("exportedSecret")), Kit.Json.__default.StringMember(_6_members, dafny.DafnySequence.asUnicodeString("requestEnc")));
      }
    }
  }
  public static dafny.DafnySequence<? extends dafny.CodePoint> FormatToken(dafny.DafnySequence<? extends dafny.CodePoint> exportedSecretHex, dafny.DafnySequence<? extends dafny.CodePoint> requestEncHex)
  {
    return dafny.DafnySequence.<dafny.CodePoint>concatenate(dafny.DafnySequence.<dafny.CodePoint>concatenate(dafny.DafnySequence.<dafny.CodePoint>concatenate(dafny.DafnySequence.<dafny.CodePoint>concatenate(dafny.DafnySequence.asUnicodeString("{\"exportedSecret\":\""), Kit.Json.__default.Escape(exportedSecretHex)), dafny.DafnySequence.asUnicodeString("\",\"requestEnc\":\"")), Kit.Json.__default.Escape(requestEncHex)), dafny.DafnySequence.asUnicodeString("\"}"));
  }
  public static SessionStore SessionApply(SessionStore store, SessionAction action)
  {
    SessionAction _source0 = action;
    if (_source0.is_Begin()) {
      return SessionStore.create(((((store).dtor_generation()) == (__default.MaxSeq())) ? ((long) 0L) : ((long) (long) (((store).dtor_generation()) + ((long) 1L)))), Std.Wrappers.Option.<EHBP.Token>create_None(EHBP.Token._typeDescriptor()));
    } else if (_source0.is_Publish()) {
      long _0___mcc_h0 = ((EHBPEvents.SessionAction_Publish)_source0)._generation;
      EHBP.Token _1___mcc_h1 = ((EHBPEvents.SessionAction_Publish)_source0)._token;
      EHBP.Token _2_token = _1___mcc_h1;
      long _3_generation = _0___mcc_h0;
      if ((_3_generation) == ((store).dtor_generation())) {
        SessionStore _4_dt__update__tmp_h0 = store;
        Std.Wrappers.Option<EHBP.Token> _5_dt__update_htoken_h0 = Std.Wrappers.Option.<EHBP.Token>create_Some(EHBP.Token._typeDescriptor(), _2_token);
        return SessionStore.create((_4_dt__update__tmp_h0).dtor_generation(), _5_dt__update_htoken_h0);
      } else {
        return store;
      }
    } else {
      long _6___mcc_h2 = ((EHBPEvents.SessionAction_Clear)_source0)._generation;
      long _7_generation = _6___mcc_h2;
      if ((_7_generation) == ((store).dtor_generation())) {
        SessionStore _8_dt__update__tmp_h1 = store;
        Std.Wrappers.Option<EHBP.Token> _9_dt__update_htoken_h1 = Std.Wrappers.Option.<EHBP.Token>create_None(EHBP.Token._typeDescriptor());
        return SessionStore.create((_8_dt__update__tmp_h1).dtor_generation(), _9_dt__update_htoken_h1);
      } else {
        return store;
      }
    }
  }
  public static dafny.Tuple3<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>> Frames(Dec d, dafny.DafnySequence<? extends java.lang.Byte> buf, java.math.BigInteger i, dafny.DafnySequence<? extends EHBP.Framed> acc)
  {
    TAIL_CALL_START: while (true) {
      dafny.DafnySequence<? extends java.lang.Byte> _pat_let_tv0 = buf;
      java.math.BigInteger _pat_let_tv1 = i;
      dafny.DafnySequence<? extends java.lang.Byte> _pat_let_tv2 = buf;
      java.math.BigInteger _pat_let_tv3 = i;
      if (((java.math.BigInteger.valueOf((buf).length())).subtract(i)).compareTo(java.math.BigInteger.valueOf(4L)) < 0) {
        return dafny.Tuple3.<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>create(acc, ((Dec)(java.lang.Object)(dafny.Helpers.<Dec, Dec>Let(d, boxed54 -> {
  Dec _pat_let27_0 = ((Dec)(java.lang.Object)(boxed54));
  return ((Dec)(java.lang.Object)(dafny.Helpers.<Dec, Dec>Let(_pat_let27_0, boxed55 -> {
    Dec _0_dt__update__tmp_h0 = ((Dec)(java.lang.Object)(boxed55));
    return ((Dec)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Dec>Let((_pat_let_tv0).drop(_pat_let_tv1), boxed56 -> {
      dafny.DafnySequence<? extends java.lang.Byte> _pat_let28_0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed56));
      return ((Dec)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Dec>Let(_pat_let28_0, boxed57 -> {
        dafny.DafnySequence<? extends java.lang.Byte> _1_dt__update_hpending_h0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed57));
        return Dec.create(_1_dt__update_hpending_h0, (_0_dt__update__tmp_h0).dtor_next(), (_0_dt__update__tmp_h0).dtor_framed(), (_0_dt__update__tmp_h0).dtor_requireFrame());
      }
      )));
    }
    )));
  }
  )));
}
))), Std.Wrappers.Option.<EHBP.Code>create_None(EHBP.Code._typeDescriptor()));
      } else {
        int _2_length = Kit.Bytes.__default.U32(buf, i);
        if (((_2_length) == 0 ? 0 : 1) == 0) {
          Dec _in0 = d;
          dafny.DafnySequence<? extends java.lang.Byte> _in1 = buf;
          java.math.BigInteger _in2 = (i).add(java.math.BigInteger.valueOf(4L));
          dafny.DafnySequence<? extends EHBP.Framed> _in3 = acc;
          d = _in0;
          buf = _in1;
          i = _in2;
          acc = _in3;
          continue TAIL_CALL_START;
        } else if (java.lang.Integer.compareUnsigned(_2_length, EHBP.__default.MaxChunkBytes()) > 0) {
          return dafny.Tuple3.<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>create(acc, d, Std.Wrappers.Option.<EHBP.Code>create_Some(EHBP.Code._typeDescriptor(), EHBP.Code.create_ChunkTooLarge()));
        } else if (((java.math.BigInteger.valueOf((buf).length())).subtract(i)).compareTo((java.math.BigInteger.valueOf(4L)).add(dafny.Helpers.unsignedToBigInteger(_2_length))) < 0) {
          return dafny.Tuple3.<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>create(acc, ((Dec)(java.lang.Object)(dafny.Helpers.<Dec, Dec>Let(d, boxed58 -> {
  Dec _pat_let29_0 = ((Dec)(java.lang.Object)(boxed58));
  return ((Dec)(java.lang.Object)(dafny.Helpers.<Dec, Dec>Let(_pat_let29_0, boxed59 -> {
    Dec _3_dt__update__tmp_h1 = ((Dec)(java.lang.Object)(boxed59));
    return ((Dec)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Dec>Let((_pat_let_tv2).drop(_pat_let_tv3), boxed60 -> {
      dafny.DafnySequence<? extends java.lang.Byte> _pat_let30_0 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed60));
      return ((Dec)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends java.lang.Byte>, Dec>Let(_pat_let30_0, boxed61 -> {
        dafny.DafnySequence<? extends java.lang.Byte> _4_dt__update_hpending_h1 = ((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)(boxed61));
        return Dec.create(_4_dt__update_hpending_h1, (_3_dt__update__tmp_h1).dtor_next(), (_3_dt__update__tmp_h1).dtor_framed(), (_3_dt__update__tmp_h1).dtor_requireFrame());
      }
      )));
    }
    )));
  }
  )));
}
))), Std.Wrappers.Option.<EHBP.Code>create_None(EHBP.Code._typeDescriptor()));
        } else if (((d).dtor_next()) == (__default.MaxSeq())) {
          return dafny.Tuple3.<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>create(acc, d, Std.Wrappers.Option.<EHBP.Code>create_Some(EHBP.Code._typeDescriptor(), EHBP.Code.create_SequenceOverflow()));
        } else {
          Dec _in4 = Dec.create(dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), (long) (long) (((d).dtor_next()) + ((long) 1L)), true, (d).dtor_requireFrame());
          dafny.DafnySequence<? extends java.lang.Byte> _in5 = buf;
          java.math.BigInteger _in6 = ((i).add(java.math.BigInteger.valueOf(4L))).add(dafny.Helpers.unsignedToBigInteger(_2_length));
          dafny.DafnySequence<? extends EHBP.Framed> _in7 = dafny.DafnySequence.<EHBP.Framed>concatenate(acc, dafny.DafnySequence.<EHBP.Framed> of(EHBP.Framed._typeDescriptor(), EHBP.Framed.create((d).dtor_next(), (buf).subsequence(dafny.Helpers.toInt(((i).add(java.math.BigInteger.valueOf(4L)))), dafny.Helpers.toInt((((i).add(java.math.BigInteger.valueOf(4L))).add(dafny.Helpers.unsignedToBigInteger(_2_length))))))));
          d = _in4;
          buf = _in5;
          i = _in6;
          acc = _in7;
          continue TAIL_CALL_START;
        }
      }
    }
  }
  public static java.math.BigInteger FrameNeed(dafny.DafnySequence<? extends java.lang.Byte> pending) {
    if ((java.math.BigInteger.valueOf((pending).length())).compareTo(java.math.BigInteger.valueOf(4L)) < 0) {
      return (java.math.BigInteger.valueOf(4L)).subtract(java.math.BigInteger.valueOf((pending).length()));
    } else {
      java.math.BigInteger _0_whole = (java.math.BigInteger.valueOf(4L)).add(dafny.Helpers.unsignedToBigInteger(Kit.Bytes.__default.U32(pending, java.math.BigInteger.ZERO)));
      if ((_0_whole).compareTo(java.math.BigInteger.valueOf((pending).length())) > 0) {
        return (_0_whole).subtract(java.math.BigInteger.valueOf((pending).length()));
      } else {
        return java.math.BigInteger.ONE;
      }
    }
  }
  public static dafny.Tuple3<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>> Push(Dec d, dafny.DafnySequence<? extends java.lang.Byte> data)
  {
    return __default.PushFrom(d, data, java.math.BigInteger.ZERO, dafny.DafnySequence.<EHBP.Framed> empty(EHBP.Framed._typeDescriptor()));
  }
  public static dafny.Tuple3<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>> PushFrom(Dec d, dafny.DafnySequence<? extends java.lang.Byte> data, java.math.BigInteger i, dafny.DafnySequence<? extends EHBP.Framed> acc)
  {
    TAIL_CALL_START: while (true) {
      if ((java.math.BigInteger.valueOf(((d).dtor_pending()).length())).signum() == 0) {
        return __default.Frames(d, data, i, acc);
      } else if (java.util.Objects.equals(i, java.math.BigInteger.valueOf((data).length()))) {
        return dafny.Tuple3.<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>create(acc, d, Std.Wrappers.Option.<EHBP.Code>create_None(EHBP.Code._typeDescriptor()));
      } else {
        java.math.BigInteger _0_take = Std.Math.__default.Min((java.math.BigInteger.valueOf((data).length())).subtract(i), __default.FrameNeed((d).dtor_pending()));
        dafny.Tuple3<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>> _let_tmp_rhs0 = __default.Frames(d, dafny.DafnySequence.<java.lang.Byte>concatenate((d).dtor_pending(), (data).subsequence(dafny.Helpers.toInt((i)), dafny.Helpers.toInt(((i).add(_0_take))))), java.math.BigInteger.ZERO, acc);
        dafny.DafnySequence<? extends EHBP.Framed> _1_frames = ((dafny.DafnySequence<? extends EHBP.Framed>)(java.lang.Object)(((dafny.Tuple3<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>)_let_tmp_rhs0).dtor__0()));
        Dec _2_next = ((Dec)(java.lang.Object)(((dafny.Tuple3<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>)_let_tmp_rhs0).dtor__1()));
        Std.Wrappers.Option<EHBP.Code> _3_err = ((Std.Wrappers.Option<EHBP.Code>)(java.lang.Object)(((dafny.Tuple3<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>)_let_tmp_rhs0).dtor__2()));
        if ((_3_err).is_Some()) {
          return dafny.Tuple3.<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>create(_1_frames, _2_next, _3_err);
        } else {
          Dec _in0 = _2_next;
          dafny.DafnySequence<? extends java.lang.Byte> _in1 = data;
          java.math.BigInteger _in2 = (i).add(_0_take);
          dafny.DafnySequence<? extends EHBP.Framed> _in3 = _1_frames;
          d = _in0;
          data = _in1;
          i = _in2;
          acc = _in3;
          continue TAIL_CALL_START;
        }
      }
    }
  }
  public static Std.Wrappers.Option<EHBP.Code> Finish(Dec d) {
    if (((java.math.BigInteger.valueOf(((d).dtor_pending()).length())).signum() != 0) || (((d).dtor_requireFrame()) && (!((d).dtor_framed())))) {
      return Std.Wrappers.Option.<EHBP.Code>create_Some(EHBP.Code._typeDescriptor(), EHBP.Code.create_FramingTruncated());
    } else {
      return Std.Wrappers.Option.<EHBP.Code>create_None(EHBP.Code._typeDescriptor());
    }
  }
  public static State Initial(EHBP.Origin origin, dafny.DafnySequence<? extends java.lang.Byte> publicKey)
  {
    return State.create(Phase.create_Idle(), origin, publicKey, dafny.DafnySequence.asUnicodeString(""), dafny.DafnySequence.asUnicodeString(""), dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> empty(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR))), (long) 0L, false, EHBP.Token.create(dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor())), __default.NoCtx());
  }
  public static State ResponseOnly(EHBP.Origin origin, EHBP.Token token)
  {
    return State.create(Phase.create_Exchanging(Upload.create_UpDone(), Response.create_AwaitHead(true)), origin, dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.asUnicodeString(""), dafny.DafnySequence.asUnicodeString(""), dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> empty(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR))), (long) 0L, false, token, __default.NoCtx());
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> DecryptStart(EHBP.Token token, java.math.BigInteger status, dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> headers)
  {
    return __default.Step(__default.ResponseOnly(__default.NoOrigin(), token), Event.create_ResponseHead(status, headers, false));
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> DeriveStart(EHBP.Token token, dafny.DafnySequence<? extends java.lang.Byte> responseNonce)
  {
    return __default.Step(__default.ResponseOnly(__default.NoOrigin(), token), Event.create_ResponseHead(java.math.BigInteger.valueOf(200L), dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> of(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>create(EHBP.__default.ResponseNonceHeader(), Kit.Hex.__default.EncodeHex(responseNonce))), false));
  }
  public static Std.Wrappers.Option<dafny.Tuple2<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>>> KeysOf(State s) {
    if ((((s).dtor_phase()).is_Exchanging()) && ((((s).dtor_phase()).dtor_response()).is_Body())) {
      return Std.Wrappers.Option.<dafny.Tuple2<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>>>create_Some(dafny.Tuple2.<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>>_typeDescriptor(Key._typeDescriptor(), NonceBase._typeDescriptor()), dafny.Tuple2.<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>>create(((((s).dtor_phase()).dtor_response()).dtor_keys()).dtor_key(), ((((s).dtor_phase()).dtor_response()).dtor_keys()).dtor_baseNonce()));
    } else {
      return Std.Wrappers.Option.<dafny.Tuple2<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>>>create_None(dafny.Tuple2.<dafny.DafnySequence<? extends java.lang.Byte>, dafny.DafnySequence<? extends java.lang.Byte>>_typeDescriptor(Key._typeDescriptor(), NonceBase._typeDescriptor()));
    }
  }
  public static boolean EmitsOpened(State s, Event e, dafny.DafnySequence<? extends Action> acts)
  {
    return ((dafny.Function3<dafny.DafnySequence<? extends Action>, Event, State, Boolean>)(_0_acts, _1_e, _2_s) -> {return dafny.Helpers.Quantifier(dafny.Helpers.IntegerRange(java.math.BigInteger.ZERO, java.math.BigInteger.valueOf((_0_acts).length())), true, ((_forall_var_0_boxed0) -> {
      java.math.BigInteger _forall_var_0 = ((java.math.BigInteger)(java.lang.Object)(_forall_var_0_boxed0));
      java.math.BigInteger _3_i = (java.math.BigInteger)_forall_var_0;
      return !((((_3_i).signum() != -1) && ((_3_i).compareTo(java.math.BigInteger.valueOf((_0_acts).length())) < 0)) && ((((Action)(java.lang.Object)((_0_acts).select(dafny.Helpers.toInt((_3_i)))))).is_EmitPlaintext())) || ((((((_1_e).is_AeadOpenResult()) && ((_1_e).dtor_ok())) && (((_2_s).dtor_phase()).is_Exchanging())) && ((((_2_s).dtor_phase()).dtor_response()).is_Opening())) && ((((((Action)(java.lang.Object)((_0_acts).select(dafny.Helpers.toInt((_3_i)))))).dtor_data()).equals((_1_e).dtor_plaintext())) || (((((_2_s).dtor_phase()).dtor_response()).dtor_chunks()).contains((((Action)(java.lang.Object)((_0_acts).select(dafny.Helpers.toInt((_3_i)))))).dtor_data()))));
    }));}).apply(acts, e, s);
  }
  public static boolean ChunksFromOpens(State s, Event e, State r)
  {
    return !((((r).dtor_phase()).is_Exchanging()) && ((((r).dtor_phase()).dtor_response()).is_Opening())) || ((((((r).dtor_phase()).dtor_response()).dtor_chunks()).equals(dafny.DafnySequence.<dafny.DafnySequence<? extends java.lang.Byte>> empty(dafny.DafnySequence.<java.lang.Byte>_typeDescriptor(Std.BoundedInts.uint8._typeDescriptor())))) || (((((s).dtor_phase()).is_Exchanging()) && ((((s).dtor_phase()).dtor_response()).is_Opening())) && ((((((r).dtor_phase()).dtor_response()).dtor_chunks()).equals((((s).dtor_phase()).dtor_response()).dtor_chunks())) || ((((e).is_AeadOpenResult()) && ((e).dtor_ok())) && (((((r).dtor_phase()).dtor_response()).dtor_chunks()).equals(dafny.DafnySequence.<dafny.DafnySequence<? extends java.lang.Byte>>concatenate((((s).dtor_phase()).dtor_response()).dtor_chunks(), dafny.DafnySequence.<dafny.DafnySequence<? extends java.lang.Byte>> of(dafny.DafnySequence.<java.lang.Byte>_typeDescriptor(Std.BoundedInts.uint8._typeDescriptor()), (e).dtor_plaintext()))))))));
  }
  public static boolean Contract(State s, Event e, dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> r)
  {
    return (((!(__default.Ends((r).dtor__1())) || ((!(((r).dtor__0()).dtor_published())) && ((((s).dtor_published()) ? (__default.ClearsOnce((r).dtor__1(), (s).dtor_generation())) : (__default.NoClear((r).dtor__1())))))) && (!(!(__default.Ends((r).dtor__1()))) || (__default.NoClear((r).dtor__1())))) && (__default.EmitsOpened(s, e, (r).dtor__1()))) && (__default.ChunksFromOpens(s, e, (r).dtor__0()));
  }
  public static boolean Ending(State s, dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> r)
  {
    return (((((java.math.BigInteger.valueOf(((r).dtor__1()).length())).signum() == 1) && (__default.EndsExchange(((Action)(java.lang.Object)(((r).dtor__1()).select(dafny.Helpers.toInt(((java.math.BigInteger.valueOf(((r).dtor__1()).length())).subtract(java.math.BigInteger.ONE))))))))) && (!(((r).dtor__0()).dtor_published()))) && (__default.NoEmit((r).dtor__1()))) && ((((s).dtor_published()) ? ((((java.math.BigInteger.valueOf(((r).dtor__1()).length())).compareTo(java.math.BigInteger.valueOf(2L)) >= 0) && (java.util.Objects.equals(((Action)(java.lang.Object)(((r).dtor__1()).select(dafny.Helpers.toInt(((java.math.BigInteger.valueOf(((r).dtor__1()).length())).subtract(java.math.BigInteger.valueOf(2L))))))), Action.create_ClearToken((s).dtor_generation())))) && (__default.ClearsOnce((r).dtor__1(), (s).dtor_generation()))) : (__default.NoClear((r).dtor__1()))));
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> End(State s, boolean close, Action last)
  {
    Phase _0_phase = ((java.util.function.Function<Phase, Phase>)(_source0_boxed0) -> {
      Phase _source0 = ((Phase)(java.lang.Object)(_source0_boxed0));
      if (_source0.is_Idle()) {
        return Phase.create_Ended();
      } else if (_source0.is_AwaitSession()) {
        boolean _1___mcc_h0 = ((EHBPEvents.Phase_AwaitSession)_source0)._hasBody;
        return Phase.create_Ended();
      } else if (_source0.is_Peeking()) {
        java.math.BigInteger _2___mcc_h2 = ((EHBPEvents.Phase_Peeking)_source0)._empty;
        return Phase.create_Ended();
      } else if (_source0.is_AwaitSetup()) {
        dafny.DafnySequence<? extends java.lang.Byte> _3___mcc_h4 = ((EHBPEvents.Phase_AwaitSetup)_source0)._first;
        boolean _4___mcc_h5 = ((EHBPEvents.Phase_AwaitSetup)_source0)._firstEof;
        Hpke _5___mcc_h6 = ((EHBPEvents.Phase_AwaitSetup)_source0)._hpke;
        return Phase.create_Ended();
      } else if (_source0.is_AwaitExport()) {
        dafny.DafnySequence<? extends java.lang.Byte> _6___mcc_h10 = ((EHBPEvents.Phase_AwaitExport)_source0)._first;
        boolean _7___mcc_h11 = ((EHBPEvents.Phase_AwaitExport)_source0)._firstEof;
        dafny.DafnySequence<? extends java.lang.Byte> _8___mcc_h12 = ((EHBPEvents.Phase_AwaitExport)_source0)._enc;
        Kit.Hkdf.Job _9___mcc_h13 = ((EHBPEvents.Phase_AwaitExport)_source0)._job;
        return Phase.create_Ended();
      } else if (_source0.is_Exchanging()) {
        Upload _10___mcc_h18 = ((EHBPEvents.Phase_Exchanging)_source0)._upload;
        Response _11___mcc_h19 = ((EHBPEvents.Phase_Exchanging)_source0)._response;
        Upload _12_up = _10___mcc_h18;
        return Phase.create_Exchanging(_12_up, Response.create_RespEnded());
      } else if (_source0.is_DiscAwaitHead()) {
        return Phase.create_Ended();
      } else if (_source0.is_DiscReading()) {
        dafny.DafnySequence<? extends java.lang.Byte> _13___mcc_h22 = ((EHBPEvents.Phase_DiscReading)_source0)._data;
        return Phase.create_Ended();
      } else {
        return Phase.create_Ended();
      }
    }).apply((s).dtor_phase());
    long _14_g = (s).dtor_generation();
    dafny.DafnySequence<? extends Action> _15_acts = (((close) && ((s).dtor_published())) ? (dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Close(Stream.create_ResponseBody()), Action.create_ClearToken(_14_g), last)) : (((close) ? (dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Close(Stream.create_ResponseBody()), last)) : ((((s).dtor_published()) ? (dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_ClearToken(_14_g), last)) : (dafny.DafnySequence.<Action> of(Action._typeDescriptor(), last)))))));
    return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed62 -> {
  State _pat_let31_0 = ((State)(java.lang.Object)(boxed62));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let31_0, boxed63 -> {
    State _16_dt__update__tmp_h0 = ((State)(java.lang.Object)(boxed63));
    return ((State)(java.lang.Object)(dafny.Helpers.<Boolean, State>Let(false, boxed64 -> {
      boolean _pat_let32_0 = ((boolean)(java.lang.Object)(boxed64));
      return ((State)(java.lang.Object)(dafny.Helpers.<Boolean, State>Let(_pat_let32_0, boxed65 -> {
        boolean _17_dt__update_hpublished_h0 = ((boolean)(java.lang.Object)(boxed65));
        return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_0_phase, boxed66 -> {
          Phase _pat_let33_0 = ((Phase)(java.lang.Object)(boxed66));
          return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let33_0, boxed67 -> {
            Phase _18_dt__update_hphase_h0 = ((Phase)(java.lang.Object)(boxed67));
            return State.create(_18_dt__update_hphase_h0, (_16_dt__update__tmp_h0).dtor_origin(), (_16_dt__update__tmp_h0).dtor_publicKey(), (_16_dt__update__tmp_h0).dtor_verb(), (_16_dt__update__tmp_h0).dtor_url(), (_16_dt__update__tmp_h0).dtor_headers(), (_16_dt__update__tmp_h0).dtor_generation(), _17_dt__update_hpublished_h0, (_16_dt__update__tmp_h0).dtor_token(), (_16_dt__update__tmp_h0).dtor_ctx());
          }
          )));
        }
        )));
      }
      )));
    }
    )));
  }
  )));
}
))), _15_acts);
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> Abort(State s, boolean close, EHBP.Code code, dafny.DafnySequence<? extends dafny.CodePoint> message)
  {
    return __default.End(s, close, Action.create_Fail(code, message));
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> Unexpected(State s) {
    return __default.Abort(s, false, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("unexpected event"));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> Piece(dafny.DafnySequence<? extends java.lang.Byte> chunk, int at, int n)
  {
    if ((((at) == 0 ? 0 : 1) == 0) && (java.util.Objects.equals(dafny.Helpers.unsignedToBigInteger(n), java.math.BigInteger.valueOf((chunk).length())))) {
      return chunk;
    } else {
      return (chunk).subsequence(at, (int) ((at) + (n)));
    }
  }
  public static dafny.DafnySequence<? extends Action> FrameWrites(dafny.DafnySequence<? extends java.lang.Byte> ciphertext, BodyEnd end)
  {
    return dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Write(Kit.Bytes.__default.BE32((ciphertext).cardinalityInt()), BodyEnd.create_More()), Action.create_Write(ciphertext, end));
  }
  public static State WithUpload(State s, Upload up)
  {
    State _0_dt__update__tmp_h0 = s;
    Phase _1_dt__update_hphase_h0 = Phase.create_Exchanging(up, ((s).dtor_phase()).dtor_response());
    return State.create(_1_dt__update_hphase_h0, (_0_dt__update__tmp_h0).dtor_origin(), (_0_dt__update__tmp_h0).dtor_publicKey(), (_0_dt__update__tmp_h0).dtor_verb(), (_0_dt__update__tmp_h0).dtor_url(), (_0_dt__update__tmp_h0).dtor_headers(), (_0_dt__update__tmp_h0).dtor_generation(), (_0_dt__update__tmp_h0).dtor_published(), (_0_dt__update__tmp_h0).dtor_token(), (_0_dt__update__tmp_h0).dtor_ctx());
  }
  public static State WithResponse(State s, Response rs)
  {
    State _0_dt__update__tmp_h0 = s;
    Phase _1_dt__update_hphase_h0 = Phase.create_Exchanging(((s).dtor_phase()).dtor_upload(), rs);
    return State.create(_1_dt__update_hphase_h0, (_0_dt__update__tmp_h0).dtor_origin(), (_0_dt__update__tmp_h0).dtor_publicKey(), (_0_dt__update__tmp_h0).dtor_verb(), (_0_dt__update__tmp_h0).dtor_url(), (_0_dt__update__tmp_h0).dtor_headers(), (_0_dt__update__tmp_h0).dtor_generation(), (_0_dt__update__tmp_h0).dtor_published(), (_0_dt__update__tmp_h0).dtor_token(), (_0_dt__update__tmp_h0).dtor_ctx());
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> SendPlain(State s) {
    return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed68 -> {
  State _pat_let34_0 = ((State)(java.lang.Object)(boxed68));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let34_0, boxed69 -> {
    State _0_dt__update__tmp_h0 = ((State)(java.lang.Object)(boxed69));
    return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_Exchanging(Upload.create_NoUpload(), Response.create_AwaitHead(false)), boxed70 -> {
      Phase _pat_let35_0 = ((Phase)(java.lang.Object)(boxed70));
      return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let35_0, boxed71 -> {
        Phase _1_dt__update_hphase_h0 = ((Phase)(java.lang.Object)(boxed71));
        return State.create(_1_dt__update_hphase_h0, (_0_dt__update__tmp_h0).dtor_origin(), (_0_dt__update__tmp_h0).dtor_publicKey(), (_0_dt__update__tmp_h0).dtor_verb(), (_0_dt__update__tmp_h0).dtor_url(), (_0_dt__update__tmp_h0).dtor_headers(), (_0_dt__update__tmp_h0).dtor_generation(), (_0_dt__update__tmp_h0).dtor_published(), (_0_dt__update__tmp_h0).dtor_token(), (_0_dt__update__tmp_h0).dtor_ctx());
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Send((s).dtor_verb(), (s).dtor_url(), (s).dtor_headers(), false)));
  }
  public static boolean ForUpload(Event e) {
    return ((((e).is_Chunk()) || ((e).is_StreamFailed())) && (((e).dtor_stream()).is_RequestBody())) || ((e).is_AeadSealResult());
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> AbortUpload(State s, EHBP.Code code)
  {
    return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithUpload(s, Upload.create_UpDone()), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Write(dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), BodyEnd.create_Aborted(code))));
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> Step(State s, Event e)
  {
    Event _pat_let_tv0 = e;
    if ((e).is_CallerClose()) {
      return __default.End(s, false, Action.create_Close(Stream.create_ResponseBody()));
    } else {
      Phase _source0 = (s).dtor_phase();
      if (_source0.is_Idle()) {
        if ((e).is_Start()) {
          return __default.StepStart(s, e);
        } else if ((e).is_DiscoverStart()) {
          return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed72 -> {
  State _pat_let36_0 = ((State)(java.lang.Object)(boxed72));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let36_0, boxed73 -> {
    State _0_dt__update__tmp_h0 = ((State)(java.lang.Object)(boxed73));
    return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_DiscAwaitHead(), boxed74 -> {
      Phase _pat_let37_0 = ((Phase)(java.lang.Object)(boxed74));
      return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let37_0, boxed75 -> {
        Phase _1_dt__update_hphase_h0 = ((Phase)(java.lang.Object)(boxed75));
        return State.create(_1_dt__update_hphase_h0, (_0_dt__update__tmp_h0).dtor_origin(), (_0_dt__update__tmp_h0).dtor_publicKey(), (_0_dt__update__tmp_h0).dtor_verb(), (_0_dt__update__tmp_h0).dtor_url(), (_0_dt__update__tmp_h0).dtor_headers(), (_0_dt__update__tmp_h0).dtor_generation(), (_0_dt__update__tmp_h0).dtor_published(), (_0_dt__update__tmp_h0).dtor_token(), (_0_dt__update__tmp_h0).dtor_ctx());
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Send(dafny.DafnySequence.asUnicodeString("GET"), dafny.DafnySequence.<dafny.CodePoint>concatenate(EHBP.__default.OriginUrl((s).dtor_origin()), EHBP.__default.KeysPath()), dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> empty(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR))), false)));
        } else {
          return __default.Unexpected(s);
        }
      } else if (_source0.is_AwaitSession()) {
        boolean _2___mcc_h0 = ((EHBPEvents.Phase_AwaitSession)_source0)._hasBody;
        boolean _3_hasBody = _2___mcc_h0;
        if (!((e).is_SessionBegun())) {
          return __default.Unexpected(s);
        } else {
          State _4_begun = ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed76 -> {
            State _pat_let38_0 = ((State)(java.lang.Object)(boxed76));
            return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let38_0, boxed77 -> {
              State _5_dt__update__tmp_h1 = ((State)(java.lang.Object)(boxed77));
              return ((State)(java.lang.Object)(dafny.Helpers.<java.lang.Long, State>Let((_pat_let_tv0).dtor_generation(), boxed78 -> {
                long _pat_let39_0 = ((long)(java.lang.Object)(boxed78));
                return ((State)(java.lang.Object)(dafny.Helpers.<java.lang.Long, State>Let(_pat_let39_0, boxed79 -> {
                  long _6_dt__update_hgeneration_h0 = ((long)(java.lang.Object)(boxed79));
                  return State.create((_5_dt__update__tmp_h1).dtor_phase(), (_5_dt__update__tmp_h1).dtor_origin(), (_5_dt__update__tmp_h1).dtor_publicKey(), (_5_dt__update__tmp_h1).dtor_verb(), (_5_dt__update__tmp_h1).dtor_url(), (_5_dt__update__tmp_h1).dtor_headers(), _6_dt__update_hgeneration_h0, (_5_dt__update__tmp_h1).dtor_published(), (_5_dt__update__tmp_h1).dtor_token(), (_5_dt__update__tmp_h1).dtor_ctx());
                }
                )));
              }
              )));
            }
            )));
          }
          )));
          if (_3_hasBody) {
            return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_4_begun, boxed80 -> {
  State _pat_let40_0 = ((State)(java.lang.Object)(boxed80));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let40_0, boxed81 -> {
    State _7_dt__update__tmp_h2 = ((State)(java.lang.Object)(boxed81));
    return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_Peeking(java.math.BigInteger.ZERO), boxed82 -> {
      Phase _pat_let41_0 = ((Phase)(java.lang.Object)(boxed82));
      return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let41_0, boxed83 -> {
        Phase _8_dt__update_hphase_h1 = ((Phase)(java.lang.Object)(boxed83));
        return State.create(_8_dt__update_hphase_h1, (_7_dt__update__tmp_h2).dtor_origin(), (_7_dt__update__tmp_h2).dtor_publicKey(), (_7_dt__update__tmp_h2).dtor_verb(), (_7_dt__update__tmp_h2).dtor_url(), (_7_dt__update__tmp_h2).dtor_headers(), (_7_dt__update__tmp_h2).dtor_generation(), (_7_dt__update__tmp_h2).dtor_published(), (_7_dt__update__tmp_h2).dtor_token(), (_7_dt__update__tmp_h2).dtor_ctx());
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Read(Stream.create_RequestBody())));
          } else {
            return __default.SendPlain(_4_begun);
          }
        }
      } else if (_source0.is_Peeking()) {
        java.math.BigInteger _9___mcc_h1 = ((EHBPEvents.Phase_Peeking)_source0)._empty;
        java.math.BigInteger _10_empty = _9___mcc_h1;
        Event _source1 = e;
        if (_source1.is_Start()) {
          dafny.DafnySequence<? extends dafny.CodePoint> _11___mcc_h12 = ((EHBPEvents.Event_Start)_source1)._verb;
          dafny.DafnySequence<? extends dafny.CodePoint> _12___mcc_h13 = ((EHBPEvents.Event_Start)_source1)._url;
          dafny.DafnySequence<? extends dafny.CodePoint> _13___mcc_h14 = ((EHBPEvents.Event_Start)_source1)._scheme;
          dafny.DafnySequence<? extends dafny.CodePoint> _14___mcc_h15 = ((EHBPEvents.Event_Start)_source1)._host;
          java.math.BigInteger _15___mcc_h16 = ((EHBPEvents.Event_Start)_source1)._port;
          boolean _16___mcc_h17 = ((EHBPEvents.Event_Start)_source1)._hasPort;
          boolean _17___mcc_h18 = ((EHBPEvents.Event_Start)_source1)._hasUserinfo;
          dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _18___mcc_h19 = ((EHBPEvents.Event_Start)_source1)._headers;
          boolean _19___mcc_h20 = ((EHBPEvents.Event_Start)_source1)._hasBody;
          return __default.Unexpected(s);
        } else if (_source1.is_DiscoverStart()) {
          return __default.Unexpected(s);
        } else if (_source1.is_SessionBegun()) {
          long _20___mcc_h30 = ((EHBPEvents.Event_SessionBegun)_source1)._generation;
          return __default.Unexpected(s);
        } else if (_source1.is_RandomResult()) {
          dafny.DafnySequence<? extends java.lang.Byte> _21___mcc_h32 = ((EHBPEvents.Event_RandomResult)_source1)._data;
          return __default.Unexpected(s);
        } else if (_source1.is_X25519Result()) {
          dafny.DafnySequence<? extends java.lang.Byte> _22___mcc_h34 = ((EHBPEvents.Event_X25519Result)_source1)._point;
          return __default.Unexpected(s);
        } else if (_source1.is_HmacResult()) {
          dafny.DafnySequence<? extends java.lang.Byte> _23___mcc_h36 = ((EHBPEvents.Event_HmacResult)_source1)._mac;
          return __default.Unexpected(s);
        } else if (_source1.is_AeadSealResult()) {
          dafny.DafnySequence<? extends java.lang.Byte> _24___mcc_h38 = ((EHBPEvents.Event_AeadSealResult)_source1)._ciphertext;
          return __default.Unexpected(s);
        } else if (_source1.is_AeadOpenResult()) {
          boolean _25___mcc_h40 = ((EHBPEvents.Event_AeadOpenResult)_source1)._ok;
          dafny.DafnySequence<? extends java.lang.Byte> _26___mcc_h41 = ((EHBPEvents.Event_AeadOpenResult)_source1)._plaintext;
          return __default.Unexpected(s);
        } else if (_source1.is_ResponseHead()) {
          java.math.BigInteger _27___mcc_h44 = ((EHBPEvents.Event_ResponseHead)_source1)._status;
          dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _28___mcc_h45 = ((EHBPEvents.Event_ResponseHead)_source1)._headers;
          boolean _29___mcc_h46 = ((EHBPEvents.Event_ResponseHead)_source1)._redirected;
          return __default.Unexpected(s);
        } else if (_source1.is_Chunk()) {
          Stream _30___mcc_h50 = ((EHBPEvents.Event_Chunk)_source1)._stream;
          dafny.DafnySequence<? extends java.lang.Byte> _31___mcc_h51 = ((EHBPEvents.Event_Chunk)_source1)._data;
          boolean _32___mcc_h52 = ((EHBPEvents.Event_Chunk)_source1)._eof;
          Stream _source2 = _30___mcc_h50;
          if (_source2.is_RequestBody()) {
            boolean _33_eof = _32___mcc_h52;
            dafny.DafnySequence<? extends java.lang.Byte> _34_data = _31___mcc_h51;
            if ((java.math.BigInteger.valueOf((_34_data).length())).compareTo(__default.MaxReadBytes()) > 0) {
              return __default.Abort(s, false, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("request body chunk too large"));
            } else if ((java.math.BigInteger.valueOf((_34_data).length())).signum() == 1) {
              dafny.Tuple2<Hpke, Action> _let_tmp_rhs0 = __default.SenderStart((s).dtor_publicKey(), Kit.Bytes.__default.Ascii(EHBP.__default.HpkeRequestInfo()));
              Hpke _35_h = ((Hpke)(java.lang.Object)(((dafny.Tuple2<Hpke, Action>)_let_tmp_rhs0).dtor__0()));
              Action _36_a = ((Action)(java.lang.Object)(((dafny.Tuple2<Hpke, Action>)_let_tmp_rhs0).dtor__1()));
              return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed84 -> {
  State _pat_let42_0 = ((State)(java.lang.Object)(boxed84));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let42_0, boxed85 -> {
    State _37_dt__update__tmp_h3 = ((State)(java.lang.Object)(boxed85));
    return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_AwaitSetup(_34_data, _33_eof, _35_h), boxed86 -> {
      Phase _pat_let43_0 = ((Phase)(java.lang.Object)(boxed86));
      return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let43_0, boxed87 -> {
        Phase _38_dt__update_hphase_h2 = ((Phase)(java.lang.Object)(boxed87));
        return State.create(_38_dt__update_hphase_h2, (_37_dt__update__tmp_h3).dtor_origin(), (_37_dt__update__tmp_h3).dtor_publicKey(), (_37_dt__update__tmp_h3).dtor_verb(), (_37_dt__update__tmp_h3).dtor_url(), (_37_dt__update__tmp_h3).dtor_headers(), (_37_dt__update__tmp_h3).dtor_generation(), (_37_dt__update__tmp_h3).dtor_published(), (_37_dt__update__tmp_h3).dtor_token(), (_37_dt__update__tmp_h3).dtor_ctx());
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), _36_a));
            } else if (_33_eof) {
              return __default.SendPlain(s);
            } else if (java.util.Objects.equals((_10_empty).add(java.math.BigInteger.ONE), EHBP.__default.MaxEmptyReads())) {
              return __default.Abort(s, false, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("request body made no progress"));
            } else {
              return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed88 -> {
  State _pat_let44_0 = ((State)(java.lang.Object)(boxed88));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let44_0, boxed89 -> {
    State _39_dt__update__tmp_h4 = ((State)(java.lang.Object)(boxed89));
    return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_Peeking((_10_empty).add(java.math.BigInteger.ONE)), boxed90 -> {
      Phase _pat_let45_0 = ((Phase)(java.lang.Object)(boxed90));
      return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let45_0, boxed91 -> {
        Phase _40_dt__update_hphase_h3 = ((Phase)(java.lang.Object)(boxed91));
        return State.create(_40_dt__update_hphase_h3, (_39_dt__update__tmp_h4).dtor_origin(), (_39_dt__update__tmp_h4).dtor_publicKey(), (_39_dt__update__tmp_h4).dtor_verb(), (_39_dt__update__tmp_h4).dtor_url(), (_39_dt__update__tmp_h4).dtor_headers(), (_39_dt__update__tmp_h4).dtor_generation(), (_39_dt__update__tmp_h4).dtor_published(), (_39_dt__update__tmp_h4).dtor_token(), (_39_dt__update__tmp_h4).dtor_ctx());
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Read(Stream.create_RequestBody())));
            }
          } else {
            return __default.Unexpected(s);
          }
        } else if (_source1.is_StreamFailed()) {
          Stream _41___mcc_h56 = ((EHBPEvents.Event_StreamFailed)_source1)._stream;
          Stream _source3 = _41___mcc_h56;
          if (_source3.is_RequestBody()) {
            return __default.Abort(s, false, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("failed to read request body"));
          } else {
            return __default.Unexpected(s);
          }
        } else if (_source1.is_CallerRead()) {
          return __default.Unexpected(s);
        } else {
          return __default.Unexpected(s);
        }
      } else if (_source0.is_AwaitSetup()) {
        dafny.DafnySequence<? extends java.lang.Byte> _42___mcc_h2 = ((EHBPEvents.Phase_AwaitSetup)_source0)._first;
        boolean _43___mcc_h3 = ((EHBPEvents.Phase_AwaitSetup)_source0)._firstEof;
        Hpke _44___mcc_h4 = ((EHBPEvents.Phase_AwaitSetup)_source0)._hpke;
        Hpke _45_h = _44___mcc_h4;
        boolean _46_firstEof = _43___mcc_h3;
        dafny.DafnySequence<? extends java.lang.Byte> _47_first = _42___mcc_h2;
        HpkeOut _source4 = __default.HpkeStep(_45_h, e);
        if (_source4.is_HContinue()) {
          Hpke _48___mcc_h58 = ((EHBPEvents.HpkeOut_HContinue)_source4)._h;
          Action _49___mcc_h59 = ((EHBPEvents.HpkeOut_HContinue)_source4)._action;
          Action _50_a = _49___mcc_h59;
          Hpke _51_next = _48___mcc_h58;
          return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed92 -> {
  State _pat_let46_0 = ((State)(java.lang.Object)(boxed92));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let46_0, boxed93 -> {
    State _52_dt__update__tmp_h5 = ((State)(java.lang.Object)(boxed93));
    return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_AwaitSetup(_47_first, _46_firstEof, _51_next), boxed94 -> {
      Phase _pat_let47_0 = ((Phase)(java.lang.Object)(boxed94));
      return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let47_0, boxed95 -> {
        Phase _53_dt__update_hphase_h4 = ((Phase)(java.lang.Object)(boxed95));
        return State.create(_53_dt__update_hphase_h4, (_52_dt__update__tmp_h5).dtor_origin(), (_52_dt__update__tmp_h5).dtor_publicKey(), (_52_dt__update__tmp_h5).dtor_verb(), (_52_dt__update__tmp_h5).dtor_url(), (_52_dt__update__tmp_h5).dtor_headers(), (_52_dt__update__tmp_h5).dtor_generation(), (_52_dt__update__tmp_h5).dtor_published(), (_52_dt__update__tmp_h5).dtor_token(), (_52_dt__update__tmp_h5).dtor_ctx());
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), _50_a));
        } else if (_source4.is_HReady()) {
          Ctx _54___mcc_h60 = ((EHBPEvents.HpkeOut_HReady)_source4)._ctx;
          dafny.DafnySequence<? extends java.lang.Byte> _55___mcc_h61 = ((EHBPEvents.HpkeOut_HReady)_source4)._enc;
          dafny.DafnySequence<? extends java.lang.Byte> _56_enc = _55___mcc_h61;
          Ctx _57_ctx = _54___mcc_h60;
          Kit.Hkdf.Job _58_job = __default.ExportJob(_57_ctx, Kit.Bytes.__default.Ascii(EHBP.__default.ExportLabel()), EHBP.__default.ExportLength());
          return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed96 -> {
  State _pat_let48_0 = ((State)(java.lang.Object)(boxed96));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let48_0, boxed97 -> {
    State _59_dt__update__tmp_h6 = ((State)(java.lang.Object)(boxed97));
    return ((State)(java.lang.Object)(dafny.Helpers.<Ctx, State>Let(_57_ctx, boxed98 -> {
      Ctx _pat_let49_0 = ((Ctx)(java.lang.Object)(boxed98));
      return ((State)(java.lang.Object)(dafny.Helpers.<Ctx, State>Let(_pat_let49_0, boxed99 -> {
        Ctx _60_dt__update_hctx_h0 = ((Ctx)(java.lang.Object)(boxed99));
        return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_AwaitExport(_47_first, _46_firstEof, _56_enc, _58_job), boxed100 -> {
          Phase _pat_let50_0 = ((Phase)(java.lang.Object)(boxed100));
          return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let50_0, boxed101 -> {
            Phase _61_dt__update_hphase_h5 = ((Phase)(java.lang.Object)(boxed101));
            return State.create(_61_dt__update_hphase_h5, (_59_dt__update__tmp_h6).dtor_origin(), (_59_dt__update__tmp_h6).dtor_publicKey(), (_59_dt__update__tmp_h6).dtor_verb(), (_59_dt__update__tmp_h6).dtor_url(), (_59_dt__update__tmp_h6).dtor_headers(), (_59_dt__update__tmp_h6).dtor_generation(), (_59_dt__update__tmp_h6).dtor_published(), (_59_dt__update__tmp_h6).dtor_token(), _60_dt__update_hctx_h0);
          }
          )));
        }
        )));
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), __default.JobAction(_58_job)));
        } else {
          EHBP.Code _62___mcc_h62 = ((EHBPEvents.HpkeOut_HFailed)_source4)._code;
          dafny.DafnySequence<? extends dafny.CodePoint> _63___mcc_h63 = ((EHBPEvents.HpkeOut_HFailed)_source4)._message;
          dafny.DafnySequence<? extends dafny.CodePoint> _64_message = _63___mcc_h63;
          EHBP.Code _65_code = _62___mcc_h62;
          return __default.Abort(s, false, _65_code, _64_message);
        }
      } else if (_source0.is_AwaitExport()) {
        dafny.DafnySequence<? extends java.lang.Byte> _66___mcc_h5 = ((EHBPEvents.Phase_AwaitExport)_source0)._first;
        boolean _67___mcc_h6 = ((EHBPEvents.Phase_AwaitExport)_source0)._firstEof;
        dafny.DafnySequence<? extends java.lang.Byte> _68___mcc_h7 = ((EHBPEvents.Phase_AwaitExport)_source0)._enc;
        Kit.Hkdf.Job _69___mcc_h8 = ((EHBPEvents.Phase_AwaitExport)_source0)._job;
        Kit.Hkdf.Job _70_job = _69___mcc_h8;
        dafny.DafnySequence<? extends java.lang.Byte> _71_enc = _68___mcc_h7;
        boolean _72_firstEof = _67___mcc_h6;
        dafny.DafnySequence<? extends java.lang.Byte> _73_first = _66___mcc_h5;
        if (!((e).is_HmacResult())) {
          return __default.Unexpected(s);
        } else {
          Kit.Hkdf.JobOut _source5 = Kit.Hkdf.__default.JobStep(_70_job, (e).dtor_mac());
          if (_source5.is_Pending()) {
            Kit.Hkdf.Job _74___mcc_h64 = ((Kit.Hkdf.JobOut_Pending)_source5)._job;
            Kit.Hkdf.Job _75_next = _74___mcc_h64;
            return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed102 -> {
  State _pat_let51_0 = ((State)(java.lang.Object)(boxed102));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let51_0, boxed103 -> {
    State _76_dt__update__tmp_h7 = ((State)(java.lang.Object)(boxed103));
    return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_AwaitExport(_73_first, _72_firstEof, _71_enc, _75_next), boxed104 -> {
      Phase _pat_let52_0 = ((Phase)(java.lang.Object)(boxed104));
      return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let52_0, boxed105 -> {
        Phase _77_dt__update_hphase_h6 = ((Phase)(java.lang.Object)(boxed105));
        return State.create(_77_dt__update_hphase_h6, (_76_dt__update__tmp_h7).dtor_origin(), (_76_dt__update__tmp_h7).dtor_publicKey(), (_76_dt__update__tmp_h7).dtor_verb(), (_76_dt__update__tmp_h7).dtor_url(), (_76_dt__update__tmp_h7).dtor_headers(), (_76_dt__update__tmp_h7).dtor_generation(), (_76_dt__update__tmp_h7).dtor_published(), (_76_dt__update__tmp_h7).dtor_token(), (_76_dt__update__tmp_h7).dtor_ctx());
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), __default.JobAction(_75_next)));
          } else if (_source5.is_Output()) {
            dafny.DafnySequence<? extends java.lang.Byte> _78___mcc_h65 = ((Kit.Hkdf.JobOut_Output)_source5)._data;
            dafny.DafnySequence<? extends java.lang.Byte> _79_secret = _78___mcc_h65;
            if (!java.util.Objects.equals(java.math.BigInteger.valueOf((_71_enc).length()), EHBP.__default.RequestEncLength())) {
              return __default.Abort(s, false, EHBP.Code.create_HpkeSetupFailed(), dafny.DafnySequence.asUnicodeString("HPKE sender setup failed"));
            } else if (!java.util.Objects.equals(java.math.BigInteger.valueOf((_79_secret).length()), EHBP.__default.ExportLength())) {
              return __default.Abort(s, false, EHBP.Code.create_HpkeSetupFailed(), dafny.DafnySequence.asUnicodeString("HPKE export failed"));
            } else {
              EHBP.Token _80_token = EHBP.Token.create(_79_secret, _71_enc);
              dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _81_headers = dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>>concatenate((s).dtor_headers(), dafny.DafnySequence.<dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> of(dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>_typeDescriptor(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), dafny.Tuple2.<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>create(EHBP.__default.EncapsulatedKeyHeader(), Kit.Hex.__default.EncodeHex(_71_enc))));
              return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed106 -> {
  State _pat_let53_0 = ((State)(java.lang.Object)(boxed106));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let53_0, boxed107 -> {
    State _82_dt__update__tmp_h8 = ((State)(java.lang.Object)(boxed107));
    return ((State)(java.lang.Object)(dafny.Helpers.<EHBP.Token, State>Let(_80_token, boxed108 -> {
      EHBP.Token _pat_let54_0 = ((EHBP.Token)(java.lang.Object)(boxed108));
      return ((State)(java.lang.Object)(dafny.Helpers.<EHBP.Token, State>Let(_pat_let54_0, boxed109 -> {
        EHBP.Token _83_dt__update_htoken_h0 = ((EHBP.Token)(java.lang.Object)(boxed109));
        return ((State)(java.lang.Object)(dafny.Helpers.<Boolean, State>Let(true, boxed110 -> {
          boolean _pat_let55_0 = ((boolean)(java.lang.Object)(boxed110));
          return ((State)(java.lang.Object)(dafny.Helpers.<Boolean, State>Let(_pat_let55_0, boxed111 -> {
            boolean _84_dt__update_hpublished_h0 = ((boolean)(java.lang.Object)(boxed111));
            return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_Exchanging(Upload.create_Sealing(_73_first, 0, _72_firstEof), Response.create_AwaitHead(true)), boxed112 -> {
              Phase _pat_let56_0 = ((Phase)(java.lang.Object)(boxed112));
              return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let56_0, boxed113 -> {
                Phase _85_dt__update_hphase_h7 = ((Phase)(java.lang.Object)(boxed113));
                return State.create(_85_dt__update_hphase_h7, (_82_dt__update__tmp_h8).dtor_origin(), (_82_dt__update__tmp_h8).dtor_publicKey(), (_82_dt__update__tmp_h8).dtor_verb(), (_82_dt__update__tmp_h8).dtor_url(), (_82_dt__update__tmp_h8).dtor_headers(), (_82_dt__update__tmp_h8).dtor_generation(), _84_dt__update_hpublished_h0, _83_dt__update_htoken_h0, (_82_dt__update__tmp_h8).dtor_ctx());
              }
              )));
            }
            )));
          }
          )));
        }
        )));
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_PublishToken((s).dtor_generation(), _79_secret, _71_enc), Action.create_Send((s).dtor_verb(), (s).dtor_url(), _81_headers, true), __default.SealAction((s).dtor_ctx(), __default.Piece(_73_first, 0, Kit.Bytes.__default.Min32((_73_first).cardinalityInt(), EHBP.__default.RequestFrameBytes())))));
            }
          } else {
            dafny.DafnySequence<? extends dafny.CodePoint> _86___mcc_h66 = ((Kit.Hkdf.JobOut_JobFailed)_source5)._message;
            dafny.DafnySequence<? extends dafny.CodePoint> _87_message = _86___mcc_h66;
            return __default.Abort(s, false, EHBP.Code.create_HpkeSetupFailed(), _87_message);
          }
        }
      } else if (_source0.is_Exchanging()) {
        Upload _88___mcc_h9 = ((EHBPEvents.Phase_Exchanging)_source0)._upload;
        Response _89___mcc_h10 = ((EHBPEvents.Phase_Exchanging)_source0)._response;
        Response _90_rs = _89___mcc_h10;
        Upload _91_up = _88___mcc_h9;
        if (__default.ForUpload(e)) {
          return __default.StepUpload(s, _91_up, e);
        } else {
          return __default.StepResponse(s, _90_rs, e);
        }
      } else if (_source0.is_DiscAwaitHead()) {
        Event _source6 = e;
        if (_source6.is_Start()) {
          dafny.DafnySequence<? extends dafny.CodePoint> _92___mcc_h67 = ((EHBPEvents.Event_Start)_source6)._verb;
          dafny.DafnySequence<? extends dafny.CodePoint> _93___mcc_h68 = ((EHBPEvents.Event_Start)_source6)._url;
          dafny.DafnySequence<? extends dafny.CodePoint> _94___mcc_h69 = ((EHBPEvents.Event_Start)_source6)._scheme;
          dafny.DafnySequence<? extends dafny.CodePoint> _95___mcc_h70 = ((EHBPEvents.Event_Start)_source6)._host;
          java.math.BigInteger _96___mcc_h71 = ((EHBPEvents.Event_Start)_source6)._port;
          boolean _97___mcc_h72 = ((EHBPEvents.Event_Start)_source6)._hasPort;
          boolean _98___mcc_h73 = ((EHBPEvents.Event_Start)_source6)._hasUserinfo;
          dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _99___mcc_h74 = ((EHBPEvents.Event_Start)_source6)._headers;
          boolean _100___mcc_h75 = ((EHBPEvents.Event_Start)_source6)._hasBody;
          return __default.Unexpected(s);
        } else if (_source6.is_DiscoverStart()) {
          return __default.Unexpected(s);
        } else if (_source6.is_SessionBegun()) {
          long _101___mcc_h85 = ((EHBPEvents.Event_SessionBegun)_source6)._generation;
          return __default.Unexpected(s);
        } else if (_source6.is_RandomResult()) {
          dafny.DafnySequence<? extends java.lang.Byte> _102___mcc_h87 = ((EHBPEvents.Event_RandomResult)_source6)._data;
          return __default.Unexpected(s);
        } else if (_source6.is_X25519Result()) {
          dafny.DafnySequence<? extends java.lang.Byte> _103___mcc_h89 = ((EHBPEvents.Event_X25519Result)_source6)._point;
          return __default.Unexpected(s);
        } else if (_source6.is_HmacResult()) {
          dafny.DafnySequence<? extends java.lang.Byte> _104___mcc_h91 = ((EHBPEvents.Event_HmacResult)_source6)._mac;
          return __default.Unexpected(s);
        } else if (_source6.is_AeadSealResult()) {
          dafny.DafnySequence<? extends java.lang.Byte> _105___mcc_h93 = ((EHBPEvents.Event_AeadSealResult)_source6)._ciphertext;
          return __default.Unexpected(s);
        } else if (_source6.is_AeadOpenResult()) {
          boolean _106___mcc_h95 = ((EHBPEvents.Event_AeadOpenResult)_source6)._ok;
          dafny.DafnySequence<? extends java.lang.Byte> _107___mcc_h96 = ((EHBPEvents.Event_AeadOpenResult)_source6)._plaintext;
          return __default.Unexpected(s);
        } else if (_source6.is_ResponseHead()) {
          java.math.BigInteger _108___mcc_h99 = ((EHBPEvents.Event_ResponseHead)_source6)._status;
          dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _109___mcc_h100 = ((EHBPEvents.Event_ResponseHead)_source6)._headers;
          boolean _110___mcc_h101 = ((EHBPEvents.Event_ResponseHead)_source6)._redirected;
          boolean _111_redirected = _110___mcc_h101;
          dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _112_headers = _109___mcc_h100;
          java.math.BigInteger _113_status = _108___mcc_h99;
          if (((_113_status).compareTo(java.math.BigInteger.valueOf(100L)) < 0) || ((_113_status).compareTo(java.math.BigInteger.valueOf(599L)) > 0)) {
            return __default.Abort(s, true, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("failed to get server public key"));
          } else {
            Std.Wrappers.Result<dafny.Tuple0, EHBP.Fault> _source7 = EHBP.__default.ClassifyDiscovery(EHBP.Head.create(_113_status, _112_headers, _111_redirected));
            if (_source7.is_Success()) {
              dafny.Tuple0 _114___mcc_h113 = ((Std.Wrappers.Result_Success<dafny.Tuple0, EHBP.Fault>)_source7)._value;
              return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed114 -> {
  State _pat_let57_0 = ((State)(java.lang.Object)(boxed114));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let57_0, boxed115 -> {
    State _115_dt__update__tmp_h9 = ((State)(java.lang.Object)(boxed115));
    return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_DiscReading(dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor())), boxed116 -> {
      Phase _pat_let58_0 = ((Phase)(java.lang.Object)(boxed116));
      return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let58_0, boxed117 -> {
        Phase _116_dt__update_hphase_h8 = ((Phase)(java.lang.Object)(boxed117));
        return State.create(_116_dt__update_hphase_h8, (_115_dt__update__tmp_h9).dtor_origin(), (_115_dt__update__tmp_h9).dtor_publicKey(), (_115_dt__update__tmp_h9).dtor_verb(), (_115_dt__update__tmp_h9).dtor_url(), (_115_dt__update__tmp_h9).dtor_headers(), (_115_dt__update__tmp_h9).dtor_generation(), (_115_dt__update__tmp_h9).dtor_published(), (_115_dt__update__tmp_h9).dtor_token(), (_115_dt__update__tmp_h9).dtor_ctx());
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Read(Stream.create_ResponseBody())));
            } else {
              EHBP.Fault _117___mcc_h114 = ((Std.Wrappers.Result_Failure<dafny.Tuple0, EHBP.Fault>)_source7)._error;
              EHBP.Fault _source8 = _117___mcc_h114;
              EHBP.Code _118___mcc_h115 = ((EHBP.Fault)_source8)._code;
              dafny.DafnySequence<? extends dafny.CodePoint> _119___mcc_h116 = ((EHBP.Fault)_source8)._message;
              dafny.DafnySequence<? extends dafny.CodePoint> _120_message = _119___mcc_h116;
              EHBP.Code _121_code = _118___mcc_h115;
              return __default.Abort(s, true, _121_code, _120_message);
            }
          }
        } else if (_source6.is_Chunk()) {
          Stream _122___mcc_h105 = ((EHBPEvents.Event_Chunk)_source6)._stream;
          dafny.DafnySequence<? extends java.lang.Byte> _123___mcc_h106 = ((EHBPEvents.Event_Chunk)_source6)._data;
          boolean _124___mcc_h107 = ((EHBPEvents.Event_Chunk)_source6)._eof;
          return __default.Unexpected(s);
        } else if (_source6.is_StreamFailed()) {
          Stream _125___mcc_h111 = ((EHBPEvents.Event_StreamFailed)_source6)._stream;
          Stream _source9 = _125___mcc_h111;
          if (_source9.is_RequestBody()) {
            return __default.Unexpected(s);
          } else {
            return __default.Abort(s, false, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("failed to get server public key"));
          }
        } else if (_source6.is_CallerRead()) {
          return __default.Unexpected(s);
        } else {
          return __default.Unexpected(s);
        }
      } else if (_source0.is_DiscReading()) {
        dafny.DafnySequence<? extends java.lang.Byte> _126___mcc_h11 = ((EHBPEvents.Phase_DiscReading)_source0)._data;
        dafny.DafnySequence<? extends java.lang.Byte> _127_data = _126___mcc_h11;
        Event _source10 = e;
        if (_source10.is_Start()) {
          dafny.DafnySequence<? extends dafny.CodePoint> _128___mcc_h117 = ((EHBPEvents.Event_Start)_source10)._verb;
          dafny.DafnySequence<? extends dafny.CodePoint> _129___mcc_h118 = ((EHBPEvents.Event_Start)_source10)._url;
          dafny.DafnySequence<? extends dafny.CodePoint> _130___mcc_h119 = ((EHBPEvents.Event_Start)_source10)._scheme;
          dafny.DafnySequence<? extends dafny.CodePoint> _131___mcc_h120 = ((EHBPEvents.Event_Start)_source10)._host;
          java.math.BigInteger _132___mcc_h121 = ((EHBPEvents.Event_Start)_source10)._port;
          boolean _133___mcc_h122 = ((EHBPEvents.Event_Start)_source10)._hasPort;
          boolean _134___mcc_h123 = ((EHBPEvents.Event_Start)_source10)._hasUserinfo;
          dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _135___mcc_h124 = ((EHBPEvents.Event_Start)_source10)._headers;
          boolean _136___mcc_h125 = ((EHBPEvents.Event_Start)_source10)._hasBody;
          return __default.Unexpected(s);
        } else if (_source10.is_DiscoverStart()) {
          return __default.Unexpected(s);
        } else if (_source10.is_SessionBegun()) {
          long _137___mcc_h135 = ((EHBPEvents.Event_SessionBegun)_source10)._generation;
          return __default.Unexpected(s);
        } else if (_source10.is_RandomResult()) {
          dafny.DafnySequence<? extends java.lang.Byte> _138___mcc_h137 = ((EHBPEvents.Event_RandomResult)_source10)._data;
          return __default.Unexpected(s);
        } else if (_source10.is_X25519Result()) {
          dafny.DafnySequence<? extends java.lang.Byte> _139___mcc_h139 = ((EHBPEvents.Event_X25519Result)_source10)._point;
          return __default.Unexpected(s);
        } else if (_source10.is_HmacResult()) {
          dafny.DafnySequence<? extends java.lang.Byte> _140___mcc_h141 = ((EHBPEvents.Event_HmacResult)_source10)._mac;
          return __default.Unexpected(s);
        } else if (_source10.is_AeadSealResult()) {
          dafny.DafnySequence<? extends java.lang.Byte> _141___mcc_h143 = ((EHBPEvents.Event_AeadSealResult)_source10)._ciphertext;
          return __default.Unexpected(s);
        } else if (_source10.is_AeadOpenResult()) {
          boolean _142___mcc_h145 = ((EHBPEvents.Event_AeadOpenResult)_source10)._ok;
          dafny.DafnySequence<? extends java.lang.Byte> _143___mcc_h146 = ((EHBPEvents.Event_AeadOpenResult)_source10)._plaintext;
          return __default.Unexpected(s);
        } else if (_source10.is_ResponseHead()) {
          java.math.BigInteger _144___mcc_h149 = ((EHBPEvents.Event_ResponseHead)_source10)._status;
          dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _145___mcc_h150 = ((EHBPEvents.Event_ResponseHead)_source10)._headers;
          boolean _146___mcc_h151 = ((EHBPEvents.Event_ResponseHead)_source10)._redirected;
          return __default.Unexpected(s);
        } else if (_source10.is_Chunk()) {
          Stream _147___mcc_h155 = ((EHBPEvents.Event_Chunk)_source10)._stream;
          dafny.DafnySequence<? extends java.lang.Byte> _148___mcc_h156 = ((EHBPEvents.Event_Chunk)_source10)._data;
          boolean _149___mcc_h157 = ((EHBPEvents.Event_Chunk)_source10)._eof;
          Stream _source11 = _147___mcc_h155;
          if (_source11.is_RequestBody()) {
            return __default.Unexpected(s);
          } else {
            boolean _150_eof = _149___mcc_h157;
            dafny.DafnySequence<? extends java.lang.Byte> _151_chunk = _148___mcc_h156;
            dafny.DafnySequence<? extends java.lang.Byte> _152_grown = dafny.DafnySequence.<java.lang.Byte>concatenate(_127_data, _151_chunk);
            if (((java.math.BigInteger.valueOf((_152_grown).length())).compareTo(EHBP.__default.MaxKeyConfigBytes()) <= 0) && (!(_150_eof))) {
              return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed118 -> {
  State _pat_let59_0 = ((State)(java.lang.Object)(boxed118));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let59_0, boxed119 -> {
    State _153_dt__update__tmp_h10 = ((State)(java.lang.Object)(boxed119));
    return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_DiscReading(_152_grown), boxed120 -> {
      Phase _pat_let60_0 = ((Phase)(java.lang.Object)(boxed120));
      return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let60_0, boxed121 -> {
        Phase _154_dt__update_hphase_h9 = ((Phase)(java.lang.Object)(boxed121));
        return State.create(_154_dt__update_hphase_h9, (_153_dt__update__tmp_h10).dtor_origin(), (_153_dt__update__tmp_h10).dtor_publicKey(), (_153_dt__update__tmp_h10).dtor_verb(), (_153_dt__update__tmp_h10).dtor_url(), (_153_dt__update__tmp_h10).dtor_headers(), (_153_dt__update__tmp_h10).dtor_generation(), (_153_dt__update__tmp_h10).dtor_published(), (_153_dt__update__tmp_h10).dtor_token(), (_153_dt__update__tmp_h10).dtor_ctx());
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Read(Stream.create_ResponseBody())));
            } else {
              Std.Wrappers.Result<dafny.DafnySequence<? extends java.lang.Byte>, EHBP.Fault> _source12 = EHBP.__default.ParseConfig(_152_grown);
              if (_source12.is_Success()) {
                dafny.DafnySequence<? extends java.lang.Byte> _155___mcc_h163 = ((Std.Wrappers.Result_Success<dafny.DafnySequence<? extends java.lang.Byte>, EHBP.Fault>)_source12)._value;
                dafny.DafnySequence<? extends java.lang.Byte> _156_pk = _155___mcc_h163;
                return __default.End(s, true, Action.create_Discovered(_156_pk));
              } else {
                EHBP.Fault _157___mcc_h164 = ((Std.Wrappers.Result_Failure<dafny.DafnySequence<? extends java.lang.Byte>, EHBP.Fault>)_source12)._error;
                EHBP.Fault _source13 = _157___mcc_h164;
                EHBP.Code _158___mcc_h165 = ((EHBP.Fault)_source13)._code;
                dafny.DafnySequence<? extends dafny.CodePoint> _159___mcc_h166 = ((EHBP.Fault)_source13)._message;
                dafny.DafnySequence<? extends dafny.CodePoint> _160_message = _159___mcc_h166;
                EHBP.Code _161_code = _158___mcc_h165;
                return __default.Abort(s, true, _161_code, _160_message);
              }
            }
          }
        } else if (_source10.is_StreamFailed()) {
          Stream _162___mcc_h161 = ((EHBPEvents.Event_StreamFailed)_source10)._stream;
          Stream _source14 = _162___mcc_h161;
          if (_source14.is_RequestBody()) {
            return __default.Unexpected(s);
          } else {
            return __default.Abort(s, true, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("failed to read key configuration"));
          }
        } else if (_source10.is_CallerRead()) {
          return __default.Unexpected(s);
        } else {
          return __default.Unexpected(s);
        }
      } else {
        return __default.Unexpected(s);
      }
    }
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> StepStart(State s, Event e)
  {
    Event _pat_let_tv0 = e;
    Event _pat_let_tv1 = e;
    Event _pat_let_tv2 = e;
    Event _pat_let_tv3 = e;
    Std.Wrappers.Result<EHBP.Origin, EHBP.Fault> _0_target = EHBP.__default.MakeOrigin((e).dtor_scheme(), (e).dtor_host(), (((e).dtor_hasPort()) ? (Std.Wrappers.Option.<java.math.BigInteger>create_Some(dafny.TypeDescriptor.BIG_INTEGER, (e).dtor_port())) : (Std.Wrappers.Option.<java.math.BigInteger>create_None(dafny.TypeDescriptor.BIG_INTEGER))), (e).dtor_hasUserinfo());
    Std.Wrappers.Result<dafny.Tuple0, EHBP.Fault> _source0 = EHBP.__default.ValidateRequest((s).dtor_origin(), _0_target, (e).dtor_headers());
    if (_source0.is_Success()) {
      dafny.Tuple0 _1___mcc_h0 = ((Std.Wrappers.Result_Success<dafny.Tuple0, EHBP.Fault>)_source0)._value;
      return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed122 -> {
  State _pat_let61_0 = ((State)(java.lang.Object)(boxed122));
  return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let61_0, boxed123 -> {
    State _2_dt__update__tmp_h0 = ((State)(java.lang.Object)(boxed123));
    return ((State)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>>, State>Let(EHBP.__default.DropFraming((_pat_let_tv0).dtor_headers()), boxed124 -> {
      dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _pat_let62_0 = ((dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>>)(java.lang.Object)(boxed124));
      return ((State)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>>, State>Let(_pat_let62_0, boxed125 -> {
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _3_dt__update_hheaders_h0 = ((dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>>)(java.lang.Object)(boxed125));
        return ((State)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends dafny.CodePoint>, State>Let((_pat_let_tv1).dtor_url(), boxed126 -> {
          dafny.DafnySequence<? extends dafny.CodePoint> _pat_let63_0 = ((dafny.DafnySequence<? extends dafny.CodePoint>)(java.lang.Object)(boxed126));
          return ((State)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends dafny.CodePoint>, State>Let(_pat_let63_0, boxed127 -> {
            dafny.DafnySequence<? extends dafny.CodePoint> _4_dt__update_hurl_h0 = ((dafny.DafnySequence<? extends dafny.CodePoint>)(java.lang.Object)(boxed127));
            return ((State)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends dafny.CodePoint>, State>Let((_pat_let_tv2).dtor_verb(), boxed128 -> {
              dafny.DafnySequence<? extends dafny.CodePoint> _pat_let64_0 = ((dafny.DafnySequence<? extends dafny.CodePoint>)(java.lang.Object)(boxed128));
              return ((State)(java.lang.Object)(dafny.Helpers.<dafny.DafnySequence<? extends dafny.CodePoint>, State>Let(_pat_let64_0, boxed129 -> {
                dafny.DafnySequence<? extends dafny.CodePoint> _5_dt__update_hverb_h0 = ((dafny.DafnySequence<? extends dafny.CodePoint>)(java.lang.Object)(boxed129));
                return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(Phase.create_AwaitSession((_pat_let_tv3).dtor_hasBody()), boxed130 -> {
                  Phase _pat_let65_0 = ((Phase)(java.lang.Object)(boxed130));
                  return ((State)(java.lang.Object)(dafny.Helpers.<Phase, State>Let(_pat_let65_0, boxed131 -> {
                    Phase _6_dt__update_hphase_h0 = ((Phase)(java.lang.Object)(boxed131));
                    return State.create(_6_dt__update_hphase_h0, (_2_dt__update__tmp_h0).dtor_origin(), (_2_dt__update__tmp_h0).dtor_publicKey(), _5_dt__update_hverb_h0, _4_dt__update_hurl_h0, _3_dt__update_hheaders_h0, (_2_dt__update__tmp_h0).dtor_generation(), (_2_dt__update__tmp_h0).dtor_published(), (_2_dt__update__tmp_h0).dtor_token(), (_2_dt__update__tmp_h0).dtor_ctx());
                  }
                  )));
                }
                )));
              }
              )));
            }
            )));
          }
          )));
        }
        )));
      }
      )));
    }
    )));
  }
  )));
}
))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_BeginSession()));
    } else {
      EHBP.Fault _7___mcc_h1 = ((Std.Wrappers.Result_Failure<dafny.Tuple0, EHBP.Fault>)_source0)._error;
      EHBP.Fault _source1 = _7___mcc_h1;
      EHBP.Code _8___mcc_h2 = ((EHBP.Fault)_source1)._code;
      dafny.DafnySequence<? extends dafny.CodePoint> _9___mcc_h3 = ((EHBP.Fault)_source1)._message;
      dafny.DafnySequence<? extends dafny.CodePoint> _10_message = _9___mcc_h3;
      EHBP.Code _11_code = _8___mcc_h2;
      return __default.Abort(s, false, _11_code, _10_message);
    }
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> StepUpload(State s, Upload up, Event e)
  {
    State _pat_let_tv0 = s;
    Upload _source0 = up;
    if (_source0.is_NoUpload()) {
      return __default.AbortUpload(s, EHBP.Code.create_Transport());
    } else if (_source0.is_Sealing()) {
      dafny.DafnySequence<? extends java.lang.Byte> _0___mcc_h0 = ((EHBPEvents.Upload_Sealing)_source0)._plaintext;
      int _1___mcc_h1 = ((EHBPEvents.Upload_Sealing)_source0)._offset;
      boolean _2___mcc_h2 = ((EHBPEvents.Upload_Sealing)_source0)._eof;
      boolean _3_eof = _2___mcc_h2;
      int _4_offset = _1___mcc_h1;
      dafny.DafnySequence<? extends java.lang.Byte> _5_plaintext = _0___mcc_h0;
      int _6_size = (_5_plaintext).cardinalityInt();
      int _7_at = Kit.Bytes.__default.Min32(_4_offset, _6_size);
      int _8_n = Kit.Bytes.__default.Min32((int) ((_6_size) - (_7_at)), EHBP.__default.RequestFrameBytes());
      if (!((e).is_AeadSealResult())) {
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      } else if (!java.util.Objects.equals(java.math.BigInteger.valueOf(((e).dtor_ciphertext()).length()), (dafny.Helpers.unsignedToBigInteger(_8_n)).add(EHBP.__default.AeadTagLength()))) {
        return __default.AbortUpload(s, EHBP.Code.create_HpkeSetupFailed());
      } else if ((((s).dtor_ctx()).dtor_seqNo()) == (__default.MaxSeq())) {
        return __default.AbortUpload(s, EHBP.Code.create_SequenceOverflow());
      } else {
        State _9_bumped = ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(s, boxed132 -> {
          State _pat_let66_0 = ((State)(java.lang.Object)(boxed132));
          return ((State)(java.lang.Object)(dafny.Helpers.<State, State>Let(_pat_let66_0, boxed133 -> {
            State _10_dt__update__tmp_h0 = ((State)(java.lang.Object)(boxed133));
            return ((State)(java.lang.Object)(dafny.Helpers.<Ctx, State>Let(__default.Bump((_pat_let_tv0).dtor_ctx()), boxed134 -> {
              Ctx _pat_let67_0 = ((Ctx)(java.lang.Object)(boxed134));
              return ((State)(java.lang.Object)(dafny.Helpers.<Ctx, State>Let(_pat_let67_0, boxed135 -> {
                Ctx _11_dt__update_hctx_h0 = ((Ctx)(java.lang.Object)(boxed135));
                return State.create((_10_dt__update__tmp_h0).dtor_phase(), (_10_dt__update__tmp_h0).dtor_origin(), (_10_dt__update__tmp_h0).dtor_publicKey(), (_10_dt__update__tmp_h0).dtor_verb(), (_10_dt__update__tmp_h0).dtor_url(), (_10_dt__update__tmp_h0).dtor_headers(), (_10_dt__update__tmp_h0).dtor_generation(), (_10_dt__update__tmp_h0).dtor_published(), (_10_dt__update__tmp_h0).dtor_token(), _11_dt__update_hctx_h0);
              }
              )));
            }
            )));
          }
          )));
        }
        )));
        int _12_next = (int) ((_7_at) + (_8_n));
        if (java.lang.Integer.compareUnsigned(_12_next, _6_size) < 0) {
          return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithUpload(_9_bumped, Upload.create_Sealing(_5_plaintext, _12_next, _3_eof)), dafny.DafnySequence.<Action>concatenate(__default.FrameWrites((e).dtor_ciphertext(), BodyEnd.create_More()), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), __default.SealAction((_9_bumped).dtor_ctx(), __default.Piece(_5_plaintext, _12_next, Kit.Bytes.__default.Min32((int) ((_6_size) - (_12_next)), EHBP.__default.RequestFrameBytes()))))));
        } else if (_3_eof) {
          return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithUpload(_9_bumped, Upload.create_UpDone()), __default.FrameWrites((e).dtor_ciphertext(), BodyEnd.create_Last()));
        } else {
          return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithUpload(_9_bumped, Upload.create_UpReading(java.math.BigInteger.ZERO)), dafny.DafnySequence.<Action>concatenate(__default.FrameWrites((e).dtor_ciphertext(), BodyEnd.create_More()), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Read(Stream.create_RequestBody()))));
        }
      }
    } else if (_source0.is_UpReading()) {
      java.math.BigInteger _13___mcc_h6 = ((EHBPEvents.Upload_UpReading)_source0)._empty;
      java.math.BigInteger _14_empty = _13___mcc_h6;
      Event _source1 = e;
      if (_source1.is_Start()) {
        dafny.DafnySequence<? extends dafny.CodePoint> _15___mcc_h8 = ((EHBPEvents.Event_Start)_source1)._verb;
        dafny.DafnySequence<? extends dafny.CodePoint> _16___mcc_h9 = ((EHBPEvents.Event_Start)_source1)._url;
        dafny.DafnySequence<? extends dafny.CodePoint> _17___mcc_h10 = ((EHBPEvents.Event_Start)_source1)._scheme;
        dafny.DafnySequence<? extends dafny.CodePoint> _18___mcc_h11 = ((EHBPEvents.Event_Start)_source1)._host;
        java.math.BigInteger _19___mcc_h12 = ((EHBPEvents.Event_Start)_source1)._port;
        boolean _20___mcc_h13 = ((EHBPEvents.Event_Start)_source1)._hasPort;
        boolean _21___mcc_h14 = ((EHBPEvents.Event_Start)_source1)._hasUserinfo;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _22___mcc_h15 = ((EHBPEvents.Event_Start)_source1)._headers;
        boolean _23___mcc_h16 = ((EHBPEvents.Event_Start)_source1)._hasBody;
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      } else if (_source1.is_DiscoverStart()) {
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      } else if (_source1.is_SessionBegun()) {
        long _24___mcc_h26 = ((EHBPEvents.Event_SessionBegun)_source1)._generation;
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      } else if (_source1.is_RandomResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _25___mcc_h28 = ((EHBPEvents.Event_RandomResult)_source1)._data;
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      } else if (_source1.is_X25519Result()) {
        dafny.DafnySequence<? extends java.lang.Byte> _26___mcc_h30 = ((EHBPEvents.Event_X25519Result)_source1)._point;
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      } else if (_source1.is_HmacResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _27___mcc_h32 = ((EHBPEvents.Event_HmacResult)_source1)._mac;
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      } else if (_source1.is_AeadSealResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _28___mcc_h34 = ((EHBPEvents.Event_AeadSealResult)_source1)._ciphertext;
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      } else if (_source1.is_AeadOpenResult()) {
        boolean _29___mcc_h36 = ((EHBPEvents.Event_AeadOpenResult)_source1)._ok;
        dafny.DafnySequence<? extends java.lang.Byte> _30___mcc_h37 = ((EHBPEvents.Event_AeadOpenResult)_source1)._plaintext;
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      } else if (_source1.is_ResponseHead()) {
        java.math.BigInteger _31___mcc_h40 = ((EHBPEvents.Event_ResponseHead)_source1)._status;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _32___mcc_h41 = ((EHBPEvents.Event_ResponseHead)_source1)._headers;
        boolean _33___mcc_h42 = ((EHBPEvents.Event_ResponseHead)_source1)._redirected;
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      } else if (_source1.is_Chunk()) {
        Stream _34___mcc_h46 = ((EHBPEvents.Event_Chunk)_source1)._stream;
        dafny.DafnySequence<? extends java.lang.Byte> _35___mcc_h47 = ((EHBPEvents.Event_Chunk)_source1)._data;
        boolean _36___mcc_h48 = ((EHBPEvents.Event_Chunk)_source1)._eof;
        Stream _source2 = _34___mcc_h46;
        if (_source2.is_RequestBody()) {
          boolean _37_eof = _36___mcc_h48;
          dafny.DafnySequence<? extends java.lang.Byte> _38_data = _35___mcc_h47;
          if ((java.math.BigInteger.valueOf((_38_data).length())).compareTo(__default.MaxReadBytes()) > 0) {
            return __default.AbortUpload(s, EHBP.Code.create_Transport());
          } else if ((java.math.BigInteger.valueOf((_38_data).length())).signum() == 1) {
            return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithUpload(s, Upload.create_Sealing(_38_data, 0, _37_eof)), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), __default.SealAction((s).dtor_ctx(), __default.Piece(_38_data, 0, Kit.Bytes.__default.Min32((_38_data).cardinalityInt(), EHBP.__default.RequestFrameBytes())))));
          } else if (_37_eof) {
            return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithUpload(s, Upload.create_UpDone()), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Write(dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), BodyEnd.create_Last())));
          } else if (java.util.Objects.equals((_14_empty).add(java.math.BigInteger.ONE), EHBP.__default.MaxEmptyReads())) {
            return __default.AbortUpload(s, EHBP.Code.create_Transport());
          } else {
            return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithUpload(s, Upload.create_UpReading((_14_empty).add(java.math.BigInteger.ONE))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Read(Stream.create_RequestBody())));
          }
        } else {
          return __default.AbortUpload(s, EHBP.Code.create_Transport());
        }
      } else if (_source1.is_StreamFailed()) {
        Stream _39___mcc_h52 = ((EHBPEvents.Event_StreamFailed)_source1)._stream;
        Stream _source3 = _39___mcc_h52;
        if (_source3.is_RequestBody()) {
          return __default.AbortUpload(s, EHBP.Code.create_Transport());
        } else {
          return __default.AbortUpload(s, EHBP.Code.create_Transport());
        }
      } else if (_source1.is_CallerRead()) {
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      } else {
        return __default.AbortUpload(s, EHBP.Code.create_Transport());
      }
    } else {
      return __default.AbortUpload(s, EHBP.Code.create_Transport());
    }
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> StepResponse(State s, Response rs, Event e)
  {
    Response _source0 = rs;
    if (_source0.is_AwaitHead()) {
      boolean _0___mcc_h0 = ((EHBPEvents.Response_AwaitHead)_source0)._encrypted;
      boolean _1_encrypted = _0___mcc_h0;
      Event _source1 = e;
      if (_source1.is_Start()) {
        dafny.DafnySequence<? extends dafny.CodePoint> _2___mcc_h18 = ((EHBPEvents.Event_Start)_source1)._verb;
        dafny.DafnySequence<? extends dafny.CodePoint> _3___mcc_h19 = ((EHBPEvents.Event_Start)_source1)._url;
        dafny.DafnySequence<? extends dafny.CodePoint> _4___mcc_h20 = ((EHBPEvents.Event_Start)_source1)._scheme;
        dafny.DafnySequence<? extends dafny.CodePoint> _5___mcc_h21 = ((EHBPEvents.Event_Start)_source1)._host;
        java.math.BigInteger _6___mcc_h22 = ((EHBPEvents.Event_Start)_source1)._port;
        boolean _7___mcc_h23 = ((EHBPEvents.Event_Start)_source1)._hasPort;
        boolean _8___mcc_h24 = ((EHBPEvents.Event_Start)_source1)._hasUserinfo;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _9___mcc_h25 = ((EHBPEvents.Event_Start)_source1)._headers;
        boolean _10___mcc_h26 = ((EHBPEvents.Event_Start)_source1)._hasBody;
        return __default.Unexpected(s);
      } else if (_source1.is_DiscoverStart()) {
        return __default.Unexpected(s);
      } else if (_source1.is_SessionBegun()) {
        long _11___mcc_h36 = ((EHBPEvents.Event_SessionBegun)_source1)._generation;
        return __default.Unexpected(s);
      } else if (_source1.is_RandomResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _12___mcc_h38 = ((EHBPEvents.Event_RandomResult)_source1)._data;
        return __default.Unexpected(s);
      } else if (_source1.is_X25519Result()) {
        dafny.DafnySequence<? extends java.lang.Byte> _13___mcc_h40 = ((EHBPEvents.Event_X25519Result)_source1)._point;
        return __default.Unexpected(s);
      } else if (_source1.is_HmacResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _14___mcc_h42 = ((EHBPEvents.Event_HmacResult)_source1)._mac;
        return __default.Unexpected(s);
      } else if (_source1.is_AeadSealResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _15___mcc_h44 = ((EHBPEvents.Event_AeadSealResult)_source1)._ciphertext;
        return __default.Unexpected(s);
      } else if (_source1.is_AeadOpenResult()) {
        boolean _16___mcc_h46 = ((EHBPEvents.Event_AeadOpenResult)_source1)._ok;
        dafny.DafnySequence<? extends java.lang.Byte> _17___mcc_h47 = ((EHBPEvents.Event_AeadOpenResult)_source1)._plaintext;
        return __default.Unexpected(s);
      } else if (_source1.is_ResponseHead()) {
        java.math.BigInteger _18___mcc_h50 = ((EHBPEvents.Event_ResponseHead)_source1)._status;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _19___mcc_h51 = ((EHBPEvents.Event_ResponseHead)_source1)._headers;
        boolean _20___mcc_h52 = ((EHBPEvents.Event_ResponseHead)_source1)._redirected;
        boolean _21_redirected = _20___mcc_h52;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _22_headers = _19___mcc_h51;
        java.math.BigInteger _23_status = _18___mcc_h50;
        if ((!(_21_redirected)) && (((_23_status).compareTo(java.math.BigInteger.valueOf(100L)) < 0) || ((_23_status).compareTo(java.math.BigInteger.valueOf(599L)) > 0))) {
          return __default.Abort(s, true, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("transport reported an impossible status"));
        } else {
          EHBP.Disposition _source2 = EHBP.__default.Classify(_1_encrypted, EHBP.Head.create(_23_status, _22_headers, _21_redirected));
          if (_source2.is_Passthrough()) {
            return __default.End(s, false, Action.create_Passthrough(_23_status, _22_headers, dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor())));
          } else if (_source2.is_Decrypt()) {
            dafny.DafnySequence<? extends java.lang.Byte> _24___mcc_h64 = ((EHBP.Disposition_Decrypt)_source2)._nonce;
            boolean _25___mcc_h65 = ((EHBP.Disposition_Decrypt)_source2)._requireFrame;
            boolean _26_requireFrame = _25___mcc_h65;
            dafny.DafnySequence<? extends java.lang.Byte> _27_nonce = _24___mcc_h64;
            if (!(EHBP.__default.ValidToken((s).dtor_token()))) {
              return __default.Abort(s, true, EHBP.Code.create_InvalidInput(), dafny.DafnySequence.asUnicodeString("token fields must be 32 bytes"));
            } else {
              dafny.Tuple2<RespKdf, Action> _let_tmp_rhs0 = __default.RespKdfStart(((s).dtor_token()).dtor_requestEnc(), _27_nonce, ((s).dtor_token()).dtor_exportedSecret());
              RespKdf _28_k = ((RespKdf)(java.lang.Object)(((dafny.Tuple2<RespKdf, Action>)_let_tmp_rhs0).dtor__0()));
              Action _29_a = ((Action)(java.lang.Object)(((dafny.Tuple2<RespKdf, Action>)_let_tmp_rhs0).dtor__1()));
              return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithResponse(s, Response.create_AwaitKeys(_23_status, _22_headers, _26_requireFrame, _28_k)), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), _29_a));
            }
          } else if (_source2.is_NeedProblemBody()) {
            return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithResponse(s, Response.create_ProblemReading(_23_status, _22_headers, dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()))), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Read(Stream.create_ResponseBody())));
          } else {
            EHBP.Code _30___mcc_h66 = ((EHBP.Disposition_Refuse)_source2)._code;
            dafny.DafnySequence<? extends dafny.CodePoint> _31___mcc_h67 = ((EHBP.Disposition_Refuse)_source2)._message;
            dafny.DafnySequence<? extends dafny.CodePoint> _32_message = _31___mcc_h67;
            EHBP.Code _33_code = _30___mcc_h66;
            return __default.Abort(s, true, _33_code, _32_message);
          }
        }
      } else if (_source1.is_Chunk()) {
        Stream _34___mcc_h56 = ((EHBPEvents.Event_Chunk)_source1)._stream;
        dafny.DafnySequence<? extends java.lang.Byte> _35___mcc_h57 = ((EHBPEvents.Event_Chunk)_source1)._data;
        boolean _36___mcc_h58 = ((EHBPEvents.Event_Chunk)_source1)._eof;
        return __default.Unexpected(s);
      } else if (_source1.is_StreamFailed()) {
        Stream _37___mcc_h62 = ((EHBPEvents.Event_StreamFailed)_source1)._stream;
        Stream _source3 = _37___mcc_h62;
        if (_source3.is_RequestBody()) {
          return __default.Unexpected(s);
        } else {
          return __default.Abort(s, false, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("failed to make request"));
        }
      } else if (_source1.is_CallerRead()) {
        return __default.Unexpected(s);
      } else {
        return __default.Unexpected(s);
      }
    } else if (_source0.is_ProblemReading()) {
      java.math.BigInteger _38___mcc_h1 = ((EHBPEvents.Response_ProblemReading)_source0)._status;
      dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _39___mcc_h2 = ((EHBPEvents.Response_ProblemReading)_source0)._headers;
      dafny.DafnySequence<? extends java.lang.Byte> _40___mcc_h3 = ((EHBPEvents.Response_ProblemReading)_source0)._data;
      dafny.DafnySequence<? extends java.lang.Byte> _41_data = _40___mcc_h3;
      dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _42_headers = _39___mcc_h2;
      java.math.BigInteger _43_status = _38___mcc_h1;
      Event _source4 = e;
      if (_source4.is_Start()) {
        dafny.DafnySequence<? extends dafny.CodePoint> _44___mcc_h68 = ((EHBPEvents.Event_Start)_source4)._verb;
        dafny.DafnySequence<? extends dafny.CodePoint> _45___mcc_h69 = ((EHBPEvents.Event_Start)_source4)._url;
        dafny.DafnySequence<? extends dafny.CodePoint> _46___mcc_h70 = ((EHBPEvents.Event_Start)_source4)._scheme;
        dafny.DafnySequence<? extends dafny.CodePoint> _47___mcc_h71 = ((EHBPEvents.Event_Start)_source4)._host;
        java.math.BigInteger _48___mcc_h72 = ((EHBPEvents.Event_Start)_source4)._port;
        boolean _49___mcc_h73 = ((EHBPEvents.Event_Start)_source4)._hasPort;
        boolean _50___mcc_h74 = ((EHBPEvents.Event_Start)_source4)._hasUserinfo;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _51___mcc_h75 = ((EHBPEvents.Event_Start)_source4)._headers;
        boolean _52___mcc_h76 = ((EHBPEvents.Event_Start)_source4)._hasBody;
        return __default.Unexpected(s);
      } else if (_source4.is_DiscoverStart()) {
        return __default.Unexpected(s);
      } else if (_source4.is_SessionBegun()) {
        long _53___mcc_h86 = ((EHBPEvents.Event_SessionBegun)_source4)._generation;
        return __default.Unexpected(s);
      } else if (_source4.is_RandomResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _54___mcc_h88 = ((EHBPEvents.Event_RandomResult)_source4)._data;
        return __default.Unexpected(s);
      } else if (_source4.is_X25519Result()) {
        dafny.DafnySequence<? extends java.lang.Byte> _55___mcc_h90 = ((EHBPEvents.Event_X25519Result)_source4)._point;
        return __default.Unexpected(s);
      } else if (_source4.is_HmacResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _56___mcc_h92 = ((EHBPEvents.Event_HmacResult)_source4)._mac;
        return __default.Unexpected(s);
      } else if (_source4.is_AeadSealResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _57___mcc_h94 = ((EHBPEvents.Event_AeadSealResult)_source4)._ciphertext;
        return __default.Unexpected(s);
      } else if (_source4.is_AeadOpenResult()) {
        boolean _58___mcc_h96 = ((EHBPEvents.Event_AeadOpenResult)_source4)._ok;
        dafny.DafnySequence<? extends java.lang.Byte> _59___mcc_h97 = ((EHBPEvents.Event_AeadOpenResult)_source4)._plaintext;
        return __default.Unexpected(s);
      } else if (_source4.is_ResponseHead()) {
        java.math.BigInteger _60___mcc_h100 = ((EHBPEvents.Event_ResponseHead)_source4)._status;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _61___mcc_h101 = ((EHBPEvents.Event_ResponseHead)_source4)._headers;
        boolean _62___mcc_h102 = ((EHBPEvents.Event_ResponseHead)_source4)._redirected;
        return __default.Unexpected(s);
      } else if (_source4.is_Chunk()) {
        Stream _63___mcc_h106 = ((EHBPEvents.Event_Chunk)_source4)._stream;
        dafny.DafnySequence<? extends java.lang.Byte> _64___mcc_h107 = ((EHBPEvents.Event_Chunk)_source4)._data;
        boolean _65___mcc_h108 = ((EHBPEvents.Event_Chunk)_source4)._eof;
        Stream _source5 = _63___mcc_h106;
        if (_source5.is_RequestBody()) {
          return __default.Unexpected(s);
        } else {
          boolean _66_eof = _65___mcc_h108;
          dafny.DafnySequence<? extends java.lang.Byte> _67_chunk = _64___mcc_h107;
          dafny.DafnySequence<? extends java.lang.Byte> _68_grown = dafny.DafnySequence.<java.lang.Byte>concatenate(_41_data, _67_chunk);
          if (((java.math.BigInteger.valueOf((_68_grown).length())).compareTo((EHBP.__default.MaxProblemBytes()).add(java.math.BigInteger.ONE)) <= 0) && (!(_66_eof))) {
            return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithResponse(s, Response.create_ProblemReading(_43_status, _42_headers, _68_grown)), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Read(Stream.create_ResponseBody())));
          } else {
            boolean _69_oversized = (java.math.BigInteger.valueOf((_68_grown).length())).compareTo(EHBP.__default.MaxProblemBytes()) > 0;
            dafny.Tuple3<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>> _let_tmp_rhs1 = ((_69_oversized) ? (dafny.Tuple3.<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>create(false, Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)), Std.Wrappers.Option.<dafny.DafnySequence<? extends dafny.CodePoint>>create_None(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)))) : (__default.ParseProblem(_68_grown)));
            boolean _70_isObject = ((boolean)(java.lang.Object)(((dafny.Tuple3<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>)_let_tmp_rhs1).dtor__0()));
            Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>> _71_typeValue = ((Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>)(java.lang.Object)(((dafny.Tuple3<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>)_let_tmp_rhs1).dtor__1()));
            Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>> _72_title = ((Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>)(java.lang.Object)(((dafny.Tuple3<Boolean, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>, Std.Wrappers.Option<dafny.DafnySequence<? extends dafny.CodePoint>>>)_let_tmp_rhs1).dtor__2()));
            EHBP.Disposition _73_d = EHBP.__default.ClassifyProblem(_69_oversized, _70_isObject, _71_typeValue, _72_title);
            if ((_73_d).is_Refuse()) {
              return __default.Abort(s, true, (_73_d).dtor_code(), (_73_d).dtor_message());
            } else {
              return __default.End(s, false, Action.create_Passthrough(_43_status, _42_headers, _68_grown));
            }
          }
        }
      } else if (_source4.is_StreamFailed()) {
        Stream _74___mcc_h112 = ((EHBPEvents.Event_StreamFailed)_source4)._stream;
        Stream _source6 = _74___mcc_h112;
        if (_source6.is_RequestBody()) {
          return __default.Unexpected(s);
        } else {
          return __default.Abort(s, true, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("failed to read problem response"));
        }
      } else if (_source4.is_CallerRead()) {
        return __default.Unexpected(s);
      } else {
        return __default.Unexpected(s);
      }
    } else if (_source0.is_AwaitKeys()) {
      java.math.BigInteger _75___mcc_h4 = ((EHBPEvents.Response_AwaitKeys)_source0)._status;
      dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _76___mcc_h5 = ((EHBPEvents.Response_AwaitKeys)_source0)._headers;
      boolean _77___mcc_h6 = ((EHBPEvents.Response_AwaitKeys)_source0)._requireFrame;
      RespKdf _78___mcc_h7 = ((EHBPEvents.Response_AwaitKeys)_source0)._kdf;
      RespKdf _79_kdf = _78___mcc_h7;
      boolean _80_requireFrame = _77___mcc_h6;
      dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _81_headers = _76___mcc_h5;
      java.math.BigInteger _82_status = _75___mcc_h4;
      if (!((e).is_HmacResult())) {
        return __default.Abort(s, true, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("unexpected event"));
      } else {
        RespKdfOut _source7 = __default.RespKdfStep(_79_kdf, (e).dtor_mac());
        if (_source7.is_KContinue()) {
          RespKdf _83___mcc_h114 = ((EHBPEvents.RespKdfOut_KContinue)_source7)._k;
          Action _84___mcc_h115 = ((EHBPEvents.RespKdfOut_KContinue)_source7)._action;
          Action _85_a = _84___mcc_h115;
          RespKdf _86_next = _83___mcc_h114;
          return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithResponse(s, Response.create_AwaitKeys(_82_status, _81_headers, _80_requireFrame, _86_next)), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), _85_a));
        } else if (_source7.is_KReady()) {
          Ctx _87___mcc_h116 = ((EHBPEvents.RespKdfOut_KReady)_source7)._ctx;
          Ctx _88_ctx = _87___mcc_h116;
          return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithResponse(s, Response.create_Body(_88_ctx, Dec.create(dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), (long) 0L, false, _80_requireFrame), false)), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Done(_82_status, EHBP.__default.DropFraming(_81_headers))));
        } else {
          dafny.DafnySequence<? extends dafny.CodePoint> _89___mcc_h117 = ((EHBPEvents.RespKdfOut_KFailed)_source7)._message;
          dafny.DafnySequence<? extends dafny.CodePoint> _90_message = _89___mcc_h117;
          return __default.Abort(s, true, EHBP.Code.create_HpkeSetupFailed(), _90_message);
        }
      }
    } else if (_source0.is_Body()) {
      Ctx _91___mcc_h8 = ((EHBPEvents.Response_Body)_source0)._keys;
      Dec _92___mcc_h9 = ((EHBPEvents.Response_Body)_source0)._dec;
      boolean _93___mcc_h10 = ((EHBPEvents.Response_Body)_source0)._done;
      boolean _94_done = _93___mcc_h10;
      Dec _95_dec = _92___mcc_h9;
      Ctx _96_keys = _91___mcc_h8;
      if (!((e).is_CallerRead())) {
        return __default.Unexpected(s);
      } else if (_94_done) {
        return __default.End(s, false, Action.create_Finished());
      } else {
        return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithResponse(s, Response.create_BodyReading(_96_keys, _95_dec)), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Read(Stream.create_ResponseBody())));
      }
    } else if (_source0.is_BodyReading()) {
      Ctx _97___mcc_h11 = ((EHBPEvents.Response_BodyReading)_source0)._keys;
      Dec _98___mcc_h12 = ((EHBPEvents.Response_BodyReading)_source0)._dec;
      Dec _99_dec = _98___mcc_h12;
      Ctx _100_keys = _97___mcc_h11;
      Event _source8 = e;
      if (_source8.is_Start()) {
        dafny.DafnySequence<? extends dafny.CodePoint> _101___mcc_h118 = ((EHBPEvents.Event_Start)_source8)._verb;
        dafny.DafnySequence<? extends dafny.CodePoint> _102___mcc_h119 = ((EHBPEvents.Event_Start)_source8)._url;
        dafny.DafnySequence<? extends dafny.CodePoint> _103___mcc_h120 = ((EHBPEvents.Event_Start)_source8)._scheme;
        dafny.DafnySequence<? extends dafny.CodePoint> _104___mcc_h121 = ((EHBPEvents.Event_Start)_source8)._host;
        java.math.BigInteger _105___mcc_h122 = ((EHBPEvents.Event_Start)_source8)._port;
        boolean _106___mcc_h123 = ((EHBPEvents.Event_Start)_source8)._hasPort;
        boolean _107___mcc_h124 = ((EHBPEvents.Event_Start)_source8)._hasUserinfo;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _108___mcc_h125 = ((EHBPEvents.Event_Start)_source8)._headers;
        boolean _109___mcc_h126 = ((EHBPEvents.Event_Start)_source8)._hasBody;
        return __default.Unexpected(s);
      } else if (_source8.is_DiscoverStart()) {
        return __default.Unexpected(s);
      } else if (_source8.is_SessionBegun()) {
        long _110___mcc_h136 = ((EHBPEvents.Event_SessionBegun)_source8)._generation;
        return __default.Unexpected(s);
      } else if (_source8.is_RandomResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _111___mcc_h138 = ((EHBPEvents.Event_RandomResult)_source8)._data;
        return __default.Unexpected(s);
      } else if (_source8.is_X25519Result()) {
        dafny.DafnySequence<? extends java.lang.Byte> _112___mcc_h140 = ((EHBPEvents.Event_X25519Result)_source8)._point;
        return __default.Unexpected(s);
      } else if (_source8.is_HmacResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _113___mcc_h142 = ((EHBPEvents.Event_HmacResult)_source8)._mac;
        return __default.Unexpected(s);
      } else if (_source8.is_AeadSealResult()) {
        dafny.DafnySequence<? extends java.lang.Byte> _114___mcc_h144 = ((EHBPEvents.Event_AeadSealResult)_source8)._ciphertext;
        return __default.Unexpected(s);
      } else if (_source8.is_AeadOpenResult()) {
        boolean _115___mcc_h146 = ((EHBPEvents.Event_AeadOpenResult)_source8)._ok;
        dafny.DafnySequence<? extends java.lang.Byte> _116___mcc_h147 = ((EHBPEvents.Event_AeadOpenResult)_source8)._plaintext;
        return __default.Unexpected(s);
      } else if (_source8.is_ResponseHead()) {
        java.math.BigInteger _117___mcc_h150 = ((EHBPEvents.Event_ResponseHead)_source8)._status;
        dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _118___mcc_h151 = ((EHBPEvents.Event_ResponseHead)_source8)._headers;
        boolean _119___mcc_h152 = ((EHBPEvents.Event_ResponseHead)_source8)._redirected;
        return __default.Unexpected(s);
      } else if (_source8.is_Chunk()) {
        Stream _120___mcc_h156 = ((EHBPEvents.Event_Chunk)_source8)._stream;
        dafny.DafnySequence<? extends java.lang.Byte> _121___mcc_h157 = ((EHBPEvents.Event_Chunk)_source8)._data;
        boolean _122___mcc_h158 = ((EHBPEvents.Event_Chunk)_source8)._eof;
        Stream _source9 = _120___mcc_h156;
        if (_source9.is_RequestBody()) {
          return __default.Unexpected(s);
        } else {
          boolean _123_eof = _122___mcc_h158;
          dafny.DafnySequence<? extends java.lang.Byte> _124_data = _121___mcc_h157;
          if ((java.math.BigInteger.valueOf((_124_data).length())).compareTo(__default.MaxReadBytes()) > 0) {
            return __default.Abort(s, false, EHBP.Code.create_Transport(), dafny.DafnySequence.asUnicodeString("response body chunk too large"));
          } else {
            dafny.Tuple3<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>> _let_tmp_rhs2 = __default.Push(_99_dec, _124_data);
            dafny.DafnySequence<? extends EHBP.Framed> _125_frames = ((dafny.DafnySequence<? extends EHBP.Framed>)(java.lang.Object)(((dafny.Tuple3<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>)_let_tmp_rhs2).dtor__0()));
            Dec _126_next = ((Dec)(java.lang.Object)(((dafny.Tuple3<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>)_let_tmp_rhs2).dtor__1()));
            Std.Wrappers.Option<EHBP.Code> _127_err = ((Std.Wrappers.Option<EHBP.Code>)(java.lang.Object)(((dafny.Tuple3<dafny.DafnySequence<? extends EHBP.Framed>, Dec, Std.Wrappers.Option<EHBP.Code>>)_let_tmp_rhs2).dtor__2()));
            if ((_127_err).is_Some()) {
              return __default.Abort(s, false, (_127_err).dtor_value(), dafny.DafnySequence.asUnicodeString("invalid response framing"));
            } else {
              return __default.OpenNext(s, _100_keys, _126_next, _125_frames, dafny.DafnySequence.<dafny.DafnySequence<? extends java.lang.Byte>> empty(dafny.DafnySequence.<java.lang.Byte>_typeDescriptor(Std.BoundedInts.uint8._typeDescriptor())), _123_eof);
            }
          }
        }
      } else if (_source8.is_StreamFailed()) {
        Stream _128___mcc_h162 = ((EHBPEvents.Event_StreamFailed)_source8)._stream;
        Stream _source10 = _128___mcc_h162;
        if (_source10.is_RequestBody()) {
          return __default.Unexpected(s);
        } else {
          return __default.Abort(s, false, EHBP.Code.create_FramingTruncated(), dafny.DafnySequence.asUnicodeString("response body failed"));
        }
      } else if (_source8.is_CallerRead()) {
        return __default.Unexpected(s);
      } else {
        return __default.Unexpected(s);
      }
    } else if (_source0.is_Opening()) {
      Ctx _129___mcc_h13 = ((EHBPEvents.Response_Opening)_source0)._keys;
      Dec _130___mcc_h14 = ((EHBPEvents.Response_Opening)_source0)._dec;
      dafny.DafnySequence<? extends EHBP.Framed> _131___mcc_h15 = ((EHBPEvents.Response_Opening)_source0)._frames;
      dafny.DafnySequence<? extends dafny.DafnySequence<? extends java.lang.Byte>> _132___mcc_h16 = ((EHBPEvents.Response_Opening)_source0)._chunks;
      boolean _133___mcc_h17 = ((EHBPEvents.Response_Opening)_source0)._eof;
      boolean _134_eof = _133___mcc_h17;
      dafny.DafnySequence<? extends dafny.DafnySequence<? extends java.lang.Byte>> _135_chunks = _132___mcc_h16;
      dafny.DafnySequence<? extends EHBP.Framed> _136_frames = _131___mcc_h15;
      Dec _137_dec = _130___mcc_h14;
      Ctx _138_keys = _129___mcc_h13;
      if ((!((e).is_AeadOpenResult())) || ((java.math.BigInteger.valueOf((_136_frames).length())).signum() == 0)) {
        return __default.Unexpected(s);
      } else if (!((e).dtor_ok())) {
        return __default.Abort(s, false, EHBP.Code.create_AeadDecryptFailed(), dafny.DafnySequence.asUnicodeString("frame failed to authenticate"));
      } else if (!java.util.Objects.equals((java.math.BigInteger.valueOf(((e).dtor_plaintext()).length())).add(EHBP.__default.AeadTagLength()), java.math.BigInteger.valueOf(((((EHBP.Framed)(java.lang.Object)((_136_frames).select(dafny.Helpers.toInt((java.math.BigInteger.ZERO)))))).dtor_ciphertext()).length()))) {
        return __default.Abort(s, false, EHBP.Code.create_AeadDecryptFailed(), dafny.DafnySequence.asUnicodeString("AEAD returned the wrong length"));
      } else {
        return __default.OpenNext(s, _138_keys, _137_dec, (_136_frames).drop(java.math.BigInteger.ONE), (((java.math.BigInteger.valueOf(((e).dtor_plaintext()).length())).signum() == 1) ? (dafny.DafnySequence.<dafny.DafnySequence<? extends java.lang.Byte>>concatenate(_135_chunks, dafny.DafnySequence.<dafny.DafnySequence<? extends java.lang.Byte>> of(dafny.DafnySequence.<java.lang.Byte>_typeDescriptor(Std.BoundedInts.uint8._typeDescriptor()), (e).dtor_plaintext()))) : (_135_chunks)), _134_eof);
      }
    } else {
      return __default.Unexpected(s);
    }
  }
  public static dafny.DafnySequence<? extends Action> Emits(dafny.DafnySequence<? extends dafny.DafnySequence<? extends java.lang.Byte>> chunks) {
    return dafny.DafnySequence.Create(Action._typeDescriptor(), java.math.BigInteger.valueOf((chunks).length()), ((java.util.function.Function<dafny.DafnySequence<? extends dafny.DafnySequence<? extends java.lang.Byte>>, java.util.function.Function<java.math.BigInteger, Action>>)(_0_chunks) -> {return ((java.util.function.Function<java.math.BigInteger, Action>)(_1_i_boxed0) -> {
      java.math.BigInteger _1_i = ((java.math.BigInteger)(java.lang.Object)(_1_i_boxed0));
      return Action.create_EmitPlaintext(((dafny.DafnySequence<? extends java.lang.Byte>)(java.lang.Object)((_0_chunks).select(dafny.Helpers.toInt((_1_i))))));
    });}).apply(chunks));
  }
  public static dafny.Tuple2<State, dafny.DafnySequence<? extends Action>> OpenNext(State s, Ctx keys, Dec dec, dafny.DafnySequence<? extends EHBP.Framed> frames, dafny.DafnySequence<? extends dafny.DafnySequence<? extends java.lang.Byte>> chunks, boolean eof)
  {
    if ((java.math.BigInteger.valueOf((frames).length())).signum() == 1) {
      if ((java.math.BigInteger.valueOf(((((EHBP.Framed)(java.lang.Object)((frames).select(dafny.Helpers.toInt((java.math.BigInteger.ZERO)))))).dtor_ciphertext()).length())).compareTo(EHBP.__default.AeadTagLength()) < 0) {
        return __default.Abort(s, false, EHBP.Code.create_AeadDecryptFailed(), dafny.DafnySequence.asUnicodeString("frame shorter than the AEAD tag"));
      } else {
        return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithResponse(s, Response.create_Opening(keys, dec, frames, chunks, eof)), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_AeadOpen((keys).dtor_key(), EHBP.__default.ComputeNonce((keys).dtor_baseNonce(), (((EHBP.Framed)(java.lang.Object)((frames).select(dafny.Helpers.toInt((java.math.BigInteger.ZERO)))))).dtor_seqNo()), (((EHBP.Framed)(java.lang.Object)((frames).select(dafny.Helpers.toInt((java.math.BigInteger.ZERO)))))).dtor_ciphertext())));
      }
    } else if (eof) {
      Std.Wrappers.Option<EHBP.Code> _source0 = __default.Finish(dec);
      if (_source0.is_None()) {
        if ((java.math.BigInteger.valueOf((chunks).length())).signum() == 1) {
          return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithResponse(s, Response.create_Body(keys, dec, true)), __default.Emits(chunks));
        } else {
          return __default.End(s, false, Action.create_Finished());
        }
      } else {
        EHBP.Code _0___mcc_h0 = ((Std.Wrappers.Option_Some<EHBP.Code>)_source0)._value;
        EHBP.Code _1_code = _0___mcc_h0;
        return __default.Abort(s, false, _1_code, dafny.DafnySequence.asUnicodeString("truncated response frame"));
      }
    } else if ((java.math.BigInteger.valueOf((chunks).length())).signum() == 1) {
      return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithResponse(s, Response.create_Body(keys, dec, false)), __default.Emits(chunks));
    } else {
      return dafny.Tuple2.<State, dafny.DafnySequence<? extends Action>>create(__default.WithResponse(s, Response.create_BodyReading(keys, dec)), dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_Read(Stream.create_ResponseBody())));
    }
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> FromHex(dafny.DafnySequence<? extends dafny.CodePoint> s) {
    Std.Wrappers.Option<dafny.DafnySequence<? extends java.lang.Byte>> _source0 = Kit.Hex.__default.DecodeHex(s);
    if (_source0.is_None()) {
      return dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor());
    } else {
      dafny.DafnySequence<? extends java.lang.Byte> _0___mcc_h0 = ((Std.Wrappers.Option_Some<dafny.DafnySequence<? extends java.lang.Byte>>)_source0)._value;
      dafny.DafnySequence<? extends java.lang.Byte> _1_b = _0___mcc_h0;
      return _1_b;
    }
  }
  public static dafny.DafnySequence<? extends dafny.DafnySequence<? extends dafny.CodePoint>> SelfCheckJudge(dafny.DafnySequence<? extends Event> results) {
    if (!java.util.Objects.equals(java.math.BigInteger.valueOf((results).length()), java.math.BigInteger.valueOf((__default.SelfCheckActions()).length()))) {
      return dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> of(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.asUnicodeString("self-check: wrong number of results"));
    } else {
      return dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>>concatenate(dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>>concatenate(dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>>concatenate(dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>>concatenate(dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>>concatenate(dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>>concatenate(dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>>concatenate(dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>>concatenate(((!java.util.Objects.equals(((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.ZERO))))), Event.create_HmacResult(__default.HmacTag()))) ? (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> of(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.asUnicodeString("HmacSha256: RFC 4231 test case 1"))) : (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> empty(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)))), ((!java.util.Objects.equals(((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.ONE))))), Event.create_X25519Result(__default.AlicePk()))) ? (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> of(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.asUnicodeString("X25519: RFC 7748 base point"))) : (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> empty(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR))))), ((!java.util.Objects.equals(((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(2L)))))), Event.create_X25519Result(__default.AliceBobShared()))) ? (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> of(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.asUnicodeString("X25519: RFC 7748 shared secret"))) : (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> empty(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR))))), ((!java.util.Objects.equals(((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(3L)))))), Event.create_AeadSealResult(__default.GcmCt()))) ? (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> of(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.asUnicodeString("AeadSeal: known answer"))) : (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> empty(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR))))), ((!java.util.Objects.equals(((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(4L)))))), Event.create_AeadOpenResult(true, Kit.Bytes.__default.Ascii(dafny.DafnySequence.asUnicodeString("ehbp"))))) ? (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> of(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.asUnicodeString("AeadOpen: known answer"))) : (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> empty(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR))))), (((!((((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(5L))))))).is_AeadOpenResult())) || ((((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(5L))))))).dtor_ok())) ? (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> of(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.asUnicodeString("AeadOpen: accepted a tampered tag"))) : (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> empty(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR))))), (((!((((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(6L))))))).is_AeadOpenResult())) || ((((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(6L))))))).dtor_ok())) ? (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> of(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.asUnicodeString("AeadOpen: accepted a frame shorter than the tag"))) : (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> empty(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR))))), (((((!((((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(7L))))))).is_RandomResult())) || (!((((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(8L))))))).is_RandomResult()))) || (!java.util.Objects.equals(java.math.BigInteger.valueOf(((((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(7L))))))).dtor_data()).length()), java.math.BigInteger.valueOf(32L)))) || (!java.util.Objects.equals(java.math.BigInteger.valueOf(((((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(8L))))))).dtor_data()).length()), java.math.BigInteger.valueOf(32L)))) ? (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> of(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.asUnicodeString("RandomBytes: length"))) : (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> empty(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR))))), ((java.util.Objects.equals(((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(7L)))))), ((Event)(java.lang.Object)((results).select(dafny.Helpers.toInt((java.math.BigInteger.valueOf(8L)))))))) ? (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> of(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR), dafny.DafnySequence.asUnicodeString("RandomBytes: repeated output"))) : (dafny.DafnySequence.<dafny.DafnySequence<? extends dafny.CodePoint>> empty(dafny.DafnySequence.<dafny.CodePoint>_typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)))));
    }
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> HpkeVersion()
  {
    return Kit.Bytes.__default.Ascii(dafny.DafnySequence.asUnicodeString("HPKE-v1"));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> BasePoint()
  {
    return dafny.DafnySequence.<java.lang.Byte>concatenate(dafny.DafnySequence.<java.lang.Byte> of((byte) 9), Std.Collections.Seq.__default.<java.lang.Byte>Repeat(Std.BoundedInts.uint8._typeDescriptor(), (byte) 0, java.math.BigInteger.valueOf(31L)));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> KemSuiteId()
  {
    return dafny.DafnySequence.<java.lang.Byte>concatenate(Kit.Bytes.__default.Ascii(dafny.DafnySequence.asUnicodeString("KEM")), Kit.Bytes.__default.BE16(EHBP.__default.KemX25519()));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> HpkeSuiteId()
  {
    return dafny.DafnySequence.<java.lang.Byte>concatenate(dafny.DafnySequence.<java.lang.Byte>concatenate(dafny.DafnySequence.<java.lang.Byte>concatenate(Kit.Bytes.__default.Ascii(dafny.DafnySequence.asUnicodeString("HPKE")), Kit.Bytes.__default.BE16(EHBP.__default.KemX25519())), Kit.Bytes.__default.BE16(EHBP.__default.KdfHkdfSha256())), Kit.Bytes.__default.BE16(EHBP.__default.AeadAes256Gcm()));
  }
  public static long MaxSeq()
  {
    return (long) -1L;
  }
  public static SessionStore NewSession()
  {
    return SessionStore.create((long) 0L, Std.Wrappers.Option.<EHBP.Token>create_None(EHBP.Token._typeDescriptor()));
  }
  public static Ctx NoCtx()
  {
    return Ctx.create(Std.Collections.Seq.__default.<java.lang.Byte>Repeat(Std.BoundedInts.uint8._typeDescriptor(), (byte) 0, java.math.BigInteger.valueOf(32L)), Std.Collections.Seq.__default.<java.lang.Byte>Repeat(Std.BoundedInts.uint8._typeDescriptor(), (byte) 0, java.math.BigInteger.valueOf(12L)), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), (long) 0L);
  }
  public static java.math.BigInteger MaxReadBytes()
  {
    return java.math.BigInteger.valueOf(4294967295L);
  }
  public static EHBP.Origin NoOrigin()
  {
    return EHBP.Origin.create(dafny.DafnySequence.asUnicodeString("https"), dafny.DafnySequence.asUnicodeString(""), java.math.BigInteger.valueOf(443L));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> GcmCt()
  {
    return __default.FromHex(dafny.DafnySequence.asUnicodeString("226ab46b72d4be2b87fabbe9dbe0bfc2adbce017"));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> AliceSk()
  {
    return __default.FromHex(dafny.DafnySequence.asUnicodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> AlicePk()
  {
    return __default.FromHex(dafny.DafnySequence.asUnicodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> BobPk()
  {
    return __default.FromHex(dafny.DafnySequence.asUnicodeString("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> AliceBobShared()
  {
    return __default.FromHex(dafny.DafnySequence.asUnicodeString("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> HmacTag()
  {
    return __default.FromHex(dafny.DafnySequence.asUnicodeString("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> HmacKey()
  {
    return Std.Collections.Seq.__default.<java.lang.Byte>Repeat(Std.BoundedInts.uint8._typeDescriptor(), (byte) 11, java.math.BigInteger.valueOf(20L));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> GcmKey()
  {
    return Kit.Bytes.__default.Iota(java.math.BigInteger.valueOf(32L));
  }
  public static dafny.DafnySequence<? extends java.lang.Byte> GcmNonce()
  {
    return Kit.Bytes.__default.Iota(java.math.BigInteger.valueOf(12L));
  }
  public static dafny.DafnySequence<? extends Action> SelfCheckActions()
  {
    return dafny.DafnySequence.<Action> of(Action._typeDescriptor(), Action.create_HmacSha256(__default.HmacKey(), Kit.Bytes.__default.Ascii(dafny.DafnySequence.asUnicodeString("Hi There"))), Action.create_X25519(__default.AliceSk(), __default.BasePoint()), Action.create_X25519(__default.AliceSk(), __default.BobPk()), Action.create_AeadSeal(__default.GcmKey(), __default.GcmNonce(), Kit.Bytes.__default.Ascii(dafny.DafnySequence.asUnicodeString("ehbp"))), Action.create_AeadOpen(__default.GcmKey(), __default.GcmNonce(), __default.GcmCt()), Action.create_AeadOpen(__default.GcmKey(), __default.GcmNonce(), dafny.DafnySequence.<java.lang.Byte>concatenate((__default.GcmCt()).take((java.math.BigInteger.valueOf((__default.GcmCt()).length())).subtract(java.math.BigInteger.ONE)), dafny.DafnySequence.<java.lang.Byte> of(((byte) (byte) ((byte)(((((byte)(java.lang.Object)((__default.GcmCt()).select(dafny.Helpers.toInt(((java.math.BigInteger.valueOf((__default.GcmCt()).length())).subtract(java.math.BigInteger.ONE)))))))) ^ ((byte) 1))))))), Action.create_AeadOpen(__default.GcmKey(), __default.GcmNonce(), (__default.GcmCt()).take(java.math.BigInteger.valueOf(8L))), Action.create_RandomBytes(java.math.BigInteger.valueOf(32L)), Action.create_RandomBytes(java.math.BigInteger.valueOf(32L)));
  }
  @Override
  public java.lang.String toString() {
    return "EHBPEvents._default";
  }
}
