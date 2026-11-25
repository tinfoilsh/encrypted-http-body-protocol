// Class __default
// Dafny class __default compiled into Java
package Std.Collections.Seq;

@SuppressWarnings({"unchecked", "deprecation"})
public class __default {
  public __default() {
  }
  public static <__T> __T Last(dafny.TypeDescriptor<__T> _td___T, dafny.DafnySequence<? extends __T> xs)
  {
    return ((__T)(java.lang.Object)((xs).select(dafny.Helpers.toInt(((java.math.BigInteger.valueOf((xs).length())).subtract(java.math.BigInteger.ONE))))));
  }
  public static <__T> dafny.DafnySequence<? extends __T> Repeat(dafny.TypeDescriptor<__T> _td___T, __T v, java.math.BigInteger length)
  {
    dafny.DafnySequence<? extends __T> _0___accumulator = dafny.DafnySequence.<__T> empty(_td___T);
    TAIL_CALL_START: while (true) {
      if ((length).signum() == 0) {
        return dafny.DafnySequence.<__T>concatenate(_0___accumulator, dafny.DafnySequence.<__T> empty(_td___T));
      } else {
        _0___accumulator = dafny.DafnySequence.<__T>concatenate(_0___accumulator, dafny.DafnySequence.<__T> of(_td___T, v));
        __T _in0 = v;
        java.math.BigInteger _in1 = (length).subtract(java.math.BigInteger.ONE);
        v = _in0;
        length = _in1;
        continue TAIL_CALL_START;
      }
    }
  }
  public static <__T> dafny.DafnySequence<? extends __T> Flatten(dafny.TypeDescriptor<__T> _td___T, dafny.DafnySequence<? extends dafny.DafnySequence<? extends __T>> xs)
  {
    dafny.DafnySequence<? extends __T> _0___accumulator = dafny.DafnySequence.<__T> empty(_td___T);
    TAIL_CALL_START: while (true) {
      if ((java.math.BigInteger.valueOf((xs).length())).signum() == 0) {
        return dafny.DafnySequence.<__T>concatenate(_0___accumulator, dafny.DafnySequence.<__T> empty(_td___T));
      } else {
        _0___accumulator = dafny.DafnySequence.<__T>concatenate(_0___accumulator, ((dafny.DafnySequence<? extends __T>)(java.lang.Object)((xs).select(dafny.Helpers.toInt((java.math.BigInteger.ZERO))))));
        dafny.DafnySequence<? extends dafny.DafnySequence<? extends __T>> _in0 = (xs).drop(java.math.BigInteger.ONE);
        xs = _in0;
        continue TAIL_CALL_START;
      }
    }
  }
  @Override
  public java.lang.String toString() {
    return "Std.Collections.Seq._default";
  }
}
