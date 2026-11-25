// Class __default
// Dafny class __default compiled into Java
package Std.Math;

@SuppressWarnings({"unchecked", "deprecation"})
public class __default {
  public __default() {
  }
  public static java.math.BigInteger Min(java.math.BigInteger a, java.math.BigInteger b)
  {
    if ((a).compareTo(b) < 0) {
      return a;
    } else {
      return b;
    }
  }
  public static java.math.BigInteger Max(java.math.BigInteger a, java.math.BigInteger b)
  {
    if ((a).compareTo(b) < 0) {
      return b;
    } else {
      return a;
    }
  }
  @Override
  public java.lang.String toString() {
    return "Std.Math._default";
  }
}
