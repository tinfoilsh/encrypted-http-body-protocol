// Interface Crypto
// Dafny trait Crypto compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public interface Crypto {
  public dafny.DafnySequence<? extends java.lang.Byte> X25519(dafny.DafnySequence<? extends java.lang.Byte> scalar, dafny.DafnySequence<? extends java.lang.Byte> point);
  public dafny.DafnySequence<? extends java.lang.Byte> HmacSha256(dafny.DafnySequence<? extends java.lang.Byte> key, dafny.DafnySequence<? extends java.lang.Byte> data);
  public dafny.DafnySequence<? extends java.lang.Byte> AeadSeal(dafny.DafnySequence<? extends java.lang.Byte> key, dafny.DafnySequence<? extends java.lang.Byte> nonce, dafny.DafnySequence<? extends java.lang.Byte> plaintext);
  public dafny.Tuple2 AeadOpen(dafny.DafnySequence<? extends java.lang.Byte> key, dafny.DafnySequence<? extends java.lang.Byte> nonce, dafny.DafnySequence<? extends java.lang.Byte> ciphertext);
  public dafny.DafnySequence<? extends java.lang.Byte> RandomBytes(java.math.BigInteger length);
}
