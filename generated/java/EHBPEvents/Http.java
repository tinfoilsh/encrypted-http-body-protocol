// Interface Http
// Dafny trait Http compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public interface Http {
  public dafny.Tuple4 Send(dafny.DafnySequence<? extends dafny.CodePoint> verb, dafny.DafnySequence<? extends dafny.CodePoint> url, dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> headers, boolean hasBody);
  public boolean Write(dafny.DafnySequence<? extends java.lang.Byte> data, BodyEnd end);
  public dafny.Tuple3 Read(Stream stream);
  public void Close(Stream stream);
  public void EmitPlaintext(dafny.DafnySequence<? extends java.lang.Byte> data);
}
