// Interface Session
// Dafny trait Session compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public interface Session {
  public long BeginSession();
  public void PublishToken(long generation, dafny.DafnySequence<? extends java.lang.Byte> exportedSecret, dafny.DafnySequence<? extends java.lang.Byte> requestEnc);
  public void ClearToken(long generation);
}
