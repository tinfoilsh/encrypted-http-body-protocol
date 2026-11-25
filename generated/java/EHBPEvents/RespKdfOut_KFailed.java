// Class RespKdfOut_KFailed
// Dafny class RespKdfOut_KFailed compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public class RespKdfOut_KFailed extends RespKdfOut {
  public dafny.DafnySequence<? extends dafny.CodePoint> _message;
  public RespKdfOut_KFailed (dafny.DafnySequence<? extends dafny.CodePoint> message) {
    super();
    this._message = message;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    RespKdfOut_KFailed o = (RespKdfOut_KFailed)other;
    return true && java.util.Objects.equals(this._message, o._message);
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 2;
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._message);
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("EHBPEvents.RespKdfOut.KFailed");
    s.append("(");
    s.append(dafny.Helpers.ToStringLiteral(this._message));
    s.append(")");
    return s.toString();
  }
}
