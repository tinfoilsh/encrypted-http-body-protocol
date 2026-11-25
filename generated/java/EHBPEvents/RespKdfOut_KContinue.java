// Class RespKdfOut_KContinue
// Dafny class RespKdfOut_KContinue compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public class RespKdfOut_KContinue extends RespKdfOut {
  public RespKdf _k;
  public Action _action;
  public RespKdfOut_KContinue (RespKdf k, Action action) {
    super();
    this._k = k;
    this._action = action;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    RespKdfOut_KContinue o = (RespKdfOut_KContinue)other;
    return true && java.util.Objects.equals(this._k, o._k) && java.util.Objects.equals(this._action, o._action);
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 0;
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._k);
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._action);
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("EHBPEvents.RespKdfOut.KContinue");
    s.append("(");
    s.append(dafny.Helpers.toString(this._k));
    s.append(", ");
    s.append(dafny.Helpers.toString(this._action));
    s.append(")");
    return s.toString();
  }
}
