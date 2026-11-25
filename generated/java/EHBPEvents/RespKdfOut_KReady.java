// Class RespKdfOut_KReady
// Dafny class RespKdfOut_KReady compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public class RespKdfOut_KReady extends RespKdfOut {
  public Ctx _ctx;
  public RespKdfOut_KReady (Ctx ctx) {
    super();
    this._ctx = ctx;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    RespKdfOut_KReady o = (RespKdfOut_KReady)other;
    return true && java.util.Objects.equals(this._ctx, o._ctx);
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 1;
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._ctx);
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("EHBPEvents.RespKdfOut.KReady");
    s.append("(");
    s.append(dafny.Helpers.toString(this._ctx));
    s.append(")");
    return s.toString();
  }
}
