// Class Kind_KSession
// Dafny class Kind_KSession compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public class Kind_KSession extends Kind {
  public Kind_KSession () {
    super();
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    Kind_KSession o = (Kind_KSession)other;
    return true;
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 2;
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("EHBPEvents.Kind.KSession");
    return s.toString();
  }
}
