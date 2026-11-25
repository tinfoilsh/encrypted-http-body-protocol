// Class Kind_KTerminal
// Dafny class Kind_KTerminal compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public class Kind_KTerminal extends Kind {
  public Kind_KTerminal () {
    super();
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    Kind_KTerminal o = (Kind_KTerminal)other;
    return true;
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 3;
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("EHBPEvents.Kind.KTerminal");
    return s.toString();
  }
}
