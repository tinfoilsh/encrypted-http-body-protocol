// Class Kind_KHttp
// Dafny class Kind_KHttp compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public class Kind_KHttp extends Kind {
  public Kind_KHttp () {
    super();
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    Kind_KHttp o = (Kind_KHttp)other;
    return true;
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 1;
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("EHBPEvents.Kind.KHttp");
    return s.toString();
  }
}
