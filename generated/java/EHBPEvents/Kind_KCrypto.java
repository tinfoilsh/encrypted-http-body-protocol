// Class Kind_KCrypto
// Dafny class Kind_KCrypto compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public class Kind_KCrypto extends Kind {
  public Kind_KCrypto () {
    super();
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    Kind_KCrypto o = (Kind_KCrypto)other;
    return true;
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 0;
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("EHBPEvents.Kind.KCrypto");
    return s.toString();
  }
}
