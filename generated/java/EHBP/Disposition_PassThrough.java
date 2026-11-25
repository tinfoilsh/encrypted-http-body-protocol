// Class Disposition_Passthrough
// Dafny class Disposition_Passthrough compiled into Java
package EHBP;

@SuppressWarnings({"unchecked", "deprecation"})
public class Disposition_Passthrough extends Disposition {
  public Disposition_Passthrough () {
    super();
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    Disposition_Passthrough o = (Disposition_Passthrough)other;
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
    s.append("EHBP.Disposition.Passthrough");
    return s.toString();
  }
}
