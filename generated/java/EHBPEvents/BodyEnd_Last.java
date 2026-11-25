// Class BodyEnd_Last
// Dafny class BodyEnd_Last compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public class BodyEnd_Last extends BodyEnd {
  public BodyEnd_Last () {
    super();
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    BodyEnd_Last o = (BodyEnd_Last)other;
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
    s.append("EHBPEvents.BodyEnd.Last");
    return s.toString();
  }
}
