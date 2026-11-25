// Class Value_JNull
// Dafny class Value_JNull compiled into Java
package Kit.Json;

@SuppressWarnings({"unchecked", "deprecation"})
public class Value_JNull extends Value {
  public Value_JNull () {
    super();
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    Value_JNull o = (Value_JNull)other;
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
    s.append("Json.Value.JNull");
    return s.toString();
  }
}
