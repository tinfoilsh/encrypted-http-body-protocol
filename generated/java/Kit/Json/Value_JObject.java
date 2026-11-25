// Class Value_JObject
// Dafny class Value_JObject compiled into Java
package Kit.Json;

@SuppressWarnings({"unchecked", "deprecation"})
public class Value_JObject extends Value {
  public dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> _members;
  public Value_JObject (dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> members) {
    super();
    this._members = members;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    Value_JObject o = (Value_JObject)other;
    return true && java.util.Objects.equals(this._members, o._members);
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 5;
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._members);
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("Json.Value.JObject");
    s.append("(");
    s.append(dafny.Helpers.toString(this._members));
    s.append(")");
    return s.toString();
  }
}
