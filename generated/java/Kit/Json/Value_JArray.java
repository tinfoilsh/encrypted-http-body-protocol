// Class Value_JArray
// Dafny class Value_JArray compiled into Java
package Kit.Json;

@SuppressWarnings({"unchecked", "deprecation"})
public class Value_JArray extends Value {
  public dafny.DafnySequence<? extends Value> _items;
  public Value_JArray (dafny.DafnySequence<? extends Value> items) {
    super();
    this._items = items;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    Value_JArray o = (Value_JArray)other;
    return true && java.util.Objects.equals(this._items, o._items);
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 4;
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._items);
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("Json.Value.JArray");
    s.append("(");
    s.append(dafny.Helpers.toString(this._items));
    s.append(")");
    return s.toString();
  }
}
