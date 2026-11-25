// Class Value
// Dafny class Value compiled into Java
package Kit.Json;

@SuppressWarnings({"unchecked", "deprecation"})
public abstract class Value {
  public Value() {
  }
  private static final dafny.TypeDescriptor<Value> _TYPE = dafny.TypeDescriptor.<Value>referenceWithInitializer(Value.class, () -> Value.Default());
  public static dafny.TypeDescriptor<Value> _typeDescriptor() {
    return (dafny.TypeDescriptor<Value>) (dafny.TypeDescriptor<?>) _TYPE;
  }

  private static final Value theDefault = Value.create_JNull();
  public static Value Default() {
    return theDefault;
  }
  public static Value create_JNull() {
    return new Value_JNull();
  }
  public static Value create_JBool(boolean b) {
    return new Value_JBool(b);
  }
  public static Value create_JNumber(dafny.DafnySequence<? extends dafny.CodePoint> raw) {
    return new Value_JNumber(raw);
  }
  public static Value create_JString(dafny.DafnySequence<? extends dafny.CodePoint> s) {
    return new Value_JString(s);
  }
  public static Value create_JArray(dafny.DafnySequence<? extends Value> items) {
    return new Value_JArray(items);
  }
  public static Value create_JObject(dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> members) {
    return new Value_JObject(members);
  }
  public boolean is_JNull() { return this instanceof Value_JNull; }
  public boolean is_JBool() { return this instanceof Value_JBool; }
  public boolean is_JNumber() { return this instanceof Value_JNumber; }
  public boolean is_JString() { return this instanceof Value_JString; }
  public boolean is_JArray() { return this instanceof Value_JArray; }
  public boolean is_JObject() { return this instanceof Value_JObject; }
  public boolean dtor_b() {
    Value d = this;
    return ((Value_JBool)d)._b;
  }
  public dafny.DafnySequence<? extends dafny.CodePoint> dtor_raw() {
    Value d = this;
    return ((Value_JNumber)d)._raw;
  }
  public dafny.DafnySequence<? extends dafny.CodePoint> dtor_s() {
    Value d = this;
    return ((Value_JString)d)._s;
  }
  public dafny.DafnySequence<? extends Value> dtor_items() {
    Value d = this;
    return ((Value_JArray)d)._items;
  }
  public dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, Value>> dtor_members() {
    Value d = this;
    return ((Value_JObject)d)._members;
  }
}
