// Class Fault
// Dafny class Fault compiled into Java
package EHBP;

@SuppressWarnings({"unchecked", "deprecation"})
public class Fault {
  public Code _code;
  public dafny.DafnySequence<? extends dafny.CodePoint> _message;
  public Fault (Code code, dafny.DafnySequence<? extends dafny.CodePoint> message) {
    this._code = code;
    this._message = message;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    Fault o = (Fault)other;
    return true && java.util.Objects.equals(this._code, o._code) && java.util.Objects.equals(this._message, o._message);
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 0;
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._code);
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._message);
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("EHBP.Fault.Fault");
    s.append("(");
    s.append(dafny.Helpers.toString(this._code));
    s.append(", ");
    s.append(dafny.Helpers.ToStringLiteral(this._message));
    s.append(")");
    return s.toString();
  }
  private static final dafny.TypeDescriptor<Fault> _TYPE = dafny.TypeDescriptor.<Fault>referenceWithInitializer(Fault.class, () -> Fault.Default());
  public static dafny.TypeDescriptor<Fault> _typeDescriptor() {
    return (dafny.TypeDescriptor<Fault>) (dafny.TypeDescriptor<?>) _TYPE;
  }

  private static final Fault theDefault = Fault.create(Code.Default(), dafny.DafnySequence.<dafny.CodePoint> empty(dafny.TypeDescriptor.UNICODE_CHAR));
  public static Fault Default() {
    return theDefault;
  }
  public static Fault create(Code code, dafny.DafnySequence<? extends dafny.CodePoint> message) {
    return new Fault(code, message);
  }
  public static Fault create_Fault(Code code, dafny.DafnySequence<? extends dafny.CodePoint> message) {
    return create(code, message);
  }
  public boolean is_Fault() { return true; }
  public Code dtor_code() {
    return this._code;
  }
  public dafny.DafnySequence<? extends dafny.CodePoint> dtor_message() {
    return this._message;
  }
}
