// Class Kind
// Dafny class Kind compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public abstract class Kind {
  public Kind() {
  }
  private static final dafny.TypeDescriptor<Kind> _TYPE = dafny.TypeDescriptor.<Kind>referenceWithInitializer(Kind.class, () -> Kind.Default());
  public static dafny.TypeDescriptor<Kind> _typeDescriptor() {
    return (dafny.TypeDescriptor<Kind>) (dafny.TypeDescriptor<?>) _TYPE;
  }

  private static final Kind theDefault = Kind.create_KCrypto();
  public static Kind Default() {
    return theDefault;
  }
  public static Kind create_KCrypto() {
    return new Kind_KCrypto();
  }
  public static Kind create_KHttp() {
    return new Kind_KHttp();
  }
  public static Kind create_KSession() {
    return new Kind_KSession();
  }
  public static Kind create_KTerminal() {
    return new Kind_KTerminal();
  }
  public boolean is_KCrypto() { return this instanceof Kind_KCrypto; }
  public boolean is_KHttp() { return this instanceof Kind_KHttp; }
  public boolean is_KSession() { return this instanceof Kind_KSession; }
  public boolean is_KTerminal() { return this instanceof Kind_KTerminal; }
  public static java.util.ArrayList<Kind> AllSingletonConstructors() {
    java.util.ArrayList<Kind> singleton_iterator = new java.util.ArrayList<>();
    singleton_iterator.add(new Kind_KCrypto());
    singleton_iterator.add(new Kind_KHttp());
    singleton_iterator.add(new Kind_KSession());
    singleton_iterator.add(new Kind_KTerminal());
    return singleton_iterator;
  }
}
