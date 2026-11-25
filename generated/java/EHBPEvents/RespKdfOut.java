// Class RespKdfOut
// Dafny class RespKdfOut compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public abstract class RespKdfOut {
  public RespKdfOut() {
  }
  private static final dafny.TypeDescriptor<RespKdfOut> _TYPE = dafny.TypeDescriptor.<RespKdfOut>referenceWithInitializer(RespKdfOut.class, () -> RespKdfOut.Default());
  public static dafny.TypeDescriptor<RespKdfOut> _typeDescriptor() {
    return (dafny.TypeDescriptor<RespKdfOut>) (dafny.TypeDescriptor<?>) _TYPE;
  }

  private static final RespKdfOut theDefault = RespKdfOut.create_KContinue(RespKdf.Default(), Action.Default());
  public static RespKdfOut Default() {
    return theDefault;
  }
  public static RespKdfOut create_KContinue(RespKdf k, Action action) {
    return new RespKdfOut_KContinue(k, action);
  }
  public static RespKdfOut create_KReady(Ctx ctx) {
    return new RespKdfOut_KReady(ctx);
  }
  public static RespKdfOut create_KFailed(dafny.DafnySequence<? extends dafny.CodePoint> message) {
    return new RespKdfOut_KFailed(message);
  }
  public boolean is_KContinue() { return this instanceof RespKdfOut_KContinue; }
  public boolean is_KReady() { return this instanceof RespKdfOut_KReady; }
  public boolean is_KFailed() { return this instanceof RespKdfOut_KFailed; }
  public RespKdf dtor_k() {
    RespKdfOut d = this;
    return ((RespKdfOut_KContinue)d)._k;
  }
  public Action dtor_action() {
    RespKdfOut d = this;
    return ((RespKdfOut_KContinue)d)._action;
  }
  public Ctx dtor_ctx() {
    RespKdfOut d = this;
    return ((RespKdfOut_KReady)d)._ctx;
  }
  public dafny.DafnySequence<? extends dafny.CodePoint> dtor_message() {
    RespKdfOut d = this;
    return ((RespKdfOut_KFailed)d)._message;
  }
}
