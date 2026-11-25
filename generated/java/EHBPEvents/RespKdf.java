// Class RespKdf
// Dafny class RespKdf compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public class RespKdf {
  public java.math.BigInteger _stage;
  public Kit.Hkdf.Job _job;
  public dafny.DafnySequence<? extends java.lang.Byte> _prk;
  public dafny.DafnySequence<? extends java.lang.Byte> _key;
  public RespKdf (java.math.BigInteger stage, Kit.Hkdf.Job job, dafny.DafnySequence<? extends java.lang.Byte> prk, dafny.DafnySequence<? extends java.lang.Byte> key) {
    this._stage = stage;
    this._job = job;
    this._prk = prk;
    this._key = key;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    RespKdf o = (RespKdf)other;
    return true && java.util.Objects.equals(this._stage, o._stage) && java.util.Objects.equals(this._job, o._job) && java.util.Objects.equals(this._prk, o._prk) && java.util.Objects.equals(this._key, o._key);
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 0;
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._stage);
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._job);
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._prk);
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._key);
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("EHBPEvents.RespKdf.RespKdf(<redacted>)");
    return s.toString();
  }
  private static final dafny.TypeDescriptor<RespKdf> _TYPE = dafny.TypeDescriptor.<RespKdf>referenceWithInitializer(RespKdf.class, () -> RespKdf.Default());
  public static dafny.TypeDescriptor<RespKdf> _typeDescriptor() {
    return (dafny.TypeDescriptor<RespKdf>) (dafny.TypeDescriptor<?>) _TYPE;
  }

  private static final RespKdf theDefault = RespKdf.create(java.math.BigInteger.ZERO, Kit.Hkdf.Job.Default(), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()), dafny.DafnySequence.<java.lang.Byte> empty(Std.BoundedInts.uint8._typeDescriptor()));
  public static RespKdf Default() {
    return theDefault;
  }
  public static RespKdf create(java.math.BigInteger stage, Kit.Hkdf.Job job, dafny.DafnySequence<? extends java.lang.Byte> prk, dafny.DafnySequence<? extends java.lang.Byte> key) {
    return new RespKdf(stage, job, prk, key);
  }
  public static RespKdf create_RespKdf(java.math.BigInteger stage, Kit.Hkdf.Job job, dafny.DafnySequence<? extends java.lang.Byte> prk, dafny.DafnySequence<? extends java.lang.Byte> key) {
    return create(stage, job, prk, key);
  }
  public boolean is_RespKdf() { return true; }
  public java.math.BigInteger dtor_stage() {
    return this._stage;
  }
  public Kit.Hkdf.Job dtor_job() {
    return this._job;
  }
  public dafny.DafnySequence<? extends java.lang.Byte> dtor_prk() {
    return this._prk;
  }
  public dafny.DafnySequence<? extends java.lang.Byte> dtor_key() {
    return this._key;
  }
}
