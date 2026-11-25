// Class Response_AwaitKeys
// Dafny class Response_AwaitKeys compiled into Java
package EHBPEvents;

@SuppressWarnings({"unchecked", "deprecation"})
public class Response_AwaitKeys extends Response {
  public java.math.BigInteger _status;
  public dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> _headers;
  public boolean _requireFrame;
  public RespKdf _kdf;
  public Response_AwaitKeys (java.math.BigInteger status, dafny.DafnySequence<? extends dafny.Tuple2<dafny.DafnySequence<? extends dafny.CodePoint>, dafny.DafnySequence<? extends dafny.CodePoint>>> headers, boolean requireFrame, RespKdf kdf) {
    super();
    this._status = status;
    this._headers = headers;
    this._requireFrame = requireFrame;
    this._kdf = kdf;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) return true;
    if (other == null) return false;
    if (getClass() != other.getClass()) return false;
    Response_AwaitKeys o = (Response_AwaitKeys)other;
    return true && java.util.Objects.equals(this._status, o._status) && java.util.Objects.equals(this._headers, o._headers) && this._requireFrame == o._requireFrame && java.util.Objects.equals(this._kdf, o._kdf);
  }
  @Override
  public int hashCode() {
    long hash = 5381;
    hash = ((hash << 5) + hash) + 2;
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._status);
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._headers);
    hash = ((hash << 5) + hash) + Boolean.hashCode(this._requireFrame);
    hash = ((hash << 5) + hash) + java.util.Objects.hashCode(this._kdf);
    return (int)hash;
  }

  @Override
  public String toString() {
    StringBuilder s = new StringBuilder();
    s.append("EHBPEvents.Response.AwaitKeys");
    s.append("(");
    s.append(dafny.Helpers.toString(this._status));
    s.append(", ");
    s.append(dafny.Helpers.toString(this._headers));
    s.append(", ");
    s.append(this._requireFrame);
    s.append(", ");
    s.append(dafny.Helpers.toString(this._kdf));
    s.append(")");
    return s.toString();
  }
}
