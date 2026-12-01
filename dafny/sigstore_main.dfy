// The fixture driver of the Sigstore core (conformance/tools/sigstore_run.py):
// translated to Python by the runner, never into a port. RunFixture takes
// the fixture's inputs as bytes (conformance/schema/sigstore-fixture.schema.json),
// reads the policy object with the core's strict JSON reader, runs Verify
// with the Crypto the runner supplies and reports "ok" or "<CODE>: <detail>".
include "sigstore.dfy"

module SigstoreMain {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Hex
  import opened Kit.Json
  import opened Sigstore

  function ExtOf(v: Value): Chk<(string, string)>
  {
    match v {
      case JObject(ms) => var oid :- Str(ms, "oid", InvalidPolicy); var value :- Str(ms, "value", InvalidPolicy); Ok((oid, value))
      case _ => Fail(InvalidPolicy, "extensions: not an object")
    }
  }

  function SanTypeOf(s: string): Chk<SanType>
  {
    if s == "URI" then Ok(URI) else if s == "EMAIL" then Ok(EMAIL) else if s == "OTHER_NAME" then Ok(OTHER_NAME) else Fail(InvalidPolicy, "san_type: unknown")
  }

  function KeyOf(v: Value): Chk<TrustedKey>
  {
    match v {
      case JObject(ms) =>
        var hint :- OptStr(ms, "hint", InvalidPolicy);
        var vf :- OptObj(ms, "valid_for", InvalidPolicy);
        var window :- (if vf.Some? then (var w :- WindowOf(vf.value, InvalidPolicy); Ok(Some(w))) else Ok(None));
        var certHex :- OptStr(ms, "certificate_der_hex", InvalidPolicy);
        if certHex.Some? then
          (if Has(ms, "spki_hex") then Fail(InvalidPolicy, "keys: both spki_hex and certificate_der_hex")
           else match DecodeHex(certHex.value) { case Some(der) => Ok(PinnedCert(der, hint, window)) case None => Fail(InvalidPolicy, "certificate_der_hex: not hex") })
        else
          var spkiHex :- Str(ms, "spki_hex", InvalidPolicy);
          var algorithm :- Str(ms, "algorithm", InvalidPolicy);
          match DecodeHex(spkiHex) { case Some(spki) => Ok(TrustedKey(spki, algorithm, hint, window)) case None => Fail(InvalidPolicy, "spki_hex: not hex") }
      case _ => Fail(InvalidPolicy, "keys: not an object")
    }
  }

  function NatOf(ms: Members, name: string, default: nat): Chk<nat>
  {
    var v :- Int64(ms, name, InvalidPolicy);
    if v.None? then Ok(default) else if v.value < 0 then Fail(InvalidPolicy, name + ": negative") else Ok(v.value)
  }

  function ParsePolicy(json: bytes): Chk<Policy>
  {
    var ms :- ParseObject(json, InvalidPolicy, "policy");
    var identity :- OptObj(ms, "identity", InvalidPolicy);
    var keys :- Arr(ms, "keys", InvalidPolicy);
    var kind :- (if identity.Some? then
                   (var id := identity.value;
                    var san :- OptStr(id, "san", InvalidPolicy);
                    var pattern :- OptStr(id, "san_pattern", InvalidPolicy);
                    var st :- Str(id, "san_type", InvalidPolicy);
                    var sanType :- SanTypeOf(st);
                    var issuer :- Str(id, "issuer", InvalidPolicy);
                    var exts :- Arr(id, "extensions", InvalidPolicy);
                    var extensions :- Collect(seq(|exts|, i requires 0 <= i < |exts| => ExtOf(exts[i])));
                    if san.Some? == pattern.Some? then Fail(InvalidPolicy, "exactly one of san and san_pattern")
                    else Ok(CertIdentity(Identity(if san.Some? then Exact(san.value) else Pat(pattern.value), sanType, issuer, extensions))))
                 else var ks :- Collect(seq(|keys|, i requires 0 <= i < |keys| => KeyOf(keys[i]))); Ok(KeySet(ks)));
    var tlog :- NatOf(ms, "tlog_threshold", 1);
    var sct :- NatOf(ms, "sct_threshold", 1);
    var req := match Member(ms, "require_observer_time") { case Some(JBool(b)) => b case _ => true };
    var sel :- OptStr(ms, "subject_selector", InvalidPolicy);
    var selector := if sel.None? || sel.value == "any" then Any else if sel.value == "first" then First else Named(sel.value);
    var now :- Int64(ms, "now", InvalidPolicy);
    Ok(Policy(kind, tlog, sct, selector, req, if now.Some? then Some(Secs(now.value)) else None))
  }

  method RunFixture(c: Crypto, bundle: bytes, root: bytes, artifact: Option<bytes>, digest: Option<bytes>, policyJson: bytes) returns (outcome: string)
  {
    var p := ParsePolicy(policyJson);
    if p.Err? { return CodeString(p.fault.code) + ": " + p.fault.message; }
    var r := Verify(c, bundle, root, p.value, ArtifactInput(artifact, digest));
    match r {
      case Success(v) => return "ok";
      case Failure(f) => return CodeString(f.code) + ": " + f.message;
    }
  }
}
