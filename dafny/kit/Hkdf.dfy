// Kit.Hkdf: HKDF-SHA256 (RFC 5869) as a job driven by HMAC results, so the
// HMAC itself stays native. JobHmac names the (key, data) a job waits on;
// JobStep consumes the MAC and yields the next job, the output, or a failure
// (a MAC of the wrong length, or an expansion past 255 blocks). An Output has
// the length asked for: HashLength for an extraction, `length` for an expansion.
include "../std/BoundedInts.dfy"

module Kit.Hkdf {
  import opened Std.BoundedInts

  /** The HMAC-SHA256 output length, 32 bytes; also the length of an extraction's Output. */
  const HashLength: nat := 32

  /** An HKDF computation waiting on one HMAC: JExtract until its PRK arrives, JExpand while blocks accumulate
      in acc (prev is the last block, i the next counter). Both hold key material and are redacted by
      dafny/patch-runtime.py. */
  datatype Job =
    | JExtract(salt: bytes, ikm: bytes)
    | JExpand(prk: bytes, info: bytes, length: nat, acc: bytes, prev: bytes, i: uint8)

  /** The job computing HKDF-Extract(salt, ikm) (RFC 5869 section 2.2). */
  function Extract(salt: bytes, ikm: bytes): Job { JExtract(salt, ikm) }

  /** The job computing HKDF-Expand(prk, info, length) (RFC 5869 section 2.3). */
  function Expand(prk: bytes, info: bytes, length: nat): Job { JExpand(prk, info, length, [], [], 1) }

  /** The (key, data) of the HMAC-SHA256 the job waits on next. */
  function JobHmac(j: Job): (bytes, bytes)
  {
    match j
    case JExtract(salt, ikm) => (salt, ikm)
    case JExpand(prk, info, _, _, prev, i) => (prk, prev + info + [i])
  }

  /** What JobStep yields: Pending(next job), Output(data), or JobFailed(message). */
  datatype JobOut = Pending(job: Job) | Output(data: bytes) | JobFailed(message: string)

  /** Feeds the job its HMAC result: the next job, the output, or a failure (a MAC not HashLength bytes long, or
      an expansion past 255 blocks). An Output has the length asked for. */
  function JobStep(j: Job, mac: bytes): (o: JobOut)
    ensures o.Output? && j.JExpand? ==> |o.data| == j.length
    ensures o.Output? && j.JExtract? ==> |o.data| == HashLength
  {
    if |mac| != HashLength then JobFailed("HMAC returned the wrong length")
    else match j {
      case JExtract(_, _) => Output(mac)
      case JExpand(prk, info, length, acc, _, i) =>
        var grown := acc + mac;
        if |grown| >= length then Output(grown[..length])
        else if i == 255 then JobFailed("HKDF expand length too large")
        else Pending(JExpand(prk, info, length, grown, mac, i + 1))
    }
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only): a pending expansion keeps its prk, info and length.

  /** Holds when job is an expansion still carrying start's prk, info and length. */
  ghost predicate Continues(job: Job, start: Job)
  {
    job.JExpand? && start.JExpand? && job.prk == start.prk && job.info == start.info && job.length == start.length
  }

  /** A pending step of an expansion keeps its prk, info and length. */
  lemma JobStepContinues(job: Job, mac: bytes, start: Job)
    requires Continues(job, start) && JobStep(job, mac).Pending?
    ensures Continues(JobStep(job, mac).job, start)
  {}
}
