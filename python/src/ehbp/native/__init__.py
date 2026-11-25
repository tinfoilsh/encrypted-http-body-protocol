"""The Python native glue of the event-driven core (dafny/ehbp_events.dfy),
laid out as docs/ports.md section 1: :mod:`crypto`, :mod:`http` and
:mod:`session` are the three objects the core's actions drive (one Dafny
trait each), :mod:`pump` the loop of section 2 over the core's Perform with
the conversions at the runtime boundary. Nothing here decides anything about
the protocol; the files mirror internal/native declaration for declaration.
(Older text called this the residue.)"""

from . import pump  # noqa: F401  first: the three objects take their conversions from it
