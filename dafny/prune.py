#!/usr/bin/env python3
"""Forwards to conformance/tools/gen/prune.py (the reachability of the Dafny
declarations from what the ports call): `prune.py` prints the report,
`--keep` writes std/KEEP, `--std` prunes the vendored std/ to it."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "conformance/tools"))
from gen import prune  # noqa: E402

if __name__ == "__main__":
    sys.exit(prune.main(sys.argv[1:]))
