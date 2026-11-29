#!/usr/bin/env python3
"""RUST-167: reconcile local Chromium qualification receipt against exact CI commit.

No claim of GitHub deployment, external custody, or naturally completed gameplay.
"""
import argparse
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RECEIPT = ROOT / "rust/tests/.rust166-cabinet-qualification.json"

def verify(path: Path, expected: str) -> dict:
    record = json.loads(path.read_text(encoding="utf-8"))
    if record.get("phase") != "RUST-166":
        raise ValueError("PHASE_MISMATCH")
    if not expected or expected == "local":
        raise ValueError("NO_CI_COMMIT_IDENTITY")
    if record.get("source_commit") != expected:
        raise ValueError("STALE_OR_UNBOUND_SOURCE_COMMIT")
    if record.get("status") != "PASS_LOCAL_CHROMIUM_GATE":
        raise ValueError("CHROMIUM_NOT_QUALIFIED")
    if record.get("real_cpu_turn_observed") is not True:
        raise ValueError("REAL_CPU_TURN_NOT_OBSERVED")
    if record.get("completed_match_observed") is not False:
        raise ValueError("NATURAL_MATCH_EVIDENCE_UNSUPPORTED")
    if record.get("live_pages_verified") is not False:
        raise ValueError("LIVE_PAGES_ASSERTION_UNSUPPORTED")
    if record.get("native_rust_verified") is not False:
        raise ValueError("NATIVE_RUST_ASSERTION_UNSUPPORTED")
    if sorted(record.get("display_fixture_scope", [])) != ["cpu", "invalid", "terminal"]:
        raise ValueError("SIMULATED_FIXTURE_SCOPE_MISMATCH")
    return record

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA", ""))
    args = parser.parse_args()
    verify(args.receipt, args.commit)
    print("RUST-167: exact-commit Chromium receipt qualified.")
    print("HOLD: live Pages deployment, independent custody and naturally completed match not certified.")

if __name__ == "__main__":
    main()
