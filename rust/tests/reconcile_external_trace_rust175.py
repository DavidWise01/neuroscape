#!/usr/bin/env python3
"""RUST-175 custody handoff: compare a local replay receipt to a separately pinned witness.

A witness controlled by the same process is NOT independent. This module never
creates a witness and never promotes local SHA-256 into external custody.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from replay_trace_rust174 import replay_window

HEX = re.compile(r"^[0-9a-f]{64}$")
def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")

def candidate(receipt: dict) -> dict:
    trace = receipt.get("progress_monitor")
    if not isinstance(trace, dict):
        raise ValueError("NO_TRACE")
    digest = replay_window(trace)
    commit = receipt.get("source_commit")
    source = receipt.get("arcade_source_sha256")
    if not all(isinstance(x,str) and HEX.fullmatch(x) for x in (commit,source)):
        raise ValueError("UNBOUND_SOURCE_IDENTITY")
    if trace.get("trace_chain_sha256") != receipt.get("pre_restart_trace_chain_sha256"):
        raise ValueError("RESTART_CHANGED_TRACE")
    return {
        "schema": "rust175-custody-v1",
        "source_commit": commit,
        "arcade_source_sha256": source,
        "trace_chain_sha256": digest,
        "sample_count_total": trace["sample_count_total"],
        "retained_prefix_sha256": trace["retained_prefix_sha256"],
    }

def reconcile(receipt: dict, witness: dict, trusted_pin: str | None = None) -> dict:
    local = candidate(receipt)
    if not isinstance(witness, dict) or set(witness) != set(local):
        raise ValueError("INVALID_WITNESS_SCHEMA")
    for field in local:
        if local[field] != witness[field]:
            raise ValueError("CONFLICTING_WITNESS_" + field.upper())
    witness_hash = hashlib.sha256(canonical(witness)).hexdigest()
    if trusted_pin is None:
        return {"status":"HOLD_NO_OUTSIDE_PIN","candidate_sha256":witness_hash,
                "independent_custody_verified":False}
    if not isinstance(trusted_pin,str) or not HEX.fullmatch(trusted_pin):
        raise ValueError("INVALID_EXTERNAL_PIN")
    if witness_hash != trusted_pin:
        raise ValueError("REPLACED_OR_UNPINNED_WITNESS")
    return {"status":"PIN_MATCH_CUSTODY_INDEPENDENCE_UNVERIFIED",
            "candidate_sha256":witness_hash,
            "independent_custody_verified":False}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--receipt",type=Path,required=True)
    ap.add_argument("--witness",type=Path,required=True)
    ap.add_argument("--trusted-pin",default=None,
                    help="SHA-256 obtained independently BEFORE reading this receipt")
    args=ap.parse_args()
    receipt=json.loads(args.receipt.read_text(encoding="utf-8"))
    witness=json.loads(args.witness.read_text(encoding="utf-8"))
    result=reconcile(receipt,witness,args.trusted_pin)
    print(json.dumps(result,sort_keys=True))
    print("HOLD: external witness identity and independent custody not established")

if __name__=="__main__":
    main()
