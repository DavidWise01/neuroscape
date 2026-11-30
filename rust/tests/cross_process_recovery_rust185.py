#!/usr/bin/env python3
"""RUST-185 separate-process recovery and prior high-water reconciliation.

The pinned checkpoint is read from a distinct file, but file separation alone
is NOT independent custody. Subprocess SIGKILL/crash tests run locally on POSIX.
Fail closed on missing, modified or rolled-back pinned history.
"""
import argparse
import json
import os
from pathlib import Path
from atomic_revocation_rust184 import atomic_append, current_head, load_ledger, recover
from revocation_ledger_rust183 import GENESIS
from key_rotation_rust182 import _hash

PIN_SCHEMA="rust185-highwater-v1"

def read_pin(pin_path,ledger_path):
    pin_path=Path(pin_path)
    ledger_path=Path(ledger_path)
    if pin_path.resolve()==ledger_path.resolve():
        raise ValueError("PIN_CANNOT_BE_LEDGER")
    if not pin_path.is_file():
        raise ValueError("MISSING_PRIOR_HIGHWATER_PIN")
    try:
        pin=json.loads(pin_path.read_text(encoding="utf-8"))
    except (ValueError,UnicodeDecodeError) as exc:
        raise ValueError("CORRUPT_HIGHWATER_PIN") from exc
    if not isinstance(pin,dict) or set(pin)!={"schema","records","head_sha256","genesis_key_sha256"}:
        raise ValueError("INVALID_HIGHWATER_SCHEMA")
    if pin["schema"]!=PIN_SCHEMA or type(pin["records"]) is not int or pin["records"]<0:
        raise ValueError("INVALID_HIGHWATER_VALUES")
    for k in ("head_sha256","genesis_key_sha256"):
        _hash(pin[k],k.upper())
    if pin["records"]==0 and pin["head_sha256"]!=GENESIS:
        raise ValueError("INVALID_GENESIS_HIGHWATER")
    return pin

def recover_against_pin(ledger_path,pin_path):
    pin=read_pin(pin_path,ledger_path)
    result=recover(ledger_path,pin["genesis_key_sha256"],pin["records"],pin["head_sha256"])
    result["prior_highwater_count"]=pin["records"]
    result["checkpoint_provenance"]="separate_local_file_not_independent_custody"
    result["external_rollback_protection_verified"]=False
    return result

def append_against_pin(ledger_path,pin_path,entry,expected_head,crash_before_replace=False):
    pin=read_pin(pin_path,ledger_path)
    # Check the existing history before attempting a write.
    recover_against_pin(ledger_path,pin_path)
    def before_replace(stage):
        if crash_before_replace and stage=="before_replace":
            os._exit(71)  # Simulated abrupt process termination, no cleanup.
    return atomic_append(ledger_path,entry,pin["genesis_key_sha256"],
                         pin["records"],pin["head_sha256"],expected_head,
                         stage_hook=before_replace if crash_before_replace else None)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("operation",choices=["recover","append","crash-before-replace"])
    parser.add_argument("--ledger",type=Path,required=True)
    parser.add_argument("--pin",type=Path,required=True)
    parser.add_argument("--entry",type=Path)
    parser.add_argument("--expected-head")
    args=parser.parse_args()
    if args.operation=="recover":
        outcome=recover_against_pin(args.ledger,args.pin)
    else:
        if args.entry is None or args.expected_head is None:
            raise ValueError("MISSING_APPEND_INPUT")
        record=json.loads(args.entry.read_text(encoding="utf-8"))
        outcome=append_against_pin(args.ledger,args.pin,record,args.expected_head,
                                   crash_before_replace=args.operation=="crash-before-replace")
    print(json.dumps(outcome,sort_keys=True))
    print("HOLD: a local prior-pin file does not establish independent custody")

if __name__=="__main__":
    main()
