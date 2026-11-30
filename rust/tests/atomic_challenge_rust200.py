#!/usr/bin/env python3
"""RUST-200: atomic one-time challenge consumption / recovery admission HOLD.

Cooperating POSIX writers serialize using flock. The caller MUST present the
previously observed head; the old chain is audited before new signed challenge
and witness receipts are qualified. A newly qualified quorum is atomically
recorded, never automatically granted independent recovery authority.
Local persistence is not immutable external custody.
"""
import argparse
import fcntl
import json
import os
import tempfile
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from issued_challenge_rust199 import GENESIS,audit_consumption,qualify_and_consume

BUNDLE_KEYS={"chains","registry","fixed_predecessors","envelopes","trusted_issuers"}

def read_history(path):
    path=Path(path)
    if not path.exists():
        return []
    try:
        value=json.loads(path.read_bytes())
    except (UnicodeError,ValueError) as exc:
        raise ValueError("CORRUPT_CONSUMPTION_STORE") from exc
    if not isinstance(value,list):
        raise ValueError("INVALID_CONSUMPTION_STORE_SCHEMA")
    return value

def recover_consumption(path,external_highwater_sha256):
    history=read_history(path)
    audit_consumption(history,external_highwater_sha256)
    return {"status":"HOLD_LOCAL_CONSUMPTION_RECOVERY_NOT_EXTERNAL_FINALITY",
            "records":len(history),"head_sha256":external_highwater_sha256,
            "original_witness_signatures_reverified":False,
            "independent_custody_verified":False,"recovery_authorized":False}

def atomic_consume(path,expected_head,bundle,stage_hook=None):
    if not isinstance(bundle,dict) or set(bundle)!=BUNDLE_KEYS:
        raise ValueError("INVALID_SIGNED_RECOVERY_BUNDLE")
    target=Path(path)
    target.parent.mkdir(parents=True,exist_ok=True)
    with open(str(target)+".lock","a+b") as guard:
        fcntl.flock(guard.fileno(),fcntl.LOCK_EX)
        previous=read_history(target)
        audit_consumption(previous,expected_head)
        outcome=qualify_and_consume(history=previous,fixed_head=expected_head,
                                    **bundle)
        proposed=outcome["consumption_candidate"]
        if proposed is None:
            return {"status":outcome["status"],"written":False,
                    "branches":outcome["branches"],
                    "recovery_authorized":False}
        if len(proposed)==0:
            raise ValueError("EMPTY_CONSUMPTION_BATCH")
        appended=[*previous,*proposed]
        new_head=outcome["candidate_head_sha256"]
        audit_consumption(appended,new_head)
        stage=None
        try:
            with tempfile.NamedTemporaryFile(dir=target.parent,
                  prefix="."+target.name+".",suffix=".tmp",delete=False) as out:
                stage=Path(out.name)
                out.write(canonical(appended)+b"\n")
                out.flush()
                os.fsync(out.fileno())
            if stage_hook is not None:
                stage_hook("before_replace")
            os.replace(stage,target)
            stage=None
            directory=os.open(target.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory)
            finally:os.close(directory)
        finally:
            if stage is not None:stage.unlink(missing_ok=True)
        return {"status":"HOLD_ATOMIC_CONSUMPTION_RECORDED_NOT_AUTHORIZED",
                "written":True,"records":len(appended),"new_entries":len(proposed),
                "head_sha256":new_head,"signed_recovery_chains_qualified":True,
                "independent_custody_verified":False,"recovery_authorized":False,
                "succession_finality_verified":False}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("operation",choices=["recover","consume","crash-before-replace"])
    parser.add_argument("--path",required=True)
    parser.add_argument("--head",required=True)
    parser.add_argument("--bundle")
    args=parser.parse_args()
    if args.operation=="recover":
        result=recover_consumption(args.path,args.head)
    else:
        if not args.bundle:
            raise ValueError("MISSING_SIGNED_RECOVERY_BUNDLE")
        bundle=json.loads(Path(args.bundle).read_text(encoding="utf-8"))
        def crash(stage):
            if args.operation=="crash-before-replace":
                os._exit(75)
        result=atomic_consume(args.path,args.head,bundle,stage_hook=crash)
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
