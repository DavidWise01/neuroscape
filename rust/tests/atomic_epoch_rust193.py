#!/usr/bin/env python3
"""RUST-193: atomic persistence of prepared succession epochs, never finality.

POSIX advisory flock serializes cooperating writers. The previously observed
head must be supplied from outside the attempted write. Signed RUST-191 ballots
are re-verified before preparing each receipt. Existing snapshots are audited
for hash ancestry, not re-authenticated against discarded original ballots.
No local-only mechanism prevents an attacker from replacing both history and pin.
"""
import argparse
import fcntl
import json
import os
import tempfile
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from succession_epoch_rust192 import ZERO,audit_history,propose_epoch

def load_epochs(path):
    path=Path(path)
    if not path.exists():
        return []
    try:
        doc=json.loads(path.read_bytes())
    except (ValueError,UnicodeDecodeError) as exc:
        raise ValueError("CORRUPT_EPOCH_STORAGE") from exc
    if not isinstance(doc,list):
        raise ValueError("INVALID_EPOCH_STORAGE_SCHEMA")
    return doc

def recover_epochs(path,independently_retained_head_sha256):
    history=load_epochs(path)
    audit_history(history,independently_retained_head_sha256)
    return {"status":"HOLD_LOCAL_EPOCH_RECOVERY_NOT_EXTERNAL_FINALITY",
            "records":len(history),"head_sha256":independently_retained_head_sha256,
            "historical_signatures_reverified":False,
            "external_custody_verified":False,"succession_finality_verified":False}

def atomic_prepare(path,expected_head,proposals,prior_claim,absence_claim,
                   registry,stable_id,pinned_prior,revoked_keys=(),
                   stage_hook=None):
    path=Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    lock=path.with_name(path.name+".lock")
    with open(lock,"a+b") as guard:
        fcntl.flock(guard.fileno(),fcntl.LOCK_EX)
        previous=load_epochs(path)
        audit_history(previous,expected_head)
        decision=propose_epoch(previous,expected_head,proposals,prior_claim,
                               absence_claim,registry,stable_id,pinned_prior,revoked_keys)
        if decision["candidate_receipt"] is None:
            return {"status":decision["status"],"written":False,
                    "branches":decision["branches"],
                    "historical_signatures_reverified":True,
                    "external_custody_verified":False,"succession_finality_verified":False}
        candidate=decision["history"]
        successor_head=decision["candidate_receipt"]["receipt_sha256"]
        audit_history(candidate,successor_head)
        staged=None
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent,prefix="."+path.name+".",
                                             suffix=".tmp",delete=False) as file:
                staged=Path(file.name)
                file.write(canonical(candidate)+b"\n")
                file.flush()
                os.fsync(file.fileno())
            if stage_hook is not None:
                stage_hook("before_replace")
            os.replace(staged,path)
            staged=None
            dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        finally:
            if staged is not None:
                staged.unlink(missing_ok=True)
        return {"status":"HOLD_LOCALLY_PERSISTED_EPOCH_NOT_FINAL",
                "written":True,"records":len(candidate),
                "head_sha256":successor_head,"historical_signatures_reverified":True,
                "external_custody_verified":False,"succession_finality_verified":False}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("operation",choices=["recover","prepare","crash-before-replace"])
    parser.add_argument("--path",required=True)
    parser.add_argument("--head",required=True)
    parser.add_argument("--bundle")
    args=parser.parse_args()
    if args.operation=="recover":
        result=recover_epochs(args.path,args.head)
    else:
        if not args.bundle:
            raise ValueError("MISSING_SIGNED_PROPOSAL_BUNDLE")
        bundle=json.loads(Path(args.bundle).read_text(encoding="utf-8"))
        required={"proposals","prior_claim","absence_claim","registry",
                  "stable_id","pinned_prior","revoked_keys"}
        if not isinstance(bundle,dict) or set(bundle)!=required:
            raise ValueError("INVALID_SIGNED_PROPOSAL_BUNDLE")
        def interrupt(stage):
            if args.operation=="crash-before-replace":
                os._exit(73)
        result=atomic_prepare(args.path,args.head,**bundle,stage_hook=interrupt)
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":
    main()
