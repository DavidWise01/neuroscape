#!/usr/bin/env python3
"""RUST-201: atomic complete signed consumption evidence archive.

Every recovery replays ALL retained issuer and witness signatures, reconstructs
the one-use consumption entries and compares the reconstructed ledger head
with an externally supplied fixed digest. Append is serialized for cooperating
POSIX processes; externally protected storage is still required for rollback
resistance. Never grants recovery authority.
"""
import argparse
import fcntl
import json
import os
import tempfile
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from issued_challenge_rust199 import GENESIS,audit_consumption,qualify_and_consume,digest

FIELDS={"schema","evidence","evidence_sha256","consumptions","head_sha256"}
BUNDLE={"chains","registry","fixed_predecessors","envelopes","trusted_issuers"}

def load(path):
    p=Path(path)
    if not p.exists():
        return []
    try:
        v=json.loads(p.read_bytes())
    except (ValueError,UnicodeError) as exc:
        raise ValueError("CORRUPT_CONSUMPTION_EVIDENCE") from exc
    if not isinstance(v,list):
        raise ValueError("INVALID_CONSUMPTION_EVIDENCE_SCHEMA")
    return v

def replay(records,fixed_head):
    if not isinstance(records,list):
        raise ValueError("INVALID_EVIDENCE_HISTORY")
    flat=[];head=GENESIS
    for batch in records:
        if not isinstance(batch,dict) or set(batch)!=FIELDS or batch["schema"]!="rust201-consumption-evidence-v1":
            raise ValueError("INVALID_EVIDENCE_BATCH")
        evidence=batch["evidence"]
        if not isinstance(evidence,dict) or set(evidence)!=BUNDLE:
            raise ValueError("INCOMPLETE_SIGNED_CONSUMPTION_EVIDENCE")
        if digest(evidence)!=batch["evidence_sha256"]:
            raise ValueError("EVIDENCE_HASH_CONFLICT")
        signed=qualify_and_consume(history=flat,fixed_head=head,**evidence)
        expected=signed["consumption_candidate"]
        if expected is None or expected!=batch["consumptions"] or signed["candidate_head_sha256"]!=batch["head_sha256"]:
            raise ValueError("EVIDENCE_CONSUMPTION_REPLAY_DIVERGENCE")
        flat.extend(expected);head=batch["head_sha256"]
        audit_consumption(flat,head)
    audit_consumption(flat,fixed_head)
    return {"status":"HOLD_FULL_SIGNED_CONSUMPTION_REPLAY",
            "batches":len(records),"records":len(flat),"head_sha256":head,
            "historical_signatures_reverified":True,
            "independent_custody_verified":False,"recovery_authorized":False}

def append(path,expected_head,evidence,hook=None):
    if not isinstance(evidence,dict) or set(evidence)!=BUNDLE:
        raise ValueError("INVALID_SIGNED_CONSUMPTION_EVIDENCE")
    p=Path(path)
    p.parent.mkdir(parents=True,exist_ok=True)
    with open(str(p)+".lock","a+b") as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
        previous=load(p)
        replay(previous,expected_head)
        flat=[entry for batch in previous for entry in batch["consumptions"]]
        outcome=qualify_and_consume(history=flat,fixed_head=expected_head,**evidence)
        entries=outcome["consumption_candidate"]
        if entries is None:
            return {"status":outcome["status"],"written":False,
                    "branches":outcome["branches"],"recovery_authorized":False}
        record={"schema":"rust201-consumption-evidence-v1",
                "evidence":evidence,"evidence_sha256":digest(evidence),
                "consumptions":entries,"head_sha256":outcome["candidate_head_sha256"]}
        candidate=[*previous,record]
        replay(candidate,record["head_sha256"])
        stage=None
        try:
            with tempfile.NamedTemporaryFile(dir=p.parent,prefix="."+p.name+".",
                  suffix=".tmp",delete=False) as out:
                stage=Path(out.name)
                out.write(canonical(candidate)+b"\n")
                out.flush();os.fsync(out.fileno())
            if hook is not None:hook("before_replace")
            os.replace(stage,p);stage=None
            dfd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(dfd)
            finally:os.close(dfd)
        finally:
            if stage is not None:stage.unlink(missing_ok=True)
        return {"status":"HOLD_SIGNED_EVIDENCE_PERSISTED_NOT_RECOVERY_AUTHORITY",
                "written":True,"head_sha256":record["head_sha256"],
                "batches":len(candidate),"new_records":len(entries),
                "historical_signatures_reverified":True,
                "independent_custody_verified":False,"recovery_authorized":False}

def main():
    a=argparse.ArgumentParser()
    a.add_argument("operation",choices=["recover","append","crash-before-replace"])
    a.add_argument("--path",required=True);a.add_argument("--head",required=True)
    a.add_argument("--bundle")
    args=a.parse_args()
    if args.operation=="recover":
        result=replay(load(args.path),args.head)
    else:
        if not args.bundle:raise ValueError("MISSING_EVIDENCE_BUNDLE")
        bundle=json.loads(Path(args.bundle).read_text(encoding="utf-8"))
        def interrupt(_):
            if args.operation=="crash-before-replace":os._exit(76)
        result=append(args.path,args.head,bundle,interrupt)
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":main()
