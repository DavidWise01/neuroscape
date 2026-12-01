#!/usr/bin/env python3
"""RUST-208 — atomic retained issuer/controller evidence and recovery replay.

All historical Ed25519 controller and issuer signatures are reverified on
each recovery. POSIX advisory locking protects cooperating local writers,
and fsync + same-directory os.replace publishes the snapshot atomically.
The externally pinned expected head is caller-supplied: local repinning can
defeat rollback detection. Local persistence never grants recovery authority.
"""
import argparse
import fcntl
import json
import os
import tempfile
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from controller_issuance_rust207 import GENESIS,audit,qualify
from publication_sessions_rust205 import digest

FIELDS={"schema","evidence","evidence_sha256","consumptions","head_sha256"}
EVIDENCE_FIELDS={"sessions","session_head","attestations","controller_roots",
                 "challenges","prior_challenges","issued","issuer_roots"}

def load(path):
    path=Path(path)
    if not path.exists():return []
    try:
        value=json.loads(path.read_bytes())
    except (ValueError,UnicodeError) as exc:
        raise ValueError("CORRUPT_ISSUER_EVIDENCE_ARCHIVE") from exc
    if not isinstance(value,list):
        raise ValueError("INVALID_ISSUER_EVIDENCE_STORE")
    return value

def replay(records,fixed_head):
    if not isinstance(records,list):
        raise ValueError("INVALID_ISSUER_EVIDENCE_STORE")
    flat=[];head=GENESIS
    for record in records:
        if not isinstance(record,dict) or set(record)!=FIELDS or record["schema"]!="rust208-full-issuer-evidence-v1":
            raise ValueError("INVALID_ISSUER_EVIDENCE_RECORD")
        evidence=record["evidence"]
        if not isinstance(evidence,dict) or set(evidence)!=EVIDENCE_FIELDS:
            raise ValueError("INCOMPLETE_HISTORICAL_ISSUER_EVIDENCE")
        if record["evidence_sha256"]!=digest(evidence):
            raise ValueError("ISSUER_EVIDENCE_DIGEST_CONFLICT")
        result=qualify(history=flat,fixed_head=head,**evidence)
        if (result.get("proposed")!=record["consumptions"] or
            result.get("candidate_head_sha256")!=record["head_sha256"]):
            raise ValueError("SIGNED_ISSUER_REPLAY_DIVERGENCE")
        flat.extend(record["consumptions"])
        head=record["head_sha256"]
        audit(flat,head)
    audit(flat,fixed_head)
    return {"status":"HOLD_FULL_ISSUER_SIGNATURE_REPLAY_NOT_EXTERNAL_FINALITY",
        "batches":len(records),"consumptions":len(flat),"head_sha256":head,
        "historical_issuer_and_controller_signatures_reverified":True,
        "independent_custody_verified":False,"recovery_authorized":False}

def append(path,expected_head,evidence,hook=None):
    if not isinstance(evidence,dict) or set(evidence)!=EVIDENCE_FIELDS:
        raise ValueError("INVALID_SIGNED_ISSUER_BUNDLE")
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with open(str(path)+".lock","a+b") as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
        old=load(path)
        replay(old,expected_head)
        flat=[c for record in old for c in record["consumptions"]]
        result=qualify(history=flat,fixed_head=expected_head,**evidence)
        proposed=result.get("proposed")
        if not proposed:
            return {"status":result["status"],"written":False,
                    "recovery_authorized":False}
        record={"schema":"rust208-full-issuer-evidence-v1",
                "evidence":evidence,"evidence_sha256":digest(evidence),
                "consumptions":proposed,
                "head_sha256":result["candidate_head_sha256"]}
        candidate=[*old,record]
        replay(candidate,record["head_sha256"])
        stage=None
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent,prefix="."+path.name+".",
                  suffix=".tmp",delete=False) as out:
                stage=Path(out.name)
                out.write(canonical(candidate)+b"\n");out.flush();os.fsync(out.fileno())
            if hook is not None:hook("before_replace")
            os.replace(stage,path);stage=None
            fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        finally:
            if stage is not None:stage.unlink(missing_ok=True)
        return {"status":"HOLD_ATOMIC_ISSUER_EVIDENCE_RETAINED_NOT_AUTHORIZED",
                "written":True,"batches":len(candidate),"new_consumptions":len(proposed),
                "head_sha256":record["head_sha256"],
                "full_history_reverified":True,
                "independent_custody_verified":False,"recovery_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("operation",choices=["recover","append","crash-before-replace"])
    parser.add_argument("--path",required=True);parser.add_argument("--head",required=True)
    parser.add_argument("--evidence")
    args=parser.parse_args()
    if args.operation=="recover":
        result=replay(load(args.path),args.head)
    else:
        if not args.evidence:raise ValueError("MISSING_SIGNED_ISSUER_EVIDENCE")
        evidence=json.loads(Path(args.evidence).read_text(encoding="utf-8"))
        def crash(_):
            if args.operation=="crash-before-replace":os._exit(78)
        result=append(args.path,args.head,evidence,crash)
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
