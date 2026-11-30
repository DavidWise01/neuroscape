#!/usr/bin/env python3
"""RUST-194: atomic archival and replay of full signed succession evidence.

No original signature is discarded. Every recovery re-verifies all retained
RUST-190/191 signatures and reconstructs each RUST-192 receipt from its exact
historical evidence, not just its stored digest. Local append-only snapshots
are not independently immutable or externally final.
"""
import argparse
import fcntl
import hashlib
import json
import os
import tempfile
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from succession_epoch_rust192 import ZERO,audit_history,propose_epoch
from succession_quorum_rust191 import qualify_ballots

RECORD_KEYS={"schema","receipt","evidence","evidence_sha256"}
EVIDENCE_KEYS={"proposals","prior_claim","absence_claim","registry",
               "stable_id","pinned_prior","revoked_keys"}

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def load_archive(path):
    path=Path(path)
    if not path.exists():
        return []
    try:
        data=json.loads(path.read_bytes())
    except (ValueError,UnicodeDecodeError) as exc:
        raise ValueError("CORRUPT_EVIDENCE_ARCHIVE") from exc
    if not isinstance(data,list):
        raise ValueError("INVALID_EVIDENCE_ARCHIVE_SCHEMA")
    return data

def replay_archive(records,pinned_head):
    if not isinstance(records,list):
        raise ValueError("INVALID_EVIDENCE_ARCHIVE_SCHEMA")
    history=[]
    for index,item in enumerate(records):
        if not isinstance(item,dict) or set(item)!=RECORD_KEYS or item["schema"]!="rust194-evidence-v1":
            raise ValueError("INVALID_EVIDENCE_RECORD")
        bundle=item["evidence"]
        if not isinstance(bundle,dict) or set(bundle)!=EVIDENCE_KEYS:
            raise ValueError("INCOMPLETE_HISTORICAL_EVIDENCE")
        if digest(bundle)!=item["evidence_sha256"]:
            raise ValueError("HISTORICAL_EVIDENCE_DIGEST_CONFLICT")
        proposal=bundle["proposals"]
        if not isinstance(proposal,list) or len(proposal)!=1:
            raise ValueError("CONTESTED_OR_MISSING_HISTORICAL_PROPOSAL")
        p=proposal[0]
        if not isinstance(p,dict) or set(p)!={"claim","ballots"}:
            raise ValueError("INVALID_HISTORICAL_PROPOSAL")
        revoked=bundle["revoked_keys"]
        retired={v["retired_key_sha256"] for v in history}
        if not isinstance(revoked,list):
            raise ValueError("INVALID_HISTORICAL_REVOCATION_SET")
        signed=qualify_ballots(p["claim"],p["ballots"],bundle["prior_claim"],
                 bundle["absence_claim"],bundle["registry"],bundle["stable_id"],
                 bundle["pinned_prior"],set(revoked)|retired)
        if not signed["succession_candidate_authenticated"]:
            raise ValueError("HISTORICAL_QUORUM_FAILED_REPLAY")
        receipt=item["receipt"]
        if not isinstance(receipt,dict):
            raise ValueError("INVALID_STORED_RECEIPT")
        intent=p["claim"]["intent"]
        expected=propose_epoch(history,history[-1]["receipt_sha256"] if history else ZERO,
                               proposal,bundle["prior_claim"],bundle["absence_claim"],
                               bundle["registry"],bundle["stable_id"],bundle["pinned_prior"],revoked)
        if expected["candidate_receipt"]!=receipt:
            raise ValueError("REPLAY_RECEIPT_DIVERGENCE")
        history.append(receipt)
        audit_history(history,receipt["receipt_sha256"])
    audit_history(history,pinned_head)
    return {"status":"HOLD_FULL_SIGNATURE_REPLAY_NOT_EXTERNAL_FINALITY",
            "records":len(history),"head_sha256":pinned_head,
            "historical_signatures_reverified":True,
            "external_custody_verified":False,"succession_finality_verified":False}

def atomic_archive(path,expected_head,bundle,stage_hook=None):
    path=Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    with open(str(path)+".lock","a+b") as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
        old=load_archive(path)
        replay_archive(old,expected_head)
        if not isinstance(bundle,dict) or set(bundle)!=EVIDENCE_KEYS:
            raise ValueError("INVALID_SIGNED_EVIDENCE_BUNDLE")
        proposals=bundle["proposals"]
        if not isinstance(proposals,list) or len(proposals)!=1:
            return {"status":"HOLD_CONTESTED_OR_MISSING_PROPOSAL","written":False}
        history=[entry["receipt"] for entry in old]
        decision=propose_epoch(history,expected_head,proposals,bundle["prior_claim"],
                       bundle["absence_claim"],bundle["registry"],bundle["stable_id"],
                       bundle["pinned_prior"],bundle["revoked_keys"])
        if decision["candidate_receipt"] is None:
            return {"status":decision["status"],"written":False}
        item={"schema":"rust194-evidence-v1","receipt":decision["candidate_receipt"],
              "evidence":bundle,"evidence_sha256":digest(bundle)}
        candidate=[*old,item]
        new_head=item["receipt"]["receipt_sha256"]
        replay_archive(candidate,new_head)
        stage=None
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent,prefix="."+path.name+".",
                                             suffix=".tmp",delete=False) as file:
                stage=Path(file.name)
                file.write(canonical(candidate)+b"\n")
                file.flush()
                os.fsync(file.fileno())
            if stage_hook is not None:
                stage_hook("before_replace")
            os.replace(stage,path)
            stage=None
            fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        finally:
            if stage is not None:stage.unlink(missing_ok=True)
        return {"status":"HOLD_EVIDENCE_ARCHIVED_NOT_EXTERNALLY_FINAL",
                "written":True,"records":len(candidate),"head_sha256":new_head,
                "historical_signatures_reverified":True,
                "external_custody_verified":False,"succession_finality_verified":False}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("operation",choices=("recover","archive","crash-before-replace"))
    parser.add_argument("--path",required=True)
    parser.add_argument("--head",required=True)
    parser.add_argument("--bundle")
    args=parser.parse_args()
    if args.operation=="recover":
        result=replay_archive(load_archive(args.path),args.head)
    else:
        if not args.bundle:
            raise ValueError("MISSING_SIGNED_EVIDENCE_BUNDLE")
        bundle=json.loads(Path(args.bundle).read_text(encoding="utf-8"))
        def hook(stage):
            if args.operation=="crash-before-replace":
                os._exit(74)
        result=atomic_archive(args.path,args.head,bundle,stage_hook=hook)
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
