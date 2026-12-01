#!/usr/bin/env python3
"""RUST-236: single-host atomic consumption-file commit and recovery, HOLD.

Uses same-directory fsync + os.replace + directory fsync under a Linux flock.
A successful return commits local bytes only. This does not make an outside pin
atomic, defend against a privileged host controller, or authorize recovery.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import tempfile
from pathlib import Path

SCHEMA="rust236-atomic-consumption-v1"
GENESIS="0"*64

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def _hex(value):
    return isinstance(value,str) and len(value)==64 and all(c in "0123456789abcdef" for c in value)

def _read(path):
    if not path.exists():
        return {"schema":SCHEMA,"generation":0,"head_sha256":GENESIS,"ledger":[]}
    with path.open("rb") as stream:
        body=stream.read(8*1024*1024+1)
    if len(body)>8*1024*1024:
        raise ValueError("RUST236_STORE_TOO_LARGE")
    try:
        doc=json.loads(body)
    except (ValueError,UnicodeDecodeError):
        raise ValueError("RUST236_CORRUPT_STORE") from None
    if (not isinstance(doc,dict) or set(doc)!={"schema","generation","head_sha256","ledger"} or
        doc["schema"]!=SCHEMA or type(doc["generation"]) is not int or
        doc["generation"]<0 or not isinstance(doc["ledger"],list) or
        len(doc["ledger"])!=doc["generation"] or not _hex(doc["head_sha256"])):
        raise ValueError("RUST236_INVALID_STORE")
    _validate_ledger(doc["ledger"], doc["head_sha256"])
    return doc

def _validate_ledger(ledger,head):
    prior=GENESIS
    challenges=set()
    for i,record in enumerate(ledger,1):
        if (not isinstance(record,dict) or
            set(record)!={"sequence","prior_receipt_sha256","issuance_sha256",
                         "challenge_sha256","custodian_id","action"} or
            type(record["sequence"]) is not int or record["sequence"]!=i or
            record["prior_receipt_sha256"]!=prior or
            not _hex(record["issuance_sha256"]) or
            not _hex(record["challenge_sha256"]) or
            not isinstance(record["custodian_id"],str) or not record["custodian_id"] or
            record["action"]!="CONSUME"):
            raise ValueError("RUST236_LEDGER_ANCESTRY_CONFLICT")
        challenge=record["challenge_sha256"]
        if challenge in challenges:
            raise ValueError("RUST236_DUPLICATE_CONSUMPTION")
        challenges.add(challenge)
        prior=digest(record)
    if head!=prior:
        raise ValueError("RUST236_LEDGER_HEAD_CONFLICT")
    return challenges

@contextlib.contextmanager
def _locked(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    lock=path.with_name(path.name+".lock")
    with lock.open("a+b") as stream:
        fcntl.flock(stream.fileno(),fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(stream.fileno(),fcntl.LOCK_UN)

def inspect(path,external_head=None,external_generation=None):
    """Read a local state, optionally compare a caller-retained outside pin."""
    path=Path(path)
    with _locked(path):
        doc=_read(path)
    if external_head is not None:
        if not _hex(external_head) or doc["head_sha256"]!=external_head:
            raise ValueError("RUST236_EXTERNAL_HIGHWATER_CONFLICT")
    if external_generation is not None and doc["generation"]!=external_generation:
        raise ValueError("RUST236_EXTERNAL_GENERATION_CONFLICT")
    return {"status":"HOLD_RUST236_INDEPENDENT_CUSTODY_UNPROVEN",
            **doc,"durable_storage_observed":True,
            "independent_custody_verified":False,
            "recovery_authorized":False,"active_successors":[]}

def append(path,entry,expected_head,issued_challenges,fail_at=None):
    """Commit one entry under an OS lock; fail_at simulates crash boundaries.

    An outside custodian must hold expected_head BEFORE this operation.
    An application must separately authenticate issued_challenges.
    """
    path=Path(path)
    if not _hex(expected_head) or not isinstance(issued_challenges,dict):
        raise ValueError("RUST236_INVALID_ADMISSION")
    if fail_at not in (None,"before_replace","after_replace"):
        raise ValueError("RUST236_INVALID_FAILURE_POINT")
    with _locked(path):
        old=_read(path)
        if old["head_sha256"]!=expected_head:
            raise ValueError("RUST236_STALE_STARTING_HEAD")
        candidate=dict(entry) if isinstance(entry,dict) else None
        if candidate is None:
            raise ValueError("RUST236_INVALID_ENTRY")
        if (candidate.get("challenge_sha256") not in issued_challenges or
            issued_challenges[candidate["challenge_sha256"]] !=
              (candidate.get("issuance_sha256"),candidate.get("custodian_id"))):
            raise ValueError("RUST236_ISSUANCE_BINDING_CONFLICT")
        new_ledger=old["ledger"]+[candidate]
        new_head=digest(candidate)
        _validate_ledger(new_ledger,new_head)
        next_doc={"schema":SCHEMA,"generation":old["generation"]+1,
                  "head_sha256":new_head,"ledger":new_ledger}
        payload=canonical(next_doc)
        if len(payload)>8*1024*1024:
            raise ValueError("RUST236_STORE_TOO_LARGE")
        temporary=None
        replaced=False
        try:
            fd,temporary=tempfile.mkstemp(prefix="."+path.name+".",suffix=".tmp",
                                         dir=str(path.parent))
            with os.fdopen(fd,"wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            if fail_at=="before_replace":
                raise RuntimeError("RUST236_INJECTED_PRE_REPLACE")
            os.replace(temporary,path)
            replaced=True
            temporary=None
            directory_fd=os.open(str(path.parent),os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory_fd)
            finally:os.close(directory_fd)
            if fail_at=="after_replace":
                raise RuntimeError("RUST236_INJECTED_POST_REPLACE")
        finally:
            if temporary is not None:
                try:os.unlink(temporary)
                except FileNotFoundError:pass
        return {"status":"HOLD_RUST236_EXTERNAL_ANCHOR_PENDING",
                "generation":next_doc["generation"],
                "head_sha256":new_head,
                "local_atomic_replace_completed":replaced,
                "recovery_authorized":False}

def reconcile_rust235(path,rust234_args,external_head,historical_pins):
    """Replay the on-disk entries through RUST-235's full issued-history checks."""
    from inheritance_consumption_ledger_rust235 import consumption,qualify
    frozen=inspect(path,external_head)
    records=[consumption(**r) for r in frozen["ledger"]]
    result=qualify(rust234_args,records,external_head,historical_pins)
    return {"status":"HOLD_RUST236_EXTERNAL_CUSTODY_UNPROVEN",
            "rust235_status":result["status"],
            "local_generation":frozen["generation"],
            "independent_custody_verified":False,
            "recovery_authorized":False}
