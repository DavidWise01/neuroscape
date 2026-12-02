#!/usr/bin/env python3
"""RUST-257 — persistent minority rejoin challenge consumption.

A bounded, append-only local ledger stores canonical hashes of originally
verified RUST-256 signed rejoin statements. Challenge reuse across epochs
or issuers is rejected after restart. Atomic local persistence is NOT an
independent outside highwater; rollback detection needs a fixed outside pin.
Every classification remains HOLD.
"""
import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from historical_fork_rejoin_rust256 import qualify as qualify256
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

SCHEMA="rust257-minority-rejoin-consumption-v1"
RECEIPT="rust257-minority-consumption-entry-v1"
GENESIS="0"*64
MAX_BYTES=1024*1024

def _hex(x,name):
    if not isinstance(x,str) or len(x)!=64 or any(c not in "0123456789abcdef" for c in x):
        raise ValueError("RUST257_INVALID_"+name)

def _entry(seq,parent,epoch,issuer,challenge,original,receipt_pin):
    if type(seq) is not int or seq<1 or type(epoch) is not int or epoch<1:
        raise ValueError("RUST257_INVALID_SEQUENCE_OR_EPOCH")
    if not isinstance(issuer,str) or not issuer:
        raise ValueError("RUST257_INVALID_ISSUER")
    for name,x in (("PARENT",parent),("CHALLENGE",challenge),
                   ("ORIGINAL",original),("REJOIN",receipt_pin)):_hex(x,name)
    return {"schema":RECEIPT,"sequence":seq,"previous_sha256":parent,
            "epoch":epoch,"issuer_id":issuer,"challenge_sha256":challenge,
            "original_receipt_sha256":original,"rejoin_sha256":receipt_pin}

def _empty():
    return {"schema":SCHEMA,"generation":0,"head_sha256":GENESIS,"entries":[]}

def _validate(doc):
    if (not isinstance(doc,dict) or set(doc)!=
        {"schema","generation","head_sha256","entries"} or doc["schema"]!=SCHEMA or
        type(doc["generation"]) is not int or doc["generation"]<0 or
        not isinstance(doc["entries"],list) or len(doc["entries"])!=doc["generation"]):
        raise ValueError("RUST257_INVALID_LEDGER")
    _hex(doc["head_sha256"],"HEAD")
    parent=GENESIS;used_challenges=set();used_receipts=set()
    for n,item in enumerate(doc["entries"],1):
        if not isinstance(item,dict) or set(item)!={
            "schema","sequence","previous_sha256","epoch","issuer_id",
            "challenge_sha256","original_receipt_sha256","rejoin_sha256"}:
            raise ValueError("RUST257_INVALID_ENTRY")
        exact=_entry(n,item["previous_sha256"],item["epoch"],item["issuer_id"],
                     item["challenge_sha256"],item["original_receipt_sha256"],
                     item["rejoin_sha256"])
        if item!=exact or item["previous_sha256"]!=parent:
            raise ValueError("RUST257_ANCESTRY_CONFLICT")
        if item["challenge_sha256"] in used_challenges:
            raise ValueError("RUST257_CHALLENGE_REPLAY")
        if item["rejoin_sha256"] in used_receipts:
            raise ValueError("RUST257_RECEIPT_REPLAY")
        used_challenges.add(item["challenge_sha256"]);used_receipts.add(item["rejoin_sha256"])
        parent=sha(canonical(item))
    if parent!=doc["head_sha256"]:
        raise ValueError("RUST257_HEAD_CONFLICT")
    return used_challenges,used_receipts

@contextmanager
def _exclusive(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.with_name(path.name+".lock").open("a+b") as handle:
        fcntl.flock(handle.fileno(),fcntl.LOCK_EX)
        try:yield
        finally:fcntl.flock(handle.fileno(),fcntl.LOCK_UN)

def _read(path):
    if not path.exists():return _empty()
    with path.open("rb") as stream:raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:raise ValueError("RUST257_CAPACITY_EXCEEDED")
    try:doc=json.loads(raw)
    except (ValueError,UnicodeDecodeError):
        raise ValueError("RUST257_CORRUPT_LEDGER") from None
    _validate(doc)
    return doc

def inspect(path,frozen_external_head=None,frozen_external_generation=None):
    with _exclusive(Path(path)):doc=_read(Path(path))
    if frozen_external_head is not None:
        _hex(frozen_external_head,"OUTSIDE_HEAD")
        if doc["head_sha256"]!=frozen_external_head:
            raise ValueError("RUST257_EXTERNAL_HIGHWATER_CONFLICT")
    if frozen_external_generation is not None:
        if (type(frozen_external_generation) is not int or
            frozen_external_generation!=doc["generation"]):
            raise ValueError("RUST257_EXTERNAL_GENERATION_CONFLICT")
    return {**doc,"status":"HOLD_RUST257_INDEPENDENT_LEDGER_CUSTODY_UNPROVEN",
            "recovery_authorized":False,"successor_authorized":False}

def consume(path,rust256_args,expected_head,expected_generation,
            selection=None,fail_at=None):
    """Record one qualified signed minority-rejoin statement.

    selection is the (epoch, issuer_id) of the signed rejoin to consume;
    exactly one verified matching statement is required. This does not
    authorize the rejoin or select a winning historical branch.
    """
    _hex(expected_head,"EXPECTED_HEAD")
    if (type(expected_generation) is not int or expected_generation<0 or
        fail_at not in (None,"before_replace","after_replace") or
        not isinstance(rust256_args,dict)):
        raise ValueError("RUST257_INVALID_TRANSACTION")
    upstream=qualify256(**rust256_args)
    if upstream["status"] not in (
        "HOLD_RUST256_INDEPENDENT_REJOIN_FINALITY_UNPROVEN",
        "HOLD_RUST256_DISPUTED_REJOIN_FORK_RETAINED"):
        return {"status":"HOLD_RUST257_UNQUALIFIED_REJOIN",
                "upstream_status":upstream["status"],
                "recovery_authorized":False,"successor_authorized":False}
    signed=rust256_args["signed_rejoins"]
    if selection is None and len(signed)==1:
        selection=(signed[0]["statement"]["epoch"],signed[0]["statement"]["issuer_id"])
    if (not isinstance(selection,tuple) or len(selection)!=2 or
        type(selection[0]) is not int or not isinstance(selection[1],str)):
        raise ValueError("RUST257_SELECTION_REQUIRED")
    matching=[x for x in signed if
              (x["statement"]["epoch"],x["statement"]["issuer_id"])==selection]
    if len(matching)!=1:raise ValueError("RUST257_UNIQUE_SELECTION_REQUIRED")
    envelope=matching[0];d=envelope["statement"]
    receipt_sha=sha(canonical(d))
    if not any(x["epoch"]==d["epoch"] and x["issuer_id"]==d["issuer_id"] and
               x["rejoin_sha256"]==receipt_sha and x["original_receipt_matches"] for
               x in upstream["signed_rejoins"]):
        raise ValueError("RUST257_HISTORICAL_REJOIN_MISMATCH")
    path=Path(path)
    with _exclusive(path):
        current=_read(path)
        if current["head_sha256"]!=expected_head or current["generation"]!=expected_generation:
            raise ValueError("RUST257_STALE_STARTING_LEDGER")
        challenges,receipts=_validate(current)
        if d["rejoin_challenge_sha256"] in challenges:raise ValueError("RUST257_CHALLENGE_REPLAY")
        if receipt_sha in receipts:raise ValueError("RUST257_RECEIPT_REPLAY")
        item=_entry(expected_generation+1,expected_head,d["epoch"],d["issuer_id"],
                    d["rejoin_challenge_sha256"],d["original_receipt_sha256"],receipt_sha)
        updated={"schema":SCHEMA,"generation":expected_generation+1,
                 "head_sha256":sha(canonical(item)),
                 "entries":current["entries"]+[item]}
        data=canonical(updated)
        if len(data)>MAX_BYTES:raise ValueError("RUST257_CAPACITY_EXCEEDED")
        fd,temp=tempfile.mkstemp(prefix=".rust257-",suffix=".tmp",dir=path.parent)
        try:
            with os.fdopen(fd,"wb") as stream:
                stream.write(data);stream.flush();os.fsync(stream.fileno())
            if fail_at=="before_replace":raise RuntimeError("RUST257_PRE_REPLACE_CRASH")
            os.replace(temp,path);temp=None
            directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory)
            finally:os.close(directory)
            if fail_at=="after_replace":raise RuntimeError("RUST257_POST_REPLACE_CRASH")
        finally:
            if temp is not None:
                try:os.unlink(temp)
                except FileNotFoundError:pass
        return {"status":"HOLD_RUST257_EXTERNAL_CONSUMPTION_PIN_MISSING",
                "generation":updated["generation"],"head_sha256":updated["head_sha256"],
                "competing_epoch_branches":upstream["competing_epoch_branches"],
                "recovery_authorized":False,"successor_authorized":False}
