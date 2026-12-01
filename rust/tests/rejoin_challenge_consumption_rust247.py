#!/usr/bin/env python3
"""RUST-247: persistent cross-session rejoin challenge consumption.

The receipt's signed original checkpoint is immutable. Local atomic
persistence is not external custody, and crash after replace may report
an ambiguous result. A persisted register plus frozen externally retained
head supports detection only when that outside highwater stays unchanged.
All outcomes HOLD: no admission, recovery, or activation.
"""
import contextlib
import fcntl
import json
import os
import tempfile
from pathlib import Path
from historical_custodian_rejoin_rust246 import qualify as qualify_rejoin
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

GENESIS="0"*64
SCHEMA="rust247-consumed-rejoin-v1"
LIMIT=1024*1024

def _hash(v,name):
    if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("RUST247_INVALID_"+name)

def entry(sequence,previous_sha256,challenge_sha256,custodian_id,
          signed_rejoin_sha256,original_checkpoint_sha256):
    if type(sequence) is not int or sequence<1:
        raise ValueError("RUST247_INVALID_SEQUENCE")
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST247_INVALID_CUSTODIAN")
    for name,value in (("PARENT",previous_sha256),("CHALLENGE",challenge_sha256),
                       ("SIGNED_REJOIN",signed_rejoin_sha256),
                       ("ORIGINAL",original_checkpoint_sha256)):
        _hash(value,name)
    return {"schema":"rust247-consumption-entry-v1","sequence":sequence,
            "previous_sha256":previous_sha256,"challenge_sha256":challenge_sha256,
            "custodian_id":custodian_id,"signed_rejoin_sha256":signed_rejoin_sha256,
            "original_checkpoint_sha256":original_checkpoint_sha256}

def _empty():
    return {"schema":SCHEMA,"generation":0,"head_sha256":GENESIS,"entries":[]}

def _replay(doc):
    if (not isinstance(doc,dict) or set(doc)!={"schema","generation","head_sha256","entries"} or
        doc["schema"]!=SCHEMA or type(doc["generation"]) is not int or
        doc["generation"]<0 or not isinstance(doc["entries"],list) or
        len(doc["entries"])!=doc["generation"]):
        raise ValueError("RUST247_INVALID_REGISTER")
    _hash(doc["head_sha256"],"HEAD")
    previous=GENESIS;challenges=set();receipts=set()
    for i,item in enumerate(doc["entries"],1):
        if not isinstance(item,dict) or set(item)!={
            "schema","sequence","previous_sha256","challenge_sha256","custodian_id",
            "signed_rejoin_sha256","original_checkpoint_sha256"}:
            raise ValueError("RUST247_INVALID_ENTRY")
        expected=entry(i,item["previous_sha256"],item["challenge_sha256"],
                       item["custodian_id"],item["signed_rejoin_sha256"],
                       item["original_checkpoint_sha256"])
        if item!=expected or item["previous_sha256"]!=previous:
            raise ValueError("RUST247_ANCESTRY_CONFLICT")
        if item["challenge_sha256"] in challenges:
            raise ValueError("RUST247_CHALLENGE_REPLAY")
        if item["signed_rejoin_sha256"] in receipts:
            raise ValueError("RUST247_RECEIPT_REPLAY")
        challenges.add(item["challenge_sha256"]);receipts.add(item["signed_rejoin_sha256"])
        previous=sha(canonical(item))
    if previous!=doc["head_sha256"]:
        raise ValueError("RUST247_HEAD_CONFLICT")
    return challenges,receipts

@contextlib.contextmanager
def _lock(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.with_name(path.name+".lock").open("a+b") as stream:
        fcntl.flock(stream.fileno(),fcntl.LOCK_EX)
        try:yield
        finally:fcntl.flock(stream.fileno(),fcntl.LOCK_UN)

def _read(path):
    if not path.exists():return _empty()
    with path.open("rb") as stream:raw=stream.read(LIMIT+1)
    if len(raw)>LIMIT:raise ValueError("RUST247_CAPACITY_EXCEEDED")
    try:doc=json.loads(raw)
    except (ValueError,UnicodeDecodeError):
        raise ValueError("RUST247_CORRUPT_REGISTER") from None
    _replay(doc)
    return doc

def inspect(path,frozen_head=None,frozen_generation=None):
    with _lock(Path(path)):doc=_read(Path(path))
    if frozen_head is not None:
        _hash(frozen_head,"OUTSIDE_HEAD")
        if doc["head_sha256"]!=frozen_head:
            raise ValueError("RUST247_EXTERNAL_ROLLBACK_CONFLICT")
    if frozen_generation is not None:
        if type(frozen_generation) is not int or doc["generation"]!=frozen_generation:
            raise ValueError("RUST247_EXTERNAL_GENERATION_CONFLICT")
    return {"status":"HOLD_RUST247_EXTERNAL_CUSTODY_UNPROVEN",**doc,
            "recovery_authorized":False,"rejoin_authorized":False}

def consume(path,rust246_args,expected_head,expected_generation,fail_at=None):
    """Authenticates rejoin before local compare-and-swap consumption."""
    _hash(expected_head,"EXPECTED_HEAD")
    if (type(expected_generation) is not int or expected_generation<0 or
        fail_at not in (None,"before_replace","after_replace")):
        raise ValueError("RUST247_INVALID_TRANSACTION")
    if not isinstance(rust246_args,dict):raise ValueError("RUST247_INVALID_REJOIN_ARGS")
    result=qualify_rejoin(**rust246_args)
    if result["status"]!="HOLD_RUST246_INDEPENDENT_REJOIN_CUSTODY_UNPROVEN":
        return {"status":"HOLD_RUST247_REJOIN_NOT_QUALIFIED",
                "upstream_status":result["status"],"recovery_authorized":False}
    receipts=rust246_args["signed_rejoins"]
    if len(receipts)!=1:raise ValueError("RUST247_REQUIRE_SINGLE_RETURN")
    signed=receipts[0]
    doc=signed["statement"]
    signed_hash=sha(canonical(signed))
    challenge=doc["challenge_sha256"]
    with _lock(Path(path)):
        current=_read(Path(path))
        if current["generation"]!=expected_generation or current["head_sha256"]!=expected_head:
            raise ValueError("RUST247_STALE_STARTING_REGISTER")
        challenges,received=_replay(current)
        if challenge in challenges:raise ValueError("RUST247_CHALLENGE_REPLAY")
        if signed_hash in received:raise ValueError("RUST247_RECEIPT_REPLAY")
        item=entry(expected_generation+1,expected_head,challenge,
                   doc["custodian_id"],signed_hash,doc["original_checkpoint_sha256"])
        updated={"schema":SCHEMA,"generation":expected_generation+1,
                 "head_sha256":sha(canonical(item)),
                 "entries":current["entries"]+[item]}
        _replay(updated)
        data=canonical(updated)
        if len(data)>LIMIT:raise ValueError("RUST247_CAPACITY_EXCEEDED")
        tmp=None
        try:
            fd,tmp=tempfile.mkstemp(dir=Path(path).parent,prefix=".rust247-",suffix=".tmp")
            with os.fdopen(fd,"wb") as stream:
                stream.write(data);stream.flush();os.fsync(stream.fileno())
            if fail_at=="before_replace":raise RuntimeError("RUST247_PRE_REPLACE_CRASH")
            os.replace(tmp,path);tmp=None
            directory=os.open(Path(path).parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory)
            finally:os.close(directory)
            if fail_at=="after_replace":raise RuntimeError("RUST247_POST_REPLACE_CRASH")
        finally:
            if tmp is not None:
                try:os.unlink(tmp)
                except FileNotFoundError:pass
        return {"status":"HOLD_RUST247_EXTERNAL_CONSUMPTION_ANCHOR_MISSING",
                "generation":updated["generation"],"head_sha256":updated["head_sha256"],
                "recovery_authorized":False,"rejoin_authorized":False}
