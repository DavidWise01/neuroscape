#!/usr/bin/env python3
"""RUST-281: persistent restoration-source challenge consumption.

Every entry binds original historical witness identity, frozen original
envelope hash, source identity and RUST-280 signed provenance. One-use
challenges survive restart and concurrent writers. Fail closed on stale
head, corrupted ancestry and crash ambiguity. Not external custody.
"""
import json
import os
import tempfile
from pathlib import Path
from source_challenge_consumption_rust261 import _lock
from frozen_highwater_consumption_restoration_rust280 import qualify as qualify280
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

GENESIS="0"*64
SCHEMA="rust281-restoration-source-consumption-v1"
ENTRY="rust281-restoration-consumption-entry-v1"
LIMIT=1024*1024

def hex64(v,name):
    if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("RUST281_INVALID_"+name)

def record(sequence,previous_sha256,historical_witness_id,source_id,
           original_envelope_sha256,original_statement_sha256,
           source_claim_sha256,challenge_sha256):
    if type(sequence) is not int or sequence<1:
        raise ValueError("RUST281_INVALID_SEQUENCE")
    for v in (historical_witness_id,source_id):
        if not isinstance(v,str) or not v:
            raise ValueError("RUST281_INVALID_IDENTITY")
    if historical_witness_id==source_id:
        raise ValueError("RUST281_SELF_RESTORATION_SOURCE")
    for n,v in (("PREDECESSOR",previous_sha256),("ORIGINAL_ENVELOPE",original_envelope_sha256),
                ("ORIGINAL_STATEMENT",original_statement_sha256),
                ("SOURCE_CLAIM",source_claim_sha256),("CHALLENGE",challenge_sha256)):
        hex64(v,n)
    return {"schema":ENTRY,"sequence":sequence,"previous_sha256":previous_sha256,
            "historical_witness_id":historical_witness_id,"source_id":source_id,
            "original_envelope_sha256":original_envelope_sha256,
            "original_statement_sha256":original_statement_sha256,
            "source_claim_sha256":source_claim_sha256,"challenge_sha256":challenge_sha256}

def blank():
    return {"schema":SCHEMA,"generation":0,"head_sha256":GENESIS,"entries":[]}

def validate(d):
    if (not isinstance(d,dict) or set(d)!={"schema","generation","head_sha256","entries"}
        or d["schema"]!=SCHEMA or type(d["generation"]) is not int
        or d["generation"]<0 or not isinstance(d["entries"],list)
        or len(d["entries"])!=d["generation"]):
        raise ValueError("RUST281_INVALID_LEDGER")
    hex64(d["head_sha256"],"HEAD")
    previous=GENESIS;used=set();sources=set()
    for i,item in enumerate(d["entries"],1):
        if not isinstance(item,dict) or set(item)!={
            "schema","sequence","previous_sha256","historical_witness_id",
            "source_id","original_envelope_sha256","original_statement_sha256",
            "source_claim_sha256","challenge_sha256"}:
            raise ValueError("RUST281_INVALID_ENTRY")
        exact=record(i,item["previous_sha256"],item["historical_witness_id"],
                     item["source_id"],item["original_envelope_sha256"],
                     item["original_statement_sha256"],item["source_claim_sha256"],
                     item["challenge_sha256"])
        if exact!=item or item["previous_sha256"]!=previous:
            raise ValueError("RUST281_ANCESTRY_CONFLICT")
        if item["challenge_sha256"] in used:
            raise ValueError("RUST281_CHALLENGE_REPLAY")
        if item["source_claim_sha256"] in sources:
            raise ValueError("RUST281_SOURCE_CLAIM_REPLAY")
        used.add(item["challenge_sha256"])
        sources.add(item["source_claim_sha256"])
        previous=sha(canonical(item))
    if d["head_sha256"]!=previous:
        raise ValueError("RUST281_HEAD_CONFLICT")
    return used,sources

def _read(path):
    if not path.exists():return blank()
    with path.open("rb") as stream:raw=stream.read(LIMIT+1)
    if len(raw)>LIMIT:raise ValueError("RUST281_CAPACITY_EXCEEDED")
    try:d=json.loads(raw)
    except (ValueError,UnicodeDecodeError):
        raise ValueError("RUST281_CORRUPT_LEDGER") from None
    if canonical(d)!=raw:raise ValueError("RUST281_NONCANONICAL_LEDGER")
    validate(d)
    return d

def inspect(path,external_head=None,external_generation=None):
    with _lock(Path(path)):d=_read(Path(path))
    if external_head is not None:
        hex64(external_head,"EXTERNAL_HEAD")
        if d["head_sha256"]!=external_head:
            raise ValueError("RUST281_EXTERNAL_HIGHWATER_CONFLICT")
    if external_generation is not None:
        if type(external_generation) is not int or d["generation"]!=external_generation:
            raise ValueError("RUST281_EXTERNAL_GENERATION_CONFLICT")
    return {**d,"status":"HOLD_RUST281_UNANCHORED_LOCAL_HISTORY",
            "independent_custody_verified":False,"recovery_authorized":False,
            "successor_authorized":False}

def consume(path,verification_args,expected_head,expected_generation,fail_at=None):
    hex64(expected_head,"STARTING_HEAD")
    if (not isinstance(verification_args,dict) or
        type(expected_generation) is not int or expected_generation<0 or
        fail_at not in (None,"before_replace","after_replace")):
        raise ValueError("RUST281_INVALID_TRANSACTION")
    result=qualify280(**verification_args)
    path=Path(path)
    with _lock(path):
        d=_read(path)
        if d["head_sha256"]!=expected_head or d["generation"]!=expected_generation:
            raise ValueError("RUST281_STALE_STARTING_INVENTORY")
        used,sources=validate(d)
        challenge=result["acquisition_challenge_sha256"]
        pin=result["source_claim_sha256"]
        if challenge in used:raise ValueError("RUST281_CHALLENGE_REPLAY")
        if pin in sources:raise ValueError("RUST281_SOURCE_CLAIM_REPLAY")
        item=record(expected_generation+1,expected_head,
                    result["historical_witness_id"],result["source_id"],
                    result["original_envelope_sha256"],
                    result["original_statement_sha256"],pin,challenge)
        next_doc={"schema":SCHEMA,"generation":expected_generation+1,
                  "head_sha256":sha(canonical(item)),"entries":d["entries"]+[item]}
        raw=canonical(next_doc)
        if len(raw)>LIMIT:raise ValueError("RUST281_CAPACITY_EXCEEDED")
        fd,temp=tempfile.mkstemp(prefix=".rust281-",suffix=".tmp",dir=path.parent)
        try:
            with os.fdopen(fd,"wb") as stream:
                stream.write(raw);stream.flush();os.fsync(stream.fileno())
            if fail_at=="before_replace":
                raise RuntimeError("RUST281_PRE_REPLACE_CRASH")
            os.replace(temp,path);temp=None
            fd_dir=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd_dir)
            finally:os.close(fd_dir)
            if fail_at=="after_replace":
                raise RuntimeError("RUST281_POST_REPLACE_CRASH")
        finally:
            if temp is not None:
                try:os.unlink(temp)
                except FileNotFoundError:pass
        if path.read_bytes()!=raw:raise ValueError("RUST281_READBACK_CONFLICT")
        return {"status":"HOLD_RUST281_EXTERNAL_CONSUMPTION_PIN_MISSING",
                "generation":next_doc["generation"],
                "head_sha256":next_doc["head_sha256"],
                "historical_witness_id":result["historical_witness_id"],
                "source_id":result["source_id"],
                "recovery_authorized":False,
                "independent_custody_verified":False,
                "successor_authorized":False}
