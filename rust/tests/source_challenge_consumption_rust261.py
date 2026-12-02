#!/usr/bin/env python3
"""RUST-261 persistent source-acquisition challenge consumption.

Signed source claims must first qualify against original RUST-260 frozen
checkpoint envelopes, witness signatures and separately pinned source
commitments. The append-only local register rejects challenge replay across
sessions, survives process restart, and uses fcntl plus atomic replace.
A local ledger is not an independently anchored history; without a truly
fixed outside head, admin rollback remains undetectable. Always HOLD.
"""
import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from cross_custodian_restoration_rust260 import verify_package
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

SCHEMA="rust261-source-challenge-consumption-v1"
ENTRY_SCHEMA="rust261-source-consumption-entry-v1"
GENESIS="0"*64
MAX_LEDGER_BYTES=1024*1024

def _hex(v,name):
    if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("RUST261_INVALID_"+name)

def entry(sequence,previous_sha256,source_id,target_witness_id,
          challenge_sha256,original_envelope_sha256,
          original_statement_sha256,source_attestation_sha256):
    if type(sequence) is not int or sequence<1:
        raise ValueError("RUST261_INVALID_SEQUENCE")
    if any(not isinstance(x,str) or not x for x in (source_id,target_witness_id)):
        raise ValueError("RUST261_INVALID_IDENTITY")
    for name,v in (("PREDECESSOR",previous_sha256),("CHALLENGE",challenge_sha256),
        ("ORIGINAL_ENVELOPE",original_envelope_sha256),
        ("ORIGINAL_STATEMENT",original_statement_sha256),
        ("SOURCE_ATTESTATION",source_attestation_sha256)):
        _hex(v,name)
    return {"schema":ENTRY_SCHEMA,"sequence":sequence,
            "previous_sha256":previous_sha256,"source_id":source_id,
            "target_witness_id":target_witness_id,
            "challenge_sha256":challenge_sha256,
            "original_envelope_sha256":original_envelope_sha256,
            "original_statement_sha256":original_statement_sha256,
            "source_attestation_sha256":source_attestation_sha256}

def _empty():
    return {"schema":SCHEMA,"generation":0,"head_sha256":GENESIS,"entries":[]}

def _validate(doc):
    if (not isinstance(doc,dict) or set(doc)!=
        {"schema","generation","head_sha256","entries"} or doc["schema"]!=SCHEMA or
        type(doc["generation"]) is not int or doc["generation"]<0 or
        not isinstance(doc["entries"],list) or len(doc["entries"])!=doc["generation"]):
        raise ValueError("RUST261_INVALID_LEDGER")
    _hex(doc["head_sha256"],"HEAD")
    head=GENESIS;challenges=set();attestations=set()
    for n,item in enumerate(doc["entries"],1):
        if not isinstance(item,dict) or set(item)!={
            "schema","sequence","previous_sha256","source_id","target_witness_id",
            "challenge_sha256","original_envelope_sha256","original_statement_sha256",
            "source_attestation_sha256"}:
            raise ValueError("RUST261_INVALID_ENTRY")
        canonical_entry=entry(n,item["previous_sha256"],item["source_id"],
            item["target_witness_id"],item["challenge_sha256"],
            item["original_envelope_sha256"],item["original_statement_sha256"],
            item["source_attestation_sha256"])
        if item!=canonical_entry or item["previous_sha256"]!=head:
            raise ValueError("RUST261_ANCESTRY_CONFLICT")
        if item["challenge_sha256"] in challenges:
            raise ValueError("RUST261_SOURCE_CHALLENGE_REPLAY")
        if item["source_attestation_sha256"] in attestations:
            raise ValueError("RUST261_SOURCE_ATTESTATION_REPLAY")
        challenges.add(item["challenge_sha256"])
        attestations.add(item["source_attestation_sha256"])
        head=sha(canonical(item))
    if head!=doc["head_sha256"]:
        raise ValueError("RUST261_HEAD_CONFLICT")
    return challenges,attestations

@contextmanager
def _lock(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.with_name(path.name+".lock").open("a+b") as stream:
        fcntl.flock(stream.fileno(),fcntl.LOCK_EX)
        try:yield
        finally:fcntl.flock(stream.fileno(),fcntl.LOCK_UN)

def _read(path):
    if not path.exists():return _empty()
    with path.open("rb") as stream:raw=stream.read(MAX_LEDGER_BYTES+1)
    if len(raw)>MAX_LEDGER_BYTES:raise ValueError("RUST261_CAPACITY_EXCEEDED")
    try:doc=json.loads(raw)
    except (ValueError,UnicodeDecodeError):
        raise ValueError("RUST261_CORRUPT_LEDGER") from None
    if canonical(doc)!=raw:
        raise ValueError("RUST261_NONCANONICAL_LEDGER")
    _validate(doc)
    return doc

def inspect(path,frozen_outside_head=None,frozen_outside_generation=None):
    with _lock(Path(path)):
        doc=_read(Path(path))
    if frozen_outside_head is not None:
        _hex(frozen_outside_head,"FROZEN_OUTSIDE_HEAD")
        if doc["head_sha256"]!=frozen_outside_head:
            raise ValueError("RUST261_EXTERNAL_HIGHWATER_CONFLICT")
    if frozen_outside_generation is not None:
        if (type(frozen_outside_generation) is not int or
            frozen_outside_generation!=doc["generation"]):
            raise ValueError("RUST261_EXTERNAL_GENERATION_CONFLICT")
    return {**doc,"status":"HOLD_RUST261_INDEPENDENT_LEDGER_CUSTODY_UNPROVEN",
            "source_independence_verified":False,
            "recovery_authorized":False,"successor_authorized":False}

def consume(path,raw,target_witness_id,frozen_envelope_pins,
            frozen_statement_pins,witness_roots,signed_source,
            source_roots,frozen_source_pins,expected_head,expected_generation,
            previous_source_sha256=GENESIS,fail_at=None):
    _hex(expected_head,"EXPECTED_HEAD")
    if (type(expected_generation) is not int or expected_generation<0 or
        fail_at not in (None,"before_replace","after_replace")):
        raise ValueError("RUST261_INVALID_TRANSACTION")
    proof=verify_package(raw,target_witness_id,frozen_envelope_pins,
        frozen_statement_pins,witness_roots,signed_source,source_roots,
        frozen_source_pins,previous_source_sha256)
    path=Path(path)
    with _lock(path):
        doc=_read(path)
        if doc["head_sha256"]!=expected_head or doc["generation"]!=expected_generation:
            raise ValueError("RUST261_STALE_STARTING_INVENTORY")
        challenges,attestations=_validate(doc)
        if proof["acquisition_challenge_sha256"] in challenges:
            raise ValueError("RUST261_SOURCE_CHALLENGE_REPLAY")
        if proof["source_attestation_sha256"] in attestations:
            raise ValueError("RUST261_SOURCE_ATTESTATION_REPLAY")
        record=entry(expected_generation+1,expected_head,proof["source_id"],
                     target_witness_id,proof["acquisition_challenge_sha256"],
                     proof["original_envelope_sha256"],
                     proof["original_statement_sha256"],
                     proof["source_attestation_sha256"])
        new={"schema":SCHEMA,"generation":expected_generation+1,
             "head_sha256":sha(canonical(record)),
             "entries":doc["entries"]+[record]}
        data=canonical(new)
        if len(data)>MAX_LEDGER_BYTES:raise ValueError("RUST261_CAPACITY_EXCEEDED")
        fd,temp=tempfile.mkstemp(dir=path.parent,prefix=".rust261-",suffix=".tmp")
        try:
            with os.fdopen(fd,"wb") as stream:
                stream.write(data);stream.flush();os.fsync(stream.fileno())
            if fail_at=="before_replace":
                raise RuntimeError("RUST261_PRE_REPLACE_INTERRUPTION")
            os.replace(temp,path);temp=None
            fd_dir=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd_dir)
            finally:os.close(fd_dir)
            if fail_at=="after_replace":
                raise RuntimeError("RUST261_POST_REPLACE_INTERRUPTION")
        finally:
            if temp is not None:
                try:os.unlink(temp)
                except FileNotFoundError:pass
        if path.read_bytes()!=data:
            raise ValueError("RUST261_EXACT_READBACK_CONFLICT")
        return {"status":"HOLD_RUST261_EXTERNAL_CONSUMPTION_ANCHOR_MISSING",
                "generation":new["generation"],"head_sha256":new["head_sha256"],
                "source_id":proof["source_id"],"target_witness_id":target_witness_id,
                "source_independence_verified":False,
                "recovery_authorized":False,"successor_authorized":False}
