#!/usr/bin/env python3
"""RUST-243 — atomic local revocation register and bounded successor admission.

Local fsync + atomic replacement + flock provides a single-host storage
boundary, NOT a distributed transaction or externally controlled highwater.
Every state transition requires an externally retained previous head and
generation. Successor admission is observation-only and always HOLD.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import tempfile
from pathlib import Path

SCHEMA="rust243-revocation-register-v1"
GENESIS="0"*64
MAX_BYTES=2*1024*1024

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def _hash(value,label):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST243_INVALID_"+label)

def record(sequence,previous_head_sha256,key_sha256,effective_sequence,
           challenge_sha256):
    if type(sequence) is not int or sequence<1:
        raise ValueError("RUST243_INVALID_RECORD_SEQUENCE")
    if type(effective_sequence) is not int or effective_sequence<1:
        raise ValueError("RUST243_INVALID_EFFECTIVE_SEQUENCE")
    for tag,value in (("PARENT",previous_head_sha256),("KEY",key_sha256),
                      ("CHALLENGE",challenge_sha256)):
        _hash(value,tag)
    return {"schema":"rust243-revocation-entry-v1","sequence":sequence,
            "previous_head_sha256":previous_head_sha256,"key_sha256":key_sha256,
            "effective_sequence":effective_sequence,
            "challenge_sha256":challenge_sha256}

def replay(document):
    if (not isinstance(document,dict) or
        set(document)!={"schema","generation","head_sha256","entries"} or
        document["schema"]!=SCHEMA or
        type(document["generation"]) is not int or
        document["generation"]<0 or
        not isinstance(document["entries"],list) or
        len(document["entries"])!=document["generation"]):
        raise ValueError("RUST243_INVALID_REGISTER")
    _hash(document["head_sha256"],"HEAD")
    previous=GENESIS;keys=set();challenges=set();cutoffs={}
    for i,entry in enumerate(document["entries"],1):
        if not isinstance(entry,dict) or set(entry)!={
            "schema","sequence","previous_head_sha256","key_sha256",
            "effective_sequence","challenge_sha256"}:
            raise ValueError("RUST243_INVALID_ENTRY")
        expected=record(i,entry["previous_head_sha256"],entry["key_sha256"],
                        entry["effective_sequence"],entry["challenge_sha256"])
        if entry!=expected or entry["previous_head_sha256"]!=previous:
            raise ValueError("RUST243_REVOCATION_ANCESTRY_CONFLICT")
        if entry["key_sha256"] in keys:
            raise ValueError("RUST243_DUPLICATE_REVOKED_KEY")
        if entry["challenge_sha256"] in challenges:
            raise ValueError("RUST243_REPLAYED_CHALLENGE")
        keys.add(entry["key_sha256"]);challenges.add(entry["challenge_sha256"])
        cutoffs[entry["key_sha256"]]=entry["effective_sequence"]
        previous=digest(entry)
    if previous!=document["head_sha256"]:
        raise ValueError("RUST243_HEAD_CONFLICT")
    return cutoffs

@contextlib.contextmanager
def locked(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.with_name(path.name+".lock").open("a+b") as stream:
        fcntl.flock(stream.fileno(),fcntl.LOCK_EX)
        try:yield
        finally:fcntl.flock(stream.fileno(),fcntl.LOCK_UN)

def _read(path):
    if not path.exists():
        return {"schema":SCHEMA,"generation":0,"head_sha256":GENESIS,"entries":[]}
    with path.open("rb") as stream:
        contents=stream.read(MAX_BYTES+1)
    if len(contents)>MAX_BYTES:
        raise ValueError("RUST243_REGISTER_TOO_LARGE")
    try:document=json.loads(contents)
    except (ValueError,UnicodeDecodeError):
        raise ValueError("RUST243_REGISTER_CORRUPTED") from None
    replay(document)
    return document

def inspect(path,frozen_head=None,frozen_generation=None):
    with locked(Path(path)):
        document=_read(Path(path))
    if frozen_head is not None:
        _hash(frozen_head,"FROZEN_HEAD")
        if frozen_head!=document["head_sha256"]:
            raise ValueError("RUST243_EXTERNAL_HIGHWATER_CONFLICT")
    if frozen_generation is not None:
        if type(frozen_generation) is not int or frozen_generation!=document["generation"]:
            raise ValueError("RUST243_EXTERNAL_GENERATION_CONFLICT")
    return {"status":"HOLD_RUST243_INDEPENDENT_CUSTODY_UNPROVEN",**document,
            "revocation_cutoffs":replay(document),
            "recovery_authorized":False,"successor_authorized":False}

def append(path,entry,expected_head,expected_generation,fail_at=None):
    """One local transaction: compare then fsync and atomically replace."""
    path=Path(path)
    _hash(expected_head,"EXPECTED_HEAD")
    if type(expected_generation) is not int or expected_generation<0:
        raise ValueError("RUST243_INVALID_EXPECTED_GENERATION")
    if fail_at not in (None,"before_replace","after_replace"):
        raise ValueError("RUST243_INVALID_FAILURE_POINT")
    with locked(path):
        old=_read(path)
        if old["head_sha256"]!=expected_head or old["generation"]!=expected_generation:
            raise ValueError("RUST243_STALE_STARTING_REGISTER")
        if not isinstance(entry,dict):
            raise ValueError("RUST243_INVALID_ENTRY")
        expected=record(old["generation"]+1,expected_head,
                        entry["key_sha256"],entry["effective_sequence"],
                        entry["challenge_sha256"])
        if entry!=expected:
            raise ValueError("RUST243_INVALID_NEW_ENTRY")
        newer={"schema":SCHEMA,"generation":old["generation"]+1,
               "head_sha256":digest(entry),"entries":old["entries"]+[entry]}
        replay(newer)
        data=canonical(newer)
        if len(data)>MAX_BYTES:
            raise ValueError("RUST243_REGISTER_TOO_LARGE")
        temporary=None
        try:
            fd,temporary=tempfile.mkstemp(dir=path.parent,prefix=".rust243-",suffix=".tmp")
            with os.fdopen(fd,"wb") as stream:
                stream.write(data);stream.flush();os.fsync(stream.fileno())
            if fail_at=="before_replace":
                raise RuntimeError("RUST243_INJECTED_PRE_REPLACE")
            os.replace(temporary,path);temporary=None
            directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory)
            finally:os.close(directory)
            if fail_at=="after_replace":
                raise RuntimeError("RUST243_INJECTED_POST_REPLACE")
        finally:
            if temporary is not None:
                try:os.unlink(temporary)
                except FileNotFoundError:pass
        return {"status":"HOLD_RUST243_EXTERNAL_ANCHOR_REQUIRED",
                "generation":newer["generation"],"head_sha256":newer["head_sha256"],
                "recovery_authorized":False,"successor_authorized":False}

def qualify_successor(path,frozen_head,frozen_generation,successor_key_pin,
                      successor_sequence,prior_identity_head):
    """Never admit; explicitly report a temporal ban or custody HOLD."""
    state=inspect(path,frozen_head,frozen_generation)
    _hash(successor_key_pin,"SUCCESSOR_KEY")
    _hash(prior_identity_head,"IDENTITY_ANCESTOR")
    if type(successor_sequence) is not int or successor_sequence<1:
        raise ValueError("RUST243_INVALID_SUCCESSOR_SEQUENCE")
    cutoff=state["revocation_cutoffs"].get(successor_key_pin)
    return {"status":("HOLD_RUST243_REVOKED_SUCCESSOR_REJECTED"
                      if cutoff is not None and successor_sequence>=cutoff
                      else "HOLD_RUST243_INDEPENDENT_SUCCESSOR_ADMISSION_UNPROVEN"),
            "revocation_cutoff":cutoff,
            "original_identity_head":prior_identity_head,
            "successor_authorized":False,"recovery_authorized":False,
            "active_successors":[]}
