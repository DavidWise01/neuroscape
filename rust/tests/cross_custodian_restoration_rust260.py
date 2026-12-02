#!/usr/bin/env python3
"""RUST-260 — frozen checkpoint restoration and claimed cross-custodian source.

Restoration requires exact original checkpoint-envelope bytes, an immutable
statement pin, the historical witness's signature, and a separately signed
source-acquisition claim. Source signature and a distinct signing key are
NOT proof of independently controlled physical custody. A local atomic write
does not produce external finality. Every outcome remains HOLD.
"""
import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from external_receipt_acquisition_rust238 import sha,MAX_BYTES
from pinned_endpoint_identity_rust239 import canonical
from external_minority_checkpoint_rust258 import checkpoint
from external_checkpoint_survival_rust259 import inspect_archive
from key_rotation_rust182 import _verify

SIGNED={"statement","public_key_pem","signature_b64"}
SOURCE_FIELDS={"schema","source_id","target_witness_id","original_envelope_sha256",
               "original_statement_sha256","acquisition_challenge_sha256",
               "source_channel_sha256","previous_source_sha256"}
GENESIS="0"*64

def _hex(value,name):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST260_INVALID_"+name)

def source_claim(source_id,target_witness_id,original_envelope_sha256,
                 original_statement_sha256,acquisition_challenge_sha256,
                 source_channel_sha256,previous_source_sha256):
    if (not isinstance(source_id,str) or not source_id or
        not isinstance(target_witness_id,str) or not target_witness_id):
        raise ValueError("RUST260_INVALID_IDENTITY")
    if source_id==target_witness_id:raise ValueError("RUST260_SELF_SOURCE")
    for label,value in (("ENVELOPE",original_envelope_sha256),
                        ("STATEMENT",original_statement_sha256),
                        ("CHALLENGE",acquisition_challenge_sha256),
                        ("CHANNEL",source_channel_sha256),
                        ("PARENT",previous_source_sha256)):
        _hex(value,label)
    return {"schema":"rust260-cross-custodian-source-v1","source_id":source_id,
            "target_witness_id":target_witness_id,
            "original_envelope_sha256":original_envelope_sha256,
            "original_statement_sha256":original_statement_sha256,
            "acquisition_challenge_sha256":acquisition_challenge_sha256,
            "source_channel_sha256":source_channel_sha256,
            "previous_source_sha256":previous_source_sha256}

def verify_package(raw,target_witness_id,frozen_envelope_pins,
                   frozen_statement_pins,witness_roots,signed_source,
                   source_roots,frozen_source_pins,
                   previous_source_sha256=GENESIS,consumed_challenges=()):
    if (not isinstance(frozen_envelope_pins,dict) or
        not isinstance(frozen_statement_pins,dict) or
        not isinstance(witness_roots,dict) or
        not isinstance(source_roots,dict) or
        not isinstance(frozen_source_pins,dict) or
        not isinstance(consumed_challenges,(list,tuple,set))):
        raise ValueError("RUST260_INVALID_INPUT")
    if not (set(frozen_envelope_pins)==set(frozen_statement_pins)==set(witness_roots)):
        raise ValueError("RUST260_INCOMPLETE_ORIGINAL_REGISTRY")
    if target_witness_id not in witness_roots:
        raise ValueError("RUST260_UNKNOWN_TARGET")
    _hex(previous_source_sha256,"SOURCE_PARENT")
    original_pin=frozen_envelope_pins[target_witness_id]
    statement_pin=frozen_statement_pins[target_witness_id]
    for v,name in ((original_pin,"FROZEN_ENVELOPE"),
                   (statement_pin,"FROZEN_STATEMENT"),
                   (witness_roots[target_witness_id],"WITNESS_ROOT")):_hex(v,name)
    if not isinstance(raw,bytes) or len(raw)>MAX_BYTES or not raw:
        raise ValueError("RUST260_INVALID_BYTES")
    if sha(raw)!=original_pin:raise ValueError("RUST260_ORIGINAL_ENVELOPE_CONFLICT")
    try:original=json.loads(raw)
    except (ValueError,UnicodeDecodeError):
        raise ValueError("RUST260_INVALID_JSON") from None
    if not isinstance(original,dict) or set(original)!=SIGNED or canonical(original)!=raw:
        raise ValueError("RUST260_NONCANONICAL_ORIGINAL")
    d=original["statement"]
    if not isinstance(d,dict) or set(d)!={
        "schema","witness_id","generation","ledger_head_sha256",
        "last_challenge_sha256","minority_branches_sha256",
        "original_epoch_history_sha256","previous_external_checkpoint_sha256",
        "checkpoint_challenge_sha256"}:
        raise ValueError("RUST260_INVALID_ORIGINAL_STATEMENT")
    exact=checkpoint(d["witness_id"],d["generation"],d["ledger_head_sha256"],
                     d["last_challenge_sha256"],d["minority_branches_sha256"],
                     d["original_epoch_history_sha256"],
                     d["previous_external_checkpoint_sha256"],
                     d["checkpoint_challenge_sha256"])
    if exact!=d or d["witness_id"]!=target_witness_id:
        raise ValueError("RUST260_ORIGINAL_WITNESS_CONFLICT")
    if sha(canonical(d))!=statement_pin:
        raise ValueError("RUST260_ORIGINAL_STATEMENT_CONFLICT")
    if not isinstance(original["public_key_pem"],str):
        raise ValueError("RUST260_INVALID_ORIGINAL_KEY")
    _verify(canonical(d),original["signature_b64"],
            original["public_key_pem"].encode("ascii"),witness_roots[target_witness_id])
    if not isinstance(signed_source,dict) or set(signed_source)!=SIGNED:
        raise ValueError("RUST260_INVALID_SIGNED_SOURCE")
    claim=signed_source["statement"]
    if not isinstance(claim,dict) or set(claim)!=SOURCE_FIELDS:
        raise ValueError("RUST260_INVALID_SOURCE_CLAIM")
    rebuild=source_claim(claim["source_id"],claim["target_witness_id"],
             claim["original_envelope_sha256"],claim["original_statement_sha256"],
             claim["acquisition_challenge_sha256"],claim["source_channel_sha256"],
             claim["previous_source_sha256"])
    if claim!=rebuild:raise ValueError("RUST260_NONCANONICAL_SOURCE")
    source=claim["source_id"]
    if source not in source_roots or source not in frozen_source_pins:
        raise ValueError("RUST260_UNKNOWN_OR_UNPINNED_SOURCE")
    root=source_roots[source];_hex(root,"SOURCE_ROOT")
    if root==witness_roots[target_witness_id]:
        raise ValueError("RUST260_SHARED_SIGNING_ROOT")
    for challenge in consumed_challenges:_hex(challenge,"CONSUMED_CHALLENGE")
    if claim["acquisition_challenge_sha256"] in consumed_challenges:
        raise ValueError("RUST260_REPLAYED_SOURCE_CHALLENGE")
    if not isinstance(signed_source["public_key_pem"],str):
        raise ValueError("RUST260_INVALID_SOURCE_KEY")
    _verify(canonical(claim),signed_source["signature_b64"],
            signed_source["public_key_pem"].encode("ascii"),root)
    if (claim["target_witness_id"]!=target_witness_id or
        claim["original_envelope_sha256"]!=original_pin or
        claim["original_statement_sha256"]!=statement_pin):
        raise ValueError("RUST260_SOURCE_ORIGINAL_IDENTITY_CONFLICT")
    if claim["previous_source_sha256"]!=previous_source_sha256:
        raise ValueError("RUST260_SOURCE_ANCESTRY_CONFLICT")
    if frozen_source_pins[source]!=sha(canonical(claim)):
        raise ValueError("RUST260_FROZEN_SOURCE_REPIN")
    return {"source_id":source,"target_witness_id":target_witness_id,
            "original_envelope_sha256":original_pin,
            "original_statement_sha256":statement_pin,
            "source_attestation_sha256":sha(canonical(claim)),
            "acquisition_challenge_sha256":claim["acquisition_challenge_sha256"]}

@contextmanager
def _lock(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.with_name(path.name+".lock").open("a+b") as stream:
        fcntl.flock(stream.fileno(),fcntl.LOCK_EX)
        try:yield
        finally:fcntl.flock(stream.fileno(),fcntl.LOCK_UN)

def restore(archive,raw,target_witness_id,frozen_envelope_pins,
            frozen_statement_pins,witness_roots,signed_source,source_roots,
            frozen_source_pins,previous_source_sha256=GENESIS,
            consumed_challenges=(),fail_at=None):
    if fail_at not in (None,"before_replace","after_replace"):
        raise ValueError("RUST260_INVALID_FAILURE_POINT")
    proof=verify_package(raw,target_witness_id,frozen_envelope_pins,
        frozen_statement_pins,witness_roots,signed_source,source_roots,
        frozen_source_pins,previous_source_sha256,consumed_challenges)
    path=Path(archive)/(proof["original_envelope_sha256"]+".json")
    with _lock(path):
        if path.exists():
            try:existing=path.read_bytes()
            except OSError:raise ValueError("RUST260_EXISTING_ARCHIVE_UNREADABLE") from None
            if existing!=raw:raise ValueError("RUST260_EXISTING_EVIDENCE_CONFLICT")
            return {"status":"HOLD_RUST260_ORIGINAL_ALREADY_PRESENT","restored":False,
                    "recovery_authorized":False,"source_independence_verified":False,**proof}
        fd,tmp=tempfile.mkstemp(dir=path.parent,prefix=".rust260-",suffix=".tmp")
        try:
            with os.fdopen(fd,"wb") as stream:
                stream.write(raw);stream.flush();os.fsync(stream.fileno())
            if fail_at=="before_replace":raise RuntimeError("RUST260_PRE_REPLACE_CRASH")
            os.replace(tmp,path);tmp=None
            dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(dfd)
            finally:os.close(dfd)
            if fail_at=="after_replace":raise RuntimeError("RUST260_POST_REPLACE_CRASH")
        finally:
            if tmp is not None:
                try:os.unlink(tmp)
                except FileNotFoundError:pass
        if path.read_bytes()!=raw:raise ValueError("RUST260_LOCAL_READBACK_CONFLICT")
        return {"status":"HOLD_RUST260_LOCAL_RESTORATION_ONLY","restored":True,
                "recovery_authorized":False,"source_independence_verified":False,**proof}

def inspect_after_restoration(archive,frozen_envelope_pins,frozen_statement_pins,witness_roots,
                              withdrawn_witnesses=()):
    snapshot=inspect_archive(archive,frozen_envelope_pins,
                             frozen_statement_pins,witness_roots,withdrawn_witnesses)
    return {**snapshot,"status":(
        "HOLD_RUST260_READABLE_BYTES_INDEPENDENT_CUSTODY_UNPROVEN"
        if snapshot["status"] in (
            "HOLD_RUST259_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN",
            "HOLD_RUST259_WITHDRAWN_HISTORICAL_TESTIMONY_RETAINED")
        else snapshot["status"]),
        "restoration_finality_authorized":False,
        "source_independence_verified":False,
        "recovery_authorized":False,"successor_authorized":False}
