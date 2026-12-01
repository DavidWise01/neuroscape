#!/usr/bin/env python3
"""RUST-250 — exact frozen-pin archival restoration, no implied custody.

Reconstruct missing local archival copies only from independently frozen
SHA-256 receipt pins, canonical bytes, known custodian roots, and valid Ed25519
signatures. Existing mismatched bytes are quarantined, not overwritten.
A crash after os.replace leaves a completed local write but an ambiguous
caller acknowledgment; readback resolves local state, NOT outside finality.
"""
import contextlib
import fcntl
import json
import os
import tempfile
from pathlib import Path
from external_receipt_acquisition_rust238 import sha,MAX_BYTES
from pinned_endpoint_identity_rust239 import canonical
from external_consumption_anchor_rust248 import acknowledgment
from key_rotation_rust182 import _verify
from external_ack_survival_rust249 import inspect_archive

def _hash(value,name):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST250_INVALID_"+name)

def verify_package(custodian_id,raw,frozen_pin,signing_root):
    """Check exact original byte digest, canonical envelope and signature."""
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST250_INVALID_CUSTODIAN")
    _hash(frozen_pin,"FROZEN_RECEIPT")
    _hash(signing_root,"SIGNING_ROOT")
    if not isinstance(raw,bytes) or len(raw)>MAX_BYTES or not raw:
        raise ValueError("RUST250_INVALID_RECEIPT_BYTES")
    if sha(raw)!=frozen_pin:raise ValueError("RUST250_FROZEN_PIN_CONFLICT")
    try:envelope=json.loads(raw)
    except (ValueError,UnicodeDecodeError):
        raise ValueError("RUST250_INVALID_JSON") from None
    if (not isinstance(envelope,dict) or
        set(envelope)!={"statement","public_key_pem","signature_b64"} or
        canonical(envelope)!=raw):
        raise ValueError("RUST250_NONCANONICAL_ENVELOPE")
    doc=envelope["statement"]
    if not isinstance(doc,dict) or set(doc)!={
            "schema","custodian_id","generation","consumption_head_sha256",
            "minority_checkpoint_sha256","previous_external_sha256",
            "challenge_sha256"}:
        raise ValueError("RUST250_INVALID_STATEMENT")
    expected=acknowledgment(doc["custodian_id"],doc["generation"],
                            doc["consumption_head_sha256"],
                            doc["minority_checkpoint_sha256"],
                            doc["previous_external_sha256"],
                            doc["challenge_sha256"])
    if expected!=doc or doc["custodian_id"]!=custodian_id:
        raise ValueError("RUST250_CUSTODIAN_SUBSTITUTION")
    if not isinstance(envelope["public_key_pem"],str):
        raise ValueError("RUST250_INVALID_PUBLIC_KEY")
    _verify(canonical(doc),envelope["signature_b64"],
            envelope["public_key_pem"].encode("ascii"),signing_root)
    return {"custodian_id":custodian_id,"frozen_pin":frozen_pin,
            "generation":doc["generation"],
            "consumption_head_sha256":doc["consumption_head_sha256"],
            "minority_checkpoint_sha256":doc["minority_checkpoint_sha256"]}

@contextlib.contextmanager
def _lock(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.with_name(path.name+".lock").open("a+b") as stream:
        fcntl.flock(stream.fileno(),fcntl.LOCK_EX)
        try:yield
        finally:fcntl.flock(stream.fileno(),fcntl.LOCK_UN)

def restore(archive,custodian_id,raw,frozen_ack_pins,signing_roots,
            expected_minority_sha256,expected_consumption_head_sha256,
            fail_at=None):
    for label,value in (("MINORITY",expected_minority_sha256),
                        ("CONSUMPTION_HEAD",expected_consumption_head_sha256)):
        _hash(value,label)
    if (not isinstance(frozen_ack_pins,dict) or
        not isinstance(signing_roots,dict) or
        set(frozen_ack_pins)!=set(signing_roots) or
        custodian_id not in signing_roots or
        fail_at not in (None,"before_replace","after_replace")):
        raise ValueError("RUST250_INVALID_RESTORATION_INPUT")
    proof=verify_package(custodian_id,raw,
                         frozen_ack_pins[custodian_id],
                         signing_roots[custodian_id])
    if (proof["minority_checkpoint_sha256"]!=expected_minority_sha256 or
        proof["consumption_head_sha256"]!=expected_consumption_head_sha256):
        raise ValueError("RUST250_HISTORICAL_MINORITY_OR_HEAD_CONFLICT")
    path=Path(archive)/(proof["frozen_pin"]+".json")
    with _lock(path):
        if path.exists():
            try:existing=path.read_bytes()
            except OSError:raise ValueError("RUST250_EXISTING_ARCHIVE_UNREADABLE") from None
            if existing!=raw:
                raise ValueError("RUST250_EXISTING_EVIDENCE_CONFLICT")
            return {"status":"HOLD_RUST250_ALREADY_PRESENT_EXACT_MATCH",
                    "restored":False,"receipt_sha256":proof["frozen_pin"],
                    "recovery_authorized":False}
        temporary=None
        try:
            fd,temporary=tempfile.mkstemp(dir=path.parent,prefix=".rust250-",suffix=".tmp")
            with os.fdopen(fd,"wb") as stream:
                stream.write(raw);stream.flush();os.fsync(stream.fileno())
            if fail_at=="before_replace":raise RuntimeError("RUST250_PRE_REPLACE_CRASH")
            # Locked single-host atomic replace; external custody not updated.
            os.replace(temporary,path);temporary=None
            directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory)
            finally:os.close(directory)
            if fail_at=="after_replace":raise RuntimeError("RUST250_POST_REPLACE_CRASH")
        finally:
            if temporary is not None:
                try:os.unlink(temporary)
                except FileNotFoundError:pass
        if path.read_bytes()!=raw:
            raise ValueError("RUST250_LOCAL_READBACK_CONFLICT")
        return {"status":"HOLD_RUST250_LOCAL_RESTORATION_VERIFIED_ONLY",
                "restored":True,"receipt_sha256":proof["frozen_pin"],
                "recovery_authorized":False,"rejoin_authorized":False}

def reconcile_restoration(archive,frozen_ack_pins,signing_roots,
                          withdrawn_custodians=()):
    observed=inspect_archive(archive,frozen_ack_pins,signing_roots,
                             withdrawn_custodians)
    return {**observed,"status":(
            "HOLD_RUST250_LOCAL_RECEIPTS_READABLE_EXTERNAL_CUSTODY_UNPROVEN"
            if observed["status"] in (
                "HOLD_RUST249_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN",
                "HOLD_RUST249_WITHDRAWN_WITNESSES_HISTORICALLY_READABLE")
            else observed["status"]),
            "external_custody_verified":False,
            "restoration_finality_authorized":False,
            "recovery_authorized":False,"successor_authorized":False}
