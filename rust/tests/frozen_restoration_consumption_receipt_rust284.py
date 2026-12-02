#!/usr/bin/env python3
"""RUST-284 — exact frozen source receipt restoration and custody substitution.

Do not relabel the original issuer when a replacement source supplies bytes.
The original signed external receipt, frozen full-envelope pin, original
statement pin and independently pinned (claimed) source acquisition must
all qualify before local atomic write. Holds never grant finality or recovery.
"""
import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from external_receipt_acquisition_rust238 import sha,MAX_BYTES
from pinned_endpoint_identity_rust239 import canonical
from external_highwater_restoration_consumption_rust282 import checkpoint as receipt
from external_restoration_consumption_survival_rust283 import inspect_archive
from key_rotation_rust182 import _verify

SIGNED={"statement","public_key_pem","signature_b64"}
SOURCE={"schema","source_id","historical_witness_id","original_envelope_sha256",
        "original_statement_sha256","acquisition_challenge_sha256",
        "acquisition_channel_sha256","previous_source_sha256"}
GENESIS="0"*64

def _hex(v,name):
    if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("RUST284_INVALID_"+name)

def provenance(source_id,historical_witness_id,original_envelope_sha256,
               original_statement_sha256,acquisition_challenge_sha256,
               acquisition_channel_sha256,previous_source_sha256):
    if any(not isinstance(s,str) or not s for s in (source_id,historical_witness_id)):
        raise ValueError("RUST284_INVALID_ID")
    if source_id==historical_witness_id:
        raise ValueError("RUST284_SELF_RESTORATION_SOURCE")
    for name,x in (("ENVELOPE",original_envelope_sha256),("STATEMENT",original_statement_sha256),
                   ("CHALLENGE",acquisition_challenge_sha256),("CHANNEL",acquisition_channel_sha256),
                   ("SOURCE_PARENT",previous_source_sha256)):_hex(x,name)
    return {"schema":"rust284-frozen-receipt-restoration-source-v1","source_id":source_id,
            "historical_witness_id":historical_witness_id,
            "original_envelope_sha256":original_envelope_sha256,
            "original_statement_sha256":original_statement_sha256,
            "acquisition_challenge_sha256":acquisition_challenge_sha256,
            "acquisition_channel_sha256":acquisition_channel_sha256,
            "previous_source_sha256":previous_source_sha256}

def verify_original(raw,historical_witness_id,frozen_envelope_pins,
                    frozen_statement_pins,witness_roots):
    if not (isinstance(frozen_envelope_pins,dict) and
            isinstance(frozen_statement_pins,dict) and isinstance(witness_roots,dict)):
        raise ValueError("RUST284_INVALID_ORIGINAL_REGISTRY")
    if not (set(frozen_envelope_pins)==set(frozen_statement_pins)==set(witness_roots)):
        raise ValueError("RUST284_INCOMPLETE_ORIGINAL_REGISTRY")
    if historical_witness_id not in witness_roots:
        raise ValueError("RUST284_UNKNOWN_HISTORICAL_WITNESS")
    pinned=frozen_envelope_pins[historical_witness_id]
    statement_pin=frozen_statement_pins[historical_witness_id]
    _hex(pinned,"FROZEN_ENVELOPE")
    _hex(statement_pin,"FROZEN_STATEMENT")
    _hex(witness_roots[historical_witness_id],"WITNESS_ROOT")
    if not isinstance(raw,bytes) or not raw or len(raw)>MAX_BYTES:
        raise ValueError("RUST284_INVALID_ORIGINAL_BYTES")
    if sha(raw)!=pinned:
        raise ValueError("RUST284_FROZEN_ORIGINAL_BYTES_CONFLICT")
    try:signed=json.loads(raw)
    except (ValueError,UnicodeDecodeError):
        raise ValueError("RUST284_INVALID_JSON") from None
    if not isinstance(signed,dict) or set(signed)!=SIGNED or canonical(signed)!=raw:
        raise ValueError("RUST284_NONCANONICAL_ORIGINAL_ENVELOPE")
    d=signed["statement"]
    if not isinstance(d,dict) or set(d)!={
        "schema","witness_id","generation","ledger_head_sha256",
        "historical_witness_id","restoration_source_id",
        "original_envelope_sha256","source_claim_sha256",
        "consumed_challenge_sha256","previous_external_sha256",
        "checkpoint_challenge_sha256"}:
        raise ValueError("RUST284_INVALID_ORIGINAL_STATEMENT")
    exact=receipt(d["witness_id"],d["generation"],d["ledger_head_sha256"],
                  d["historical_witness_id"],d["restoration_source_id"],
                  d["original_envelope_sha256"],d["source_claim_sha256"],
                  d["consumed_challenge_sha256"],d["previous_external_sha256"],
                  d["checkpoint_challenge_sha256"])
    if exact!=d or d["witness_id"]!=historical_witness_id:
        raise ValueError("RUST284_HISTORICAL_WITNESS_SUBSTITUTION")
    if sha(canonical(d))!=statement_pin:
        raise ValueError("RUST284_FROZEN_ORIGINAL_STATEMENT_CONFLICT")
    if not isinstance(signed["public_key_pem"],str):
        raise ValueError("RUST284_INVALID_ORIGINAL_PUBLIC_KEY")
    _verify(canonical(d),signed["signature_b64"],
            signed["public_key_pem"].encode("ascii"),witness_roots[historical_witness_id])
    return {"historical_witness_id":historical_witness_id,
            "original_envelope_sha256":pinned,
            "original_statement_sha256":statement_pin}

def qualify(raw,historical_witness_id,frozen_envelope_pins,
            frozen_statement_pins,witness_roots,signed_source,
            source_roots,frozen_source_pins,previous_source_sha256=GENESIS,
            consumed_source_challenges=()):
    original=verify_original(raw,historical_witness_id,frozen_envelope_pins,
                             frozen_statement_pins,witness_roots)
    if (not isinstance(signed_source,dict) or set(signed_source)!=SIGNED or
        not isinstance(source_roots,dict) or not isinstance(frozen_source_pins,dict) or
        not isinstance(consumed_source_challenges,(list,tuple,set))):
        raise ValueError("RUST284_INVALID_SOURCE_INPUT")
    d=signed_source["statement"]
    if not isinstance(d,dict) or set(d)!=SOURCE:
        raise ValueError("RUST284_INVALID_SOURCE_STATEMENT")
    exact=provenance(d["source_id"],d["historical_witness_id"],
                     d["original_envelope_sha256"],d["original_statement_sha256"],
                     d["acquisition_challenge_sha256"],d["acquisition_channel_sha256"],
                     d["previous_source_sha256"])
    if exact!=d:raise ValueError("RUST284_NONCANONICAL_SOURCE")
    source=d["source_id"]
    if source not in source_roots or source not in frozen_source_pins:
        raise ValueError("RUST284_UNPINNED_SOURCE")
    root=source_roots[source]
    _hex(root,"SOURCE_SIGNING_ROOT")
    if root==witness_roots[historical_witness_id]:
        raise ValueError("RUST284_SAME_SIGNING_ROOT")
    if not isinstance(signed_source["public_key_pem"],str):
        raise ValueError("RUST284_INVALID_SOURCE_KEY")
    _verify(canonical(d),signed_source["signature_b64"],
            signed_source["public_key_pem"].encode("ascii"),root)
    if (d["historical_witness_id"]!=historical_witness_id or
        d["original_envelope_sha256"]!=original["original_envelope_sha256"] or
        d["original_statement_sha256"]!=original["original_statement_sha256"]):
        raise ValueError("RUST284_SOURCE_HISTORICAL_IDENTITY_CONFLICT")
    _hex(previous_source_sha256,"EXPECTED_SOURCE_PARENT")
    if d["previous_source_sha256"]!=previous_source_sha256:
        raise ValueError("RUST284_SOURCE_ANCESTRY_CONFLICT")
    for ch in consumed_source_challenges:_hex(ch,"CONSUMED_CHALLENGE")
    if d["acquisition_challenge_sha256"] in consumed_source_challenges:
        raise ValueError("RUST284_REPLAYED_RESTORATION_SOURCE")
    pin=sha(canonical(d))
    if pin!=frozen_source_pins[source]:
        raise ValueError("RUST284_REPINNED_SOURCE_CLAIM")
    return {**original,"source_id":source,"source_claim_sha256":pin,
            "acquisition_challenge_sha256":d["acquisition_challenge_sha256"]}

@contextmanager
def _exclusive(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.with_name(path.name+".lock").open("a+b") as stream:
        fcntl.flock(stream.fileno(),fcntl.LOCK_EX)
        try:yield
        finally:fcntl.flock(stream.fileno(),fcntl.LOCK_UN)

def restore(archive,raw,historical_witness_id,frozen_envelope_pins,
            frozen_statement_pins,witness_roots,signed_source,
            source_roots,frozen_source_pins,previous_source_sha256=GENESIS,
            consumed_source_challenges=(),fail_at=None):
    if fail_at not in (None,"before_replace","after_replace"):
        raise ValueError("RUST284_INVALID_FAILURE_POINT")
    evidence=qualify(raw,historical_witness_id,frozen_envelope_pins,
                     frozen_statement_pins,witness_roots,signed_source,
                     source_roots,frozen_source_pins,previous_source_sha256,
                     consumed_source_challenges)
    path=Path(archive)/(evidence["original_envelope_sha256"]+".json")
    with _exclusive(path):
        if path.exists():
            try:existing=path.read_bytes()
            except OSError:
                raise ValueError("RUST284_EXISTING_ARCHIVE_UNREADABLE") from None
            if existing!=raw:
                raise ValueError("RUST284_REFUSE_REPLACE_HISTORICAL_EVIDENCE")
            return {**evidence,"status":"HOLD_RUST284_ORIGINAL_BYTES_ALREADY_PRESENT",
                    "restored":False,"independent_custody_verified":False,
                    "recovery_authorized":False,"successor_authorized":False}
        fd,tmp=tempfile.mkstemp(prefix=".rust284-",suffix=".tmp",dir=path.parent)
        try:
            with os.fdopen(fd,"wb") as stream:
                stream.write(raw);stream.flush();os.fsync(stream.fileno())
            if fail_at=="before_replace":raise RuntimeError("RUST284_PRE_REPLACE_CRASH")
            os.replace(tmp,path);tmp=None
            directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory)
            finally:os.close(directory)
            if fail_at=="after_replace":raise RuntimeError("RUST284_POST_REPLACE_CRASH")
        finally:
            if tmp is not None:
                try:os.unlink(tmp)
                except FileNotFoundError:pass
        if path.read_bytes()!=raw:raise ValueError("RUST284_READBACK_CONFLICT")
        return {**evidence,"status":"HOLD_RUST284_LOCAL_RESTORATION_ONLY",
                "restored":True,"independent_custody_verified":False,
                "recovery_authorized":False,"successor_authorized":False}

def inspect_after_restore(archive,frozen_envelope_pins,
                          frozen_statement_pins,witness_roots,
                          withdrawn_witnesses=()):
    item=inspect_archive(archive,frozen_envelope_pins,
                         frozen_statement_pins,witness_roots,withdrawn_witnesses)
    if item["status"] in ("HOLD_RUST283_INDEPENDENT_HIGHWATER_CUSTODY_UNPROVEN",
                          "HOLD_RUST283_WITHDRAWN_WITNESS_SIGNATURE_SURVIVES"):
        return {**item,"status":"HOLD_RUST284_EXACT_READBACK_INDEPENDENCE_UNPROVEN"}
    return item
