#!/usr/bin/env python3
"""RUST-298 external restoration-consumption checkpoint qualification.

Signed, frozen outside witness receipts are compared against the local
RUST-297 persistent highwater-restoration source ledger. Divergent witness claims are preserved
instead of selected; withdrawal preserves historical signed evidence.
A matching set of signatures is NOT proof of independent beneficial custody,
atomic outside anchoring, recovery, successor authority, or finality.
"""
from collections import defaultdict
from pathlib import Path
from persistent_signed_consumption_restoration_rust297 import inspect as inspect297
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from key_rotation_rust182 import _verify

GENESIS="0"*64
FIELDS={"schema","witness_id","generation","ledger_head_sha256",
        "historical_witness_id","restoration_source_id",
        "original_envelope_sha256","source_claim_sha256",
        "consumed_challenge_sha256","previous_external_sha256",
        "checkpoint_challenge_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}

def _hex(v,name):
    if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("RUST298_INVALID_"+name)

def checkpoint(witness_id,generation,ledger_head_sha256,historical_witness_id,
               restoration_source_id,original_envelope_sha256,
               source_claim_sha256,consumed_challenge_sha256,
               previous_external_sha256,checkpoint_challenge_sha256):
    if (not isinstance(witness_id,str) or not witness_id or
        not isinstance(historical_witness_id,str) or not historical_witness_id or
        not isinstance(restoration_source_id,str) or not restoration_source_id or
        historical_witness_id==restoration_source_id or
        type(generation) is not int or generation<1):
        raise ValueError("RUST298_INVALID_CHECKPOINT_IDENTITY")
    for name,v in (
        ("LEDGER_HEAD",ledger_head_sha256),("ORIGINAL_ENVELOPE",original_envelope_sha256),
        ("SOURCE_CLAIM",source_claim_sha256),("CONSUMED_CHALLENGE",consumed_challenge_sha256),
        ("PREVIOUS_EXTERNAL",previous_external_sha256),
        ("CHECKPOINT_CHALLENGE",checkpoint_challenge_sha256)):_hex(v,name)
    return {"schema":"rust298-external-persistent-restoration-consumption-highwater-v1",
            "witness_id":witness_id,"generation":generation,
            "ledger_head_sha256":ledger_head_sha256,
            "historical_witness_id":historical_witness_id,
            "restoration_source_id":restoration_source_id,
            "original_envelope_sha256":original_envelope_sha256,
            "source_claim_sha256":source_claim_sha256,
            "consumed_challenge_sha256":consumed_challenge_sha256,
            "previous_external_sha256":previous_external_sha256,
            "checkpoint_challenge_sha256":checkpoint_challenge_sha256}

def qualify(ledger_path,signed_checkpoints,witness_signing_roots,
            frozen_checkpoint_pins,expected_ledger_head_sha256,
            expected_generation,previous_external_sha256=GENESIS,
            withdrawn_witnesses=(),consumed_checkpoint_challenges=(),
            minimum_witnesses=2):
    _hex(expected_ledger_head_sha256,"EXPECTED_HEAD")
    _hex(previous_external_sha256,"PREVIOUS_EXTERNAL")
    if (not isinstance(signed_checkpoints,list) or
        not isinstance(witness_signing_roots,dict) or
        not isinstance(frozen_checkpoint_pins,dict) or
        not isinstance(withdrawn_witnesses,(tuple,list,set)) or
        not isinstance(consumed_checkpoint_challenges,(tuple,list,set)) or
        type(expected_generation) is not int or expected_generation<1 or
        type(minimum_witnesses) is not int or minimum_witnesses<2):
        raise ValueError("RUST298_INVALID_INPUT")
    withdrawn=set(withdrawn_witnesses)
    if not withdrawn<=set(witness_signing_roots):
        raise ValueError("RUST298_UNKNOWN_WITHDRAWN_WITNESS")
    used=set(consumed_checkpoint_challenges)
    for c in used:_hex(c,"CONSUMED_CHECKPOINT")
    seen=set();roots=set();claims=[];forks=defaultdict(set)
    for signed in signed_checkpoints:
        if not isinstance(signed,dict) or set(signed)!=SIGNED:
            raise ValueError("RUST298_INVALID_SIGNED_CHECKPOINT")
        d=signed["statement"]
        if not isinstance(d,dict) or set(d)!=FIELDS:
            raise ValueError("RUST298_INVALID_STATEMENT_SCHEMA")
        exact=checkpoint(d["witness_id"],d["generation"],d["ledger_head_sha256"],
             d["historical_witness_id"],d["restoration_source_id"],
             d["original_envelope_sha256"],d["source_claim_sha256"],
             d["consumed_challenge_sha256"],d["previous_external_sha256"],
             d["checkpoint_challenge_sha256"])
        if d!=exact:raise ValueError("RUST298_NONCANONICAL_CHECKPOINT")
        wid=d["witness_id"]
        if wid in seen or wid not in witness_signing_roots:
            raise ValueError("RUST298_DUPLICATE_OR_UNKNOWN_WITNESS")
        seen.add(wid)
        root=witness_signing_roots[wid];_hex(root,"WITNESS_ROOT")
        if root in roots:raise ValueError("RUST298_SHARED_SIGNING_ROOT")
        roots.add(root)
        ch=d["checkpoint_challenge_sha256"]
        if ch in used:raise ValueError("RUST298_CHECKPOINT_CHALLENGE_REPLAY")
        used.add(ch)
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST298_INVALID_KEY")
        _verify(canonical(d),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),root)
        pin=sha(canonical(d))
        claims.append({"witness_id":wid,"generation":d["generation"],
           "ledger_head_sha256":d["ledger_head_sha256"],
           "historical_witness_id":d["historical_witness_id"],
           "restoration_source_id":d["restoration_source_id"],
           "original_envelope_sha256":d["original_envelope_sha256"],
           "source_claim_sha256":d["source_claim_sha256"],
           "consumed_challenge_sha256":d["consumed_challenge_sha256"],
           "previous_external_sha256":d["previous_external_sha256"],
           "receipt_sha256":pin,"frozen_pin_matches":frozen_checkpoint_pins.get(wid)==pin,
           "withdrawn_witness":wid in withdrawn})
        forks[(d["generation"],d["ledger_head_sha256"])].add(wid)
    observed=[{"generation":g,"head_sha256":h,"witnesses":sorted(w)}
              for (g,h),w in sorted(forks.items())]
    local_error=None
    try:local=inspect297(Path(ledger_path))
    except (OSError,ValueError) as e:local=None;local_error=str(e)
    last=None if not local or not local["entries"] else local["entries"][-1]
    if local_error or local is None:
        status="HOLD_RUST298_CORRUPT_LOCAL_LEDGER"
    elif local["head_sha256"]!=expected_ledger_head_sha256 or local["generation"]!=expected_generation:
        status="HOLD_RUST298_LOCAL_HIGHWATER_ROLLBACK"
    elif len(observed)>1:
        status="HOLD_RUST298_COMPETING_SIGNED_EXTERNAL_HEADS"
    elif any(c["generation"]!=expected_generation or
             c["ledger_head_sha256"]!=expected_ledger_head_sha256 for c in claims):
        status="HOLD_RUST298_EXTERNAL_HIGHWATER_MISMATCH"
    elif any(not last or c["historical_witness_id"]!=last["historical_witness_id"] or
             c["restoration_source_id"]!=last["source_id"] or
             c["original_envelope_sha256"]!=last["original_envelope_sha256"] or
             c["source_claim_sha256"]!=last["source_claim_sha256"] or
             c["consumed_challenge_sha256"]!=last["challenge_sha256"] for c in claims):
        status="HOLD_RUST298_HISTORICAL_IDENTITY_OR_SOURCE_CONFLICT"
    elif any(c["previous_external_sha256"]!=previous_external_sha256 for c in claims):
        status="HOLD_RUST298_EXTERNAL_ANCESTRY_CONFLICT"
    elif len(claims)<minimum_witnesses:
        status="HOLD_RUST298_INSUFFICIENT_WITNESSES"
    elif set(frozen_checkpoint_pins)!=seen:
        status="HOLD_RUST298_MISSING_FROZEN_OUTSIDE_PINS"
    elif any(not c["frozen_pin_matches"] for c in claims):
        status="HOLD_RUST298_COORDINATED_REPIN_DETECTED"
    elif withdrawn:
        status="HOLD_RUST298_WITHDRAWN_WITNESS_HISTORY_RETAINED"
    else:
        status="HOLD_RUST298_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN"
    return {"status":status,
            "signed_external_checkpoints":claims,
            "competing_external_heads":observed,
            "withdrawn_witnesses":sorted(withdrawn),
            "observed_local_generation":None if local is None else local["generation"],
            "observed_local_head_sha256":None if local is None else local["head_sha256"],
            "independent_custody_verified":False,
            "external_atomicity_verified":False,
            "finality_authorized":False,
            "recovery_authorized":False,
            "successor_authorized":False,"active_successors":[]}
