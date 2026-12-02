#!/usr/bin/env python3
"""RUST-262 — external source-consumption witness reconciliation.

This is a read-only comparison against frozen external statement pins.
No claim of beneficial custody or recovery is inferred from signatures.
A coherent local rollback can be caught only when prior outside pins
remain outside the attacker's power to rewrite. All outcomes HOLD.
"""
from collections import defaultdict
from pathlib import Path
from source_challenge_consumption_rust261 import inspect as inspect_source
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from key_rotation_rust182 import _verify

GENESIS="0"*64
FIELDS={"schema","witness_id","generation","consumption_head_sha256",
        "last_source_challenge_sha256","last_source_attestation_sha256",
        "original_envelope_sha256","previous_external_sha256","issuance_challenge_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}

def _hex(v,name):
    if not isinstance(v,str) or len(v)!=64 or any(ch not in "0123456789abcdef" for ch in v):
        raise ValueError("RUST262_INVALID_"+name)

def receipt(witness_id,generation,consumption_head_sha256,
            last_source_challenge_sha256,last_source_attestation_sha256,
            original_envelope_sha256,previous_external_sha256,issuance_challenge_sha256):
    if not isinstance(witness_id,str) or not witness_id or type(generation) is not int or generation<1:
        raise ValueError("RUST262_INVALID_RECEIPT_ID")
    for label,value in (
        ("CONSUMPTION_HEAD",consumption_head_sha256),
        ("SOURCE_CHALLENGE",last_source_challenge_sha256),
        ("SOURCE_ATTESTATION",last_source_attestation_sha256),
        ("ORIGINAL_ENVELOPE",original_envelope_sha256),
        ("EXTERNAL_PARENT",previous_external_sha256),
        ("ISSUANCE_CHALLENGE",issuance_challenge_sha256)):
        _hex(value,label)
    return {"schema":"rust262-external-source-consumption-receipt-v1",
            "witness_id":witness_id,"generation":generation,
            "consumption_head_sha256":consumption_head_sha256,
            "last_source_challenge_sha256":last_source_challenge_sha256,
            "last_source_attestation_sha256":last_source_attestation_sha256,
            "original_envelope_sha256":original_envelope_sha256,
            "previous_external_sha256":previous_external_sha256,
            "issuance_challenge_sha256":issuance_challenge_sha256}

def qualify(path,signed_receipts,witness_signing_roots,frozen_receipt_pins,
            expected_head_sha256,expected_generation,
            previous_external_sha256=GENESIS,withdrawn_witnesses=(),
            consumed_issuance_challenges=(),minimum_witnesses=2):
    for label,value in (("EXPECTED_HEAD",expected_head_sha256),
                        ("EXTERNAL_PARENT",previous_external_sha256)):_hex(value,label)
    if (type(expected_generation) is not int or expected_generation<1
        or not isinstance(signed_receipts,list)
        or not isinstance(witness_signing_roots,dict)
        or not isinstance(frozen_receipt_pins,dict)
        or not isinstance(withdrawn_witnesses,(list,tuple,set))
        or not isinstance(consumed_issuance_challenges,(list,tuple,set))
        or type(minimum_witnesses) is not int or minimum_witnesses<2):
        raise ValueError("RUST262_INVALID_INPUT")
    withdrawn=set(withdrawn_witnesses)
    if not withdrawn<=set(witness_signing_roots):
        raise ValueError("RUST262_UNKNOWN_WITHDRAWN_WITNESS")
    consumed=set(consumed_issuance_challenges)
    for ch in consumed:_hex(ch,"CONSUMED_CHALLENGE")
    seen=set();roots=set();claims=[];heads=defaultdict(list)
    for envelope in signed_receipts:
        if not isinstance(envelope,dict) or set(envelope)!=SIGNED:
            raise ValueError("RUST262_INVALID_SIGNED_RECEIPT")
        doc=envelope["statement"]
        if not isinstance(doc,dict) or set(doc)!=FIELDS:
            raise ValueError("RUST262_INVALID_RECEIPT_SCHEMA")
        rebuilt=receipt(doc["witness_id"],doc["generation"],
            doc["consumption_head_sha256"],doc["last_source_challenge_sha256"],
            doc["last_source_attestation_sha256"],doc["original_envelope_sha256"],
            doc["previous_external_sha256"],doc["issuance_challenge_sha256"])
        if doc!=rebuilt:raise ValueError("RUST262_NONCANONICAL_RECEIPT")
        wid=doc["witness_id"]
        if wid in seen or wid not in witness_signing_roots:
            raise ValueError("RUST262_DUPLICATE_OR_UNKNOWN_WITNESS")
        seen.add(wid)
        root=witness_signing_roots[wid];_hex(root,"SIGNING_ROOT")
        if root in roots:raise ValueError("RUST262_SHARED_SIGNING_ROOT")
        roots.add(root)
        ch=doc["issuance_challenge_sha256"]
        if ch in consumed:raise ValueError("RUST262_REPLAYED_ISSUANCE_CHALLENGE")
        consumed.add(ch)
        if not isinstance(envelope["public_key_pem"],str):
            raise ValueError("RUST262_INVALID_PUBLIC_KEY")
        _verify(canonical(doc),envelope["signature_b64"],
                envelope["public_key_pem"].encode("ascii"),root)
        pin=sha(canonical(doc))
        item={"witness_id":wid,"generation":doc["generation"],
              "consumption_head_sha256":doc["consumption_head_sha256"],
              "last_source_challenge_sha256":doc["last_source_challenge_sha256"],
              "last_source_attestation_sha256":doc["last_source_attestation_sha256"],
              "original_envelope_sha256":doc["original_envelope_sha256"],
              "previous_external_sha256":doc["previous_external_sha256"],
              "receipt_sha256":pin,
              "frozen_receipt_match":frozen_receipt_pins.get(wid)==pin,
              "withdrawn_witness":wid in withdrawn}
        claims.append(item)
        heads[(doc["generation"],doc["consumption_head_sha256"])].append(wid)
    forks=[{"generation":g,"head_sha256":head,"witnesses":sorted(witnesses)}
           for (g,head),witnesses in sorted(heads.items())]
    local_error=None
    try:local=inspect_source(Path(path))
    except (OSError,ValueError) as e:
        local=None;local_error=str(e)
    last=None if not local or not local["entries"] else local["entries"][-1]
    if local_error or local is None:
        status="HOLD_RUST262_CORRUPT_LOCAL_CONSUMPTION"
    elif local["head_sha256"]!=expected_head_sha256 or local["generation"]!=expected_generation:
        status="HOLD_RUST262_LOCAL_ROLLBACK"
    elif len(forks)>1:
        status="HOLD_RUST262_SIGNED_EXTERNAL_FORK"
    elif any(c["generation"]!=expected_generation or
             c["consumption_head_sha256"]!=expected_head_sha256 for c in claims):
        status="HOLD_RUST262_SIGNED_CONSUMPTION_HEAD_MISMATCH"
    elif any(not last or c["last_source_challenge_sha256"]!=last["challenge_sha256"] or
             c["last_source_attestation_sha256"]!=last["source_attestation_sha256"] or
             c["original_envelope_sha256"]!=last["original_envelope_sha256"]
             for c in claims):
        status="HOLD_RUST262_SOURCE_PROVENANCE_CONFLICT"
    elif any(c["previous_external_sha256"]!=previous_external_sha256 for c in claims):
        status="HOLD_RUST262_EXTERNAL_ANCESTRY_CONFLICT"
    elif len(claims)<minimum_witnesses:
        status="HOLD_RUST262_INSUFFICIENT_WITNESSES"
    elif set(frozen_receipt_pins)!=seen:
        status="HOLD_RUST262_MISSING_FROZEN_OUTSIDE_PINS"
    elif any(not c["frozen_receipt_match"] for c in claims):
        status="HOLD_RUST262_COORDINATED_REPIN_DETECTED"
    elif withdrawn:
        status="HOLD_RUST262_WITHDRAWN_HISTORY_RETAINED"
    else:
        status="HOLD_RUST262_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN"
    return {"status":status,"observed_local_head_sha256":None if local is None else local["head_sha256"],
            "observed_local_generation":None if local is None else local["generation"],
            "signed_external_receipts":claims,"competing_external_heads":forks,
            "withdrawn_witnesses":sorted(withdrawn),
            "independent_witness_control_verified":False,
            "external_atomicity_verified":False,"recovery_authorized":False,
            "successor_authorized":False,"active_successors":[]}
