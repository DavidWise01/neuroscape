#!/usr/bin/env python3
"""RUST-244: signed external highwater checkpoint reconciliation.

Cryptographically verified signed statements are not evidence of independent
organizational control. Historical outside pins must be retained BEFORE local
state changes and cannot be regenerated to certify a rewritten history.
Observation-only: all findings HOLD, no recovery or successor activation.
"""
from pathlib import Path
from key_rotation_rust182 import _verify
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from persistent_revocation_register_rust243 import inspect, GENESIS

FIELDS={"schema","custodian_id","generation","register_head_sha256",
        "previous_external_sha256","challenge_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}

def _hash(value,name):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST244_INVALID_"+name)

def checkpoint(custodian_id,generation,register_head_sha256,
               previous_external_sha256,challenge_sha256):
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST244_INVALID_CUSTODIAN")
    if type(generation) is not int or generation<1:
        raise ValueError("RUST244_INVALID_GENERATION")
    for name,value in (("REGISTER_HEAD",register_head_sha256),
                       ("EXTERNAL_ANCESTOR",previous_external_sha256),
                       ("CHALLENGE",challenge_sha256)):
        _hash(value,name)
    return {"schema":"rust244-external-revocation-highwater-v1",
            "custodian_id":custodian_id,"generation":generation,
            "register_head_sha256":register_head_sha256,
            "previous_external_sha256":previous_external_sha256,
            "challenge_sha256":challenge_sha256}

def qualify(local_path,signed_checkpoints,witness_key_pins,
            frozen_external_receipt_pins,expected_generation,
            expected_head_sha256,previous_external_sha256=GENESIS,
            consumed_challenges=(),required=3):
    _hash(expected_head_sha256,"EXPECTED_HEAD")
    _hash(previous_external_sha256,"EXTERNAL_PARENT")
    if (type(expected_generation) is not int or expected_generation<1 or
        type(required) is not int or required<3 or
        not isinstance(signed_checkpoints,list) or
        not isinstance(witness_key_pins,dict) or
        not isinstance(frozen_external_receipt_pins,dict) or
        not isinstance(consumed_challenges,(tuple,list,set))):
        raise ValueError("RUST244_INVALID_INPUT")
    challenges=set(consumed_challenges)
    for c in challenges:_hash(c,"CONSUMED_CHALLENGE")
    try:
        local=inspect(Path(local_path))
    except (ValueError,OSError) as error:
        return _hold("HOLD_RUST244_LOCAL_REGISTER_UNREADABLE",[],{},str(error))
    ids=set();key_pins=set();records=[];branches={}
    for signed in signed_checkpoints:
        if not isinstance(signed,dict) or set(signed)!=SIGNED:
            raise ValueError("RUST244_INVALID_SIGNED_CHECKPOINT")
        doc=signed["statement"]
        if not isinstance(doc,dict) or set(doc)!=FIELDS:
            raise ValueError("RUST244_INVALID_CHECKPOINT")
        candidate=checkpoint(doc["custodian_id"],doc["generation"],
                             doc["register_head_sha256"],
                             doc["previous_external_sha256"],doc["challenge_sha256"])
        if doc!=candidate:
            raise ValueError("RUST244_NONCANONICAL_CHECKPOINT")
        wid=doc["custodian_id"]
        if wid in ids or wid not in witness_key_pins:
            raise ValueError("RUST244_DUPLICATE_OR_UNKNOWN_WITNESS")
        ids.add(wid)
        key_pin=witness_key_pins[wid]
        _hash(key_pin,"WITNESS_KEY")
        if key_pin in key_pins:
            raise ValueError("RUST244_REUSED_WITNESS_KEY")
        key_pins.add(key_pin)
        if doc["challenge_sha256"] in challenges:
            raise ValueError("RUST244_REPLAYED_CHECKPOINT_CHALLENGE")
        challenges.add(doc["challenge_sha256"])
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST244_INVALID_PUBLIC_KEY")
        _verify(canonical(doc),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),key_pin)
        pin=sha(canonical(doc))
        records.append({"custodian_id":wid,"receipt_sha256":pin,
                        "generation":doc["generation"],
                        "register_head_sha256":doc["register_head_sha256"],
                        "previous_external_sha256":doc["previous_external_sha256"]})
        branches.setdefault(doc["register_head_sha256"],[]).append(wid)
    for pin in frozen_external_receipt_pins.values():_hash(pin,"FROZEN_RECEIPT")
    if not records:
        status="HOLD_RUST244_EXTERNAL_CHECKPOINTS_MISSING"
    elif local["generation"]!=expected_generation or local["head_sha256"]!=expected_head_sha256:
        status="HOLD_RUST244_LOCAL_HIGHWATER_ROLLBACK"
    elif len(branches)!=1 or expected_head_sha256 not in branches:
        status="HOLD_RUST244_COMPETING_CHECKPOINT_HEADS"
    elif any(r["generation"]!=expected_generation or
             r["previous_external_sha256"]!=previous_external_sha256 for r in records):
        status="HOLD_RUST244_EXTERNAL_ANCESTRY_CONFLICT"
    elif len(records)<required:
        status="HOLD_RUST244_INSUFFICIENT_SIGNED_WITNESSES"
    elif set(frozen_external_receipt_pins)!=ids:
        status="HOLD_RUST244_MISSING_OUTSIDE_PINS"
    elif any(frozen_external_receipt_pins[r["custodian_id"]]!=r["receipt_sha256"]
             for r in records):
        status="HOLD_RUST244_COORDINATED_REPIN_DETECTED"
    else:
        status="HOLD_RUST244_INDEPENDENT_CUSTODY_UNPROVEN"
    return _hold(status,records,branches,local["head_sha256"])

def _hold(status,records,branches,local_head):
    return {"status":status,"local_head_sha256":local_head,
            "signed_checkpoint_receipts":records,
            "competing_histories":[{"register_head_sha256":h,
                                    "custodians":sorted(holders)}
                                   for h,holders in sorted(branches.items())],
            "independent_custody_verified":False,
            "recovery_authorized":False,
            "successor_authorized":False,
            "replacement_authorized":False,
            "active_successors":[]}
