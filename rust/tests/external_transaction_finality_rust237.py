#!/usr/bin/env python3
"""RUST-237: signed cross-custody transaction receipt reconciliation.

A local atomic commit (RUST-236) and signed external acknowledgements have
different evidentiary meanings. Nothing in this module executes an external
network transfer or proves independent beneficial custody. Never authorize
recovery, successor activation, or checkpoint replacement.
"""
from pathlib import Path
from atomic_consumption_store_rust236 import inspect, digest, GENESIS
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash, _verify

RECEIPT_FIELDS={"schema","custodian_id","sequence","local_head_sha256",
                "prior_external_sha256","challenge_sha256"}
SIGNED_FIELDS={"statement","public_key_pem","signature_b64"}

def statement(custodian_id,sequence,local_head_sha256,
              prior_external_sha256,challenge_sha256):
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST237_INVALID_CUSTODIAN")
    if type(sequence) is not int or sequence<1:
        raise ValueError("RUST237_INVALID_SEQUENCE")
    for label,value in (("LOCAL_HEAD",local_head_sha256),
                        ("EXTERNAL_PARENT",prior_external_sha256),
                        ("CHALLENGE",challenge_sha256)):
        _hash(value,"RUST237_"+label)
    return {"schema":"rust237-external-transaction-receipt-v1",
            "custodian_id":custodian_id,"sequence":sequence,
            "local_head_sha256":local_head_sha256,
            "prior_external_sha256":prior_external_sha256,
            "challenge_sha256":challenge_sha256}

def reconcile(local_path,expected_local_head,signed_receipts,
              witness_key_roots,frozen_outside_receipt_pins,
              previous_external_head=GENESIS,consumed_challenges=(),
              required=3):
    _hash(expected_local_head,"RUST237_EXPECTED_LOCAL_HEAD")
    _hash(previous_external_head,"RUST237_PREVIOUS_OUTSIDE_HEAD")
    if (not isinstance(signed_receipts,list) or
        not isinstance(witness_key_roots,dict) or
        not isinstance(frozen_outside_receipt_pins,dict) or
        not isinstance(consumed_challenges,(tuple,list,set)) or
        type(required) is not int or required<3):
        raise ValueError("RUST237_INVALID_INPUT")
    try:
        state=inspect(Path(local_path))
    except (ValueError,OSError) as exc:
        return _hold("HOLD_RUST237_LOCAL_STORE_UNREADABLE",[],{},str(exc))
    actual_head=state["head_sha256"]
    if actual_head!=expected_local_head:
        return _hold("HOLD_RUST237_LOCAL_HEAD_ROLLBACK",[],{},actual_head)
    if state["generation"]==0:
        return _hold("HOLD_RUST237_NO_LOCAL_COMMIT",[],{},actual_head)
    seen_ids=set();seen_keys=set();seen_challenges=set(consumed_challenges)
    for val in seen_challenges:_hash(val,"RUST237_PRECONSUMED_CHALLENGE")
    records=[];branches={}
    for signed in signed_receipts:
        if not isinstance(signed,dict) or set(signed)!=SIGNED_FIELDS:
            raise ValueError("RUST237_INVALID_SIGNED_RECEIPT")
        doc=signed["statement"]
        if not isinstance(doc,dict) or set(doc)!=RECEIPT_FIELDS:
            raise ValueError("RUST237_INVALID_RECEIPT")
        canonical_doc=statement(**{k:doc[k] for k in (
            "custodian_id","sequence","local_head_sha256",
            "prior_external_sha256","challenge_sha256")})
        if doc!=canonical_doc:
            raise ValueError("RUST237_NONCANONICAL_RECEIPT")
        wid=doc["custodian_id"]
        if wid in seen_ids or wid not in witness_key_roots:
            raise ValueError("RUST237_UNKNOWN_OR_DUPLICATE_WITNESS")
        seen_ids.add(wid)
        key_pin=witness_key_roots[wid]
        _hash(key_pin,"RUST237_WITNESS_KEY")
        if key_pin in seen_keys:
            raise ValueError("RUST237_REUSED_SIGNING_KEY")
        seen_keys.add(key_pin)
        if doc["challenge_sha256"] in seen_challenges:
            raise ValueError("RUST237_REPLAYED_CHALLENGE")
        seen_challenges.add(doc["challenge_sha256"])
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST237_INVALID_PUBLIC_KEY")
        _verify(canonical(doc),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),key_pin)
        receipt_hash=digest(doc)
        records.append({"custodian_id":wid,"receipt_sha256":receipt_hash,
                        "local_head_sha256":doc["local_head_sha256"],
                        "sequence":doc["sequence"],
                        "prior_external_sha256":doc["prior_external_sha256"]})
        branches.setdefault(doc["local_head_sha256"],[]).append(wid)
    if not records:
        status="HOLD_RUST237_EXTERNAL_ACK_MISSING"
    elif len(branches)!=1 or actual_head not in branches:
        status="HOLD_RUST237_SPLIT_BRAIN_ACK"
    elif any(r["sequence"]!=state["generation"] or
             r["prior_external_sha256"]!=previous_external_head for r in records):
        status="HOLD_RUST237_EXTERNAL_ANCESTRY_CONFLICT"
    elif len(records)<required:
        status="HOLD_RUST237_INSUFFICIENT_EXTERNAL_SIGNATURES"
    elif set(frozen_outside_receipt_pins)!=seen_ids:
        status="HOLD_RUST237_OUTSIDE_PINS_MISSING"
    else:
        for pin in frozen_outside_receipt_pins.values():
            _hash(pin,"RUST237_OUTSIDE_RECEIPT_PIN")
        status=("HOLD_RUST237_COORDINATED_REPIN_DETECTED"
                if any(frozen_outside_receipt_pins[r["custodian_id"]]!=r["receipt_sha256"]
                       for r in records)
                else "HOLD_RUST237_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN")
    return _hold(status,records,branches,actual_head)

def _hold(status,records,branches,head):
    return {"status":status,"local_head_sha256":head,
            "external_receipts":records,
            "competing_heads":[{"head_sha256":h,"custodians":sorted(v)}
                               for h,v in sorted(branches.items())],
            "independent_custody_verified":False,
            "external_atomic_commit_verified":False,
            "recovery_authorized":False,"replacement_authorized":False,
            "active_successors":[]}
