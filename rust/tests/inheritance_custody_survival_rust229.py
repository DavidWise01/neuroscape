#!/usr/bin/env python3
"""RUST-229 — surviving custodian receipt reconciliation; observation only.

A previously pinned external receipt is the independent comparison baseline.
Locally re-signing receipts never proves independent custody or recovery rights.
"""
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash, _verify
from inheritance_custody_finality_rust228 import qualify as qualify_228

RECEIPT_FIELDS = {"schema","custodian_id","checkpoint_sha256",
                  "prior_receipt_sha256","challenge_sha256","sequence"}
SIGNED_FIELDS = {"receipt","public_key_pem","signature_b64"}

def receipt(custodian_id, checkpoint_sha256, prior_receipt_sha256,
            challenge_sha256, sequence):
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("INVALID_RUST229_CUSTODIAN_ID")
    if type(sequence) is not int or sequence < 1:
        raise ValueError("INVALID_RUST229_RECEIPT_SEQUENCE")
    for tag,value in (("HEAD",checkpoint_sha256),("PARENT",prior_receipt_sha256),
                      ("CHALLENGE",challenge_sha256)):
        _hash(value,"RUST229_"+tag)
    return {"schema":"rust229-surviving-custodian-receipt-v1",
            "custodian_id":custodian_id,"checkpoint_sha256":checkpoint_sha256,
            "prior_receipt_sha256":prior_receipt_sha256,
            "challenge_sha256":challenge_sha256,"sequence":sequence}

def qualify(rust228_args, signed_receipts, external_receipt_pins,
            custodian_key_roots, unavailable_custodians=(),
            consumed_challenges=(), required_survivors=2):
    old = qualify_228(**rust228_args)
    if (type(required_survivors) is not int or required_survivors < 2 or
        not isinstance(signed_receipts,list) or
        not isinstance(external_receipt_pins,dict) or
        not isinstance(custodian_key_roots,dict) or
        not isinstance(unavailable_custodians,(list,tuple,set)) or
        not isinstance(consumed_challenges,(list,tuple,set))):
        raise ValueError("INVALID_RUST229_RECONCILIATION_INPUT")
    unavailable=set(unavailable_custodians)
    if len(unavailable)!=len(unavailable_custodians):
        raise ValueError("DUPLICATE_RUST229_UNAVAILABLE_CUSTODIAN")
    for c in consumed_challenges:
        _hash(c,"RUST229_CONSUMED_CHALLENGE")
    used_challenges=set(consumed_challenges)
    seen=set()
    verified=[]
    for signed in signed_receipts:
        if not isinstance(signed,dict) or set(signed)!=SIGNED_FIELDS:
            raise ValueError("INVALID_RUST229_SIGNED_RECEIPT")
        doc=signed["receipt"]
        if not isinstance(doc,dict) or set(doc)!=RECEIPT_FIELDS:
            raise ValueError("INVALID_RUST229_RECEIPT")
        expected=receipt(doc["custodian_id"],doc["checkpoint_sha256"],
                         doc["prior_receipt_sha256"],doc["challenge_sha256"],
                         doc["sequence"])
        if doc!=expected:
            raise ValueError("NONCANONICAL_RUST229_RECEIPT")
        wid=doc["custodian_id"]
        if wid in seen:
            raise ValueError("DUPLICATE_RUST229_CUSTODIAN_RECEIPT")
        seen.add(wid)
        if wid not in custodian_key_roots:
            raise ValueError("UNKNOWN_RUST229_CUSTODIAN")
        key_pin=custodian_key_roots[wid]
        _hash(key_pin,"RUST229_CUSTODIAN_KEY")
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("INVALID_RUST229_PUBLIC_KEY")
        _verify(canonical(doc),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),key_pin)
        if doc["challenge_sha256"] in used_challenges:
            raise ValueError("REPLAYED_RUST229_SURVIVAL_CHALLENGE")
        used_challenges.add(doc["challenge_sha256"])
        verified.append({"custodian_id":wid,
                         "receipt_sha256":digest(doc),
                         "checkpoint_sha256":doc["checkpoint_sha256"],
                         "sequence":doc["sequence"],
                         "offline":wid in unavailable})
    surviving=[r for r in verified if not r["offline"]]
    frozen_head=rust228_args["fixed_external_head"]
    if old["status"]!="HOLD_RUST228_INDEPENDENT_CUSTODY_UNPROVEN":
        status="HOLD_RUST229_PREDECESSOR_NOT_QUALIFIED"
    elif not unavailable.issubset(custodian_key_roots):
        status="HOLD_RUST229_UNKNOWN_OUTAGE"
    elif any(r["checkpoint_sha256"]!=frozen_head for r in verified):
        status="HOLD_RUST229_CHECKPOINT_CONFLICT"
    elif any(r["custodian_id"] not in external_receipt_pins or
             r["receipt_sha256"]!=external_receipt_pins[r["custodian_id"]]
             for r in verified):
        status="HOLD_RUST229_EXTERNAL_RECEIPT_CONFLICT"
    elif len(surviving)<required_survivors:
        status="HOLD_RUST229_INSUFFICIENT_SURVIVORS"
    elif set(external_receipt_pins)-seen:
        status="HOLD_RUST229_MISSING_HISTORICAL_CUSTODIANS"
    else:
        status="HOLD_RUST229_INDEPENDENT_SURVIVAL_UNPROVEN"
    return {"status":status,"rust228_status":old["status"],
            "receipts":verified,"surviving_custodians":
                sorted(r["custodian_id"] for r in surviving),
            "unavailable_custodians":sorted(unavailable),
            "independent_custody_verified":False,
            "recovery_authorized":False,"replacement_authorized":False,
            "active_successors":[]}
