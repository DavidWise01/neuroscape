#!/usr/bin/env python3
"""RUST-235 — durable issuance-consumption replay and externally pinned highwater.

Observation-only. This pure verifier replays records supplied by a caller; it
does NOT persist data, guarantee atomic transactions, or establish independent
custody. A preexisting independently retained outside pin is essential.
"""
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash
from inheritance_custody_issuance_rust234 import qualify as qualify_234

RECORD_FIELDS={"schema","sequence","prior_receipt_sha256","issuance_sha256",
               "challenge_sha256","custodian_id","action"}
ACTIONS={"CONSUME"}

def consumption(sequence,prior_receipt_sha256,issuance_sha256,
                challenge_sha256,custodian_id,action="CONSUME"):
    if type(sequence) is not int or sequence<1:
        raise ValueError("RUST235_INVALID_SEQUENCE")
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST235_INVALID_CUSTODIAN")
    if action not in ACTIONS:
        raise ValueError("RUST235_INVALID_ACTION")
    for label,value in (("PARENT",prior_receipt_sha256),
                        ("ISSUANCE",issuance_sha256),
                        ("CHALLENGE",challenge_sha256)):
        _hash(value,"RUST235_"+label)
    return {"schema":"rust235-consumption-ledger-v1","sequence":sequence,
            "prior_receipt_sha256":prior_receipt_sha256,
            "issuance_sha256":issuance_sha256,
            "challenge_sha256":challenge_sha256,
            "custodian_id":custodian_id,"action":action}

def qualify(rust234_args,ledger,frozen_external_head,
            externally_retained_receipt_pins,prior_ledger_pin="0"*64,
            prior_consumed_challenges=()):
    upstream=qualify_234(**rust234_args)
    _hash(frozen_external_head,"RUST235_FROZEN_OUTSIDE_HEAD")
    _hash(prior_ledger_pin,"RUST235_PREVIOUS_HEAD")
    if (not isinstance(ledger,list) or not ledger or
        not isinstance(externally_retained_receipt_pins,dict) or
        not isinstance(prior_consumed_challenges,(list,tuple,set))):
        raise ValueError("RUST235_INVALID_LEDGER")
    issued={}
    for statement in rust234_args["signed_issuances"]:
        doc=statement["statement"]
        issued[doc["challenge_sha256"]]={
            "issuance_sha256":digest(doc),"custodian_id":doc["custodian_id"]}
    consumed=set(prior_consumed_challenges)
    for challenge in consumed:_hash(challenge,"RUST235_PRECONSUMED_CHALLENGE")
    previous=prior_ledger_pin
    observations=[]
    for index,entry in enumerate(ledger,1):
        if not isinstance(entry,dict) or set(entry)!=RECORD_FIELDS:
            raise ValueError("RUST235_INVALID_RECEIPT")
        rebuilt=consumption(entry["sequence"],entry["prior_receipt_sha256"],
                            entry["issuance_sha256"],entry["challenge_sha256"],
                            entry["custodian_id"],entry["action"])
        if entry!=rebuilt or entry["sequence"]!=index or entry["prior_receipt_sha256"]!=previous:
            raise ValueError("RUST235_LEDGER_ANCESTRY_CONFLICT")
        challenge=entry["challenge_sha256"]
        if challenge in consumed:
            raise ValueError("RUST235_CHALLENGE_ALREADY_CONSUMED")
        if challenge not in issued:
            raise ValueError("RUST235_UNISSUED_CHALLENGE")
        expected=issued[challenge]
        if (entry["issuance_sha256"]!=expected["issuance_sha256"] or
            entry["custodian_id"]!=expected["custodian_id"]):
            raise ValueError("RUST235_ISSUANCE_BINDING_CONFLICT")
        consumed.add(challenge)
        previous=digest(entry)
        observations.append({"sequence":index,"receipt_sha256":previous,
                             "challenge_sha256":challenge})
    for pin in externally_retained_receipt_pins.values():
        _hash(pin,"RUST235_EXTERNAL_RECEIPT_PIN")
    if upstream["status"]!="HOLD_RUST234_INDEPENDENT_ISSUER_CONTROL_UNPROVEN":
        status="HOLD_RUST235_PREDECESSOR_UNQUALIFIED"
    elif previous!=frozen_external_head:
        status="HOLD_RUST235_EXTERNAL_HIGHWATER_CONFLICT"
    elif set(externally_retained_receipt_pins)!={str(i) for i in range(1,len(ledger)+1)}:
        status="HOLD_RUST235_INCOMPLETE_HISTORICAL_PINS"
    elif any(externally_retained_receipt_pins[str(x["sequence"])]!=x["receipt_sha256"]
             for x in observations):
        status="HOLD_RUST235_REWRITTEN_HISTORICAL_RECEIPT"
    else:
        status="HOLD_RUST235_DURABILITY_AND_CUSTODY_UNPROVEN"
    return {"status":status,"rust234_status":upstream["status"],
            "consumption_receipts":observations,
            "consumed_challenges":sorted(consumed),
            "external_head_sha256":frozen_external_head,
            "durable_storage_verified":False,"independent_custody_verified":False,
            "recovery_authorized":False,"replacement_authorized":False,
            "active_successors":[]}
