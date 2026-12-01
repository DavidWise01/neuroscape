#!/usr/bin/env python3
"""RUST-248: independently pinned consumption acknowledgments and crash ambiguity.

This reconciles a locally durable RUST-247 challenge register against signed
external highwater statements. It does not contact external custodians; frozen
pins and key roots are inputs, not evidence that controllers are independent.
No status grants recovery, rejoin, replacement, or successor activation.
"""
from pathlib import Path
from collections import defaultdict
from key_rotation_rust182 import _verify
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from rejoin_challenge_consumption_rust247 import inspect,GENESIS

FIELDS={"schema","custodian_id","generation","consumption_head_sha256",
        "minority_checkpoint_sha256","previous_external_sha256","challenge_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}

def _hex(value,name):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST248_INVALID_"+name)

def acknowledgment(custodian_id,generation,consumption_head_sha256,
                   minority_checkpoint_sha256,previous_external_sha256,
                   challenge_sha256):
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST248_INVALID_CUSTODIAN")
    if type(generation) is not int or generation<1:
        raise ValueError("RUST248_INVALID_GENERATION")
    for label,value in (("CONSUMPTION_HEAD",consumption_head_sha256),
                        ("MINORITY_CHECKPOINT",minority_checkpoint_sha256),
                        ("EXTERNAL_PARENT",previous_external_sha256),
                        ("CHALLENGE",challenge_sha256)):
        _hex(value,label)
    return {"schema":"rust248-external-consumption-anchor-v1",
            "custodian_id":custodian_id,"generation":generation,
            "consumption_head_sha256":consumption_head_sha256,
            "minority_checkpoint_sha256":minority_checkpoint_sha256,
            "previous_external_sha256":previous_external_sha256,
            "challenge_sha256":challenge_sha256}

def reconcile(local_path,expected_generation,expected_local_head,
              frozen_minority_checkpoint,external_signed_acks,
              witness_key_roots,frozen_external_ack_pins,
              previous_external_sha256=GENESIS,
              previously_consumed_ack_challenges=(),required=3):
    for label,value in (("EXPECTED_HEAD",expected_local_head),
                        ("MINORITY",frozen_minority_checkpoint),
                        ("PARENT",previous_external_sha256)):
        _hex(value,label)
    if (type(expected_generation) is not int or expected_generation<1 or
        type(required) is not int or required<3 or
        not isinstance(external_signed_acks,list) or
        not isinstance(witness_key_roots,dict) or
        not isinstance(frozen_external_ack_pins,dict) or
        not isinstance(previously_consumed_ack_challenges,(list,tuple,set))):
        raise ValueError("RUST248_INVALID_INPUT")
    used=set(previously_consumed_ack_challenges)
    for value in used:_hex(value,"PRECONSUMED_ACK")
    local_error=None
    try:
        local=inspect(Path(local_path))
    except (ValueError,OSError) as exc:
        local=None;local_error=str(exc)
    signed=[];seen=set();keys=set();branches=defaultdict(list)
    for envelope in external_signed_acks:
        if not isinstance(envelope,dict) or set(envelope)!=SIGNED:
            raise ValueError("RUST248_INVALID_SIGNED_ACK")
        doc=envelope["statement"]
        if not isinstance(doc,dict) or set(doc)!=FIELDS:
            raise ValueError("RUST248_INVALID_ACK")
        rebuilt=acknowledgment(doc["custodian_id"],doc["generation"],
                             doc["consumption_head_sha256"],
                             doc["minority_checkpoint_sha256"],
                             doc["previous_external_sha256"],
                             doc["challenge_sha256"])
        if rebuilt!=doc:raise ValueError("RUST248_NONCANONICAL_ACK")
        wid=doc["custodian_id"]
        if wid in seen or wid not in witness_key_roots:
            raise ValueError("RUST248_DUPLICATE_OR_UNKNOWN_WITNESS")
        seen.add(wid)
        pin=witness_key_roots[wid];_hex(pin,"SIGNING_ROOT")
        if pin in keys:raise ValueError("RUST248_SHARED_SIGNING_ROOT")
        keys.add(pin)
        if doc["challenge_sha256"] in used:
            raise ValueError("RUST248_REPLAYED_ACK_CHALLENGE")
        used.add(doc["challenge_sha256"])
        if not isinstance(envelope["public_key_pem"],str):
            raise ValueError("RUST248_INVALID_PUBLIC_KEY")
        _verify(canonical(doc),envelope["signature_b64"],
                envelope["public_key_pem"].encode("ascii"),pin)
        receipt_pin=sha(canonical(doc))
        signed.append({"custodian_id":wid,"generation":doc["generation"],
                       "consumption_head_sha256":doc["consumption_head_sha256"],
                       "minority_checkpoint_sha256":doc["minority_checkpoint_sha256"],
                       "previous_external_sha256":doc["previous_external_sha256"],
                       "receipt_sha256":receipt_pin})
        branches[doc["consumption_head_sha256"]].append(wid)
    for pin in frozen_external_ack_pins.values():_hex(pin,"FROZEN_ACK")
    forks=[{"head_sha256":h,"custodians":sorted(v)}
           for h,v in sorted(branches.items())]
    minority_preserved=(local is not None and
                        bool(local["entries"]) and
                        local["entries"][-1]["original_checkpoint_sha256"]==
                        frozen_minority_checkpoint)
    if local_error is not None:
        status="HOLD_RUST248_LOCAL_MISSING_OR_CORRUPT"
    elif local["generation"]!=expected_generation or local["head_sha256"]!=expected_local_head:
        status="HOLD_RUST248_LOCAL_ROLLBACK_OR_CRASH_AMBIGUITY"
    elif not minority_preserved:
        status="HOLD_RUST248_MINORITY_HISTORY_CONFLICT"
    elif not signed:
        status="HOLD_RUST248_LOCAL_ONLY_EXTERNAL_ACK_MISSING"
    elif len(branches)>1 or expected_local_head not in branches:
        status="HOLD_RUST248_SPLIT_BRAIN_EXTERNAL_ACK"
    elif any(x["minority_checkpoint_sha256"]!=frozen_minority_checkpoint for x in signed):
        status="HOLD_RUST248_EXTERNAL_MINORITY_REWRITE"
    elif any(x["generation"]!=expected_generation or
             x["previous_external_sha256"]!=previous_external_sha256 for x in signed):
        status="HOLD_RUST248_ACK_ANCESTRY_CONFLICT"
    elif len(signed)<required:
        status="HOLD_RUST248_INSUFFICIENT_EXTERNAL_ACKS"
    elif set(frozen_external_ack_pins)!=seen:
        status="HOLD_RUST248_MISSING_HISTORICAL_ACK_PINS"
    elif any(frozen_external_ack_pins[x["custodian_id"]]!=x["receipt_sha256"]
             for x in signed):
        status="HOLD_RUST248_COORDINATED_REPIN_DETECTED"
    else:
        status="HOLD_RUST248_INDEPENDENT_ACK_CUSTODY_UNPROVEN"
    return {"status":status,"signed_acknowledgments":signed,
            "competing_external_histories":forks,
            "local_generation":None if local is None else local["generation"],
            "local_head_sha256":None if local is None else local["head_sha256"],
            "historical_minority_preserved":minority_preserved,
            "independent_custody_verified":False,
            "external_atomicity_verified":False,
            "recovery_authorized":False,"rejoin_authorized":False,
            "successor_authorized":False,"replacement_authorized":False,
            "active_successors":[]}
