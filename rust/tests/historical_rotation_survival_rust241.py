#!/usr/bin/env python3
"""RUST-241: historical key survival, revocation, cross-session identity replay.

Observation-only. A valid dual signature on a successor transition does not
prove independent custody. Historical pins and revocations are caller-retained
trust roots and MUST predate the candidate replay.
"""
from pinned_endpoint_identity_rust239 import identity,canonical
from external_receipt_acquisition_rust238 import sha
from key_rotation_rust182 import _verify

GENESIS="0"*64
FIELDS={"schema","custodian_id","sequence","identity_sha256",
        "prior_receipt_sha256","challenge_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}

def _hash(value,label):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST241_INVALID_"+label)

def receipt(custodian_id,sequence,identity_sha256,prior_receipt_sha256,challenge_sha256):
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST241_INVALID_CUSTODIAN")
    if type(sequence) is not int or sequence<1:
        raise ValueError("RUST241_INVALID_SEQUENCE")
    for name,val in (("IDENTITY",identity_sha256),("PARENT",prior_receipt_sha256),
                     ("CHALLENGE",challenge_sha256)):
        _hash(val,name)
    return {"schema":"rust241-cross-session-identity-v1",
            "custodian_id":custodian_id,"sequence":sequence,
            "identity_sha256":identity_sha256,
            "prior_receipt_sha256":prior_receipt_sha256,
            "challenge_sha256":challenge_sha256}

def qualify(identity_history,signed_receipts,frozen_identity_pins,
            frozen_receipt_pins,revoked_key_pins,consumed_challenges=()):
    if (not isinstance(identity_history,list) or not identity_history or
        not isinstance(signed_receipts,list) or
        not isinstance(frozen_identity_pins,dict) or
        not isinstance(frozen_receipt_pins,dict) or
        not isinstance(revoked_key_pins,(list,tuple,set)) or
        not isinstance(consumed_challenges,(list,tuple,set))):
        raise ValueError("RUST241_INVALID_REPLAY_INPUT")
    revoked=set(revoked_key_pins);used=set(consumed_challenges)
    for k in revoked:_hash(k,"REVOKED_KEY")
    for c in used:_hash(c,"CONSUMED_CHALLENGE")
    history={};previous=GENESIS;custodian=None
    for i,manifest in enumerate(identity_history,1):
        if not isinstance(manifest,dict):
            raise ValueError("RUST241_INVALID_HISTORICAL_IDENTITY")
        doc=identity(**{k:manifest[k] for k in (
            "custodian_id","endpoint_url","witness_key_pin","allowed_peer_ip",
            "identity_epoch","valid_until","prior_identity_sha256")})
        if doc!=manifest or doc["identity_epoch"]!=i:
            raise ValueError("RUST241_IDENTITY_EPOCH_CONFLICT")
        if custodian is None:custodian=doc["custodian_id"]
        if doc["custodian_id"]!=custodian or doc["prior_identity_sha256"]!=previous:
            raise ValueError("RUST241_IDENTITY_ANCESTRY_CONFLICT")
        identity_hash=sha(canonical(doc))
        history[identity_hash]=doc
        previous=identity_hash
    for pin in frozen_identity_pins.values():_hash(pin,"FROZEN_IDENTITY")
    for pin in frozen_receipt_pins.values():_hash(pin,"FROZEN_RECEIPT")
    if set(frozen_identity_pins)!={str(i) for i in range(1,len(history)+1)}:
        historical_status="HOLD_RUST241_MISSING_IDENTITY_PINS"
    elif any(frozen_identity_pins[str(i)]!=sha(canonical(d))
             for i,d in enumerate(identity_history,1)):
        historical_status="HOLD_RUST241_REPLACED_IDENTITY"
    else:
        historical_status=None
    records=[];seen=set();parent=GENESIS
    for i,signed in enumerate(signed_receipts,1):
        if not isinstance(signed,dict) or set(signed)!=SIGNED:
            raise ValueError("RUST241_INVALID_SIGNED_RECEIPT")
        doc=signed["statement"]
        if not isinstance(doc,dict) or set(doc)!=FIELDS:
            raise ValueError("RUST241_INVALID_RECEIPT")
        expected=receipt(doc["custodian_id"],doc["sequence"],
                         doc["identity_sha256"],doc["prior_receipt_sha256"],
                         doc["challenge_sha256"])
        if doc!=expected or doc["sequence"]!=i or doc["prior_receipt_sha256"]!=parent:
            raise ValueError("RUST241_RECEIPT_ANCESTRY_CONFLICT")
        if doc["custodian_id"]!=custodian or doc["identity_sha256"] not in history:
            raise ValueError("RUST241_UNKNOWN_HISTORICAL_IDENTITY")
        if doc["challenge_sha256"] in used:
            raise ValueError("RUST241_CONSUMED_CHALLENGE_REPLAY")
        used.add(doc["challenge_sha256"])
        key=history[doc["identity_sha256"]]["witness_key_pin"]
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST241_INVALID_PUBLIC_KEY")
        _verify(canonical(doc),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),key)
        parent=sha(canonical(doc))
        seen.add(doc["identity_sha256"])
        records.append({"sequence":i,"receipt_sha256":parent,
                        "identity_sha256":doc["identity_sha256"],
                        "revoked_key_at_replay":key in revoked})
    if historical_status:
        status=historical_status
    elif any(r["revoked_key_at_replay"] for r in records):
        status="HOLD_RUST241_REVOKED_HISTORICAL_KEY"
    elif set(frozen_receipt_pins)!={str(i) for i in range(1,len(records)+1)}:
        status="HOLD_RUST241_MISSING_RECEIPT_PINS"
    elif any(frozen_receipt_pins[str(r["sequence"])]!=r["receipt_sha256"]
             for r in records):
        status="HOLD_RUST241_HISTORICAL_REPIN_DETECTED"
    elif not signed_receipts:
        status="HOLD_RUST241_NO_SESSION_EVIDENCE"
    elif records[-1]["identity_sha256"]!=previous:
        status="HOLD_RUST241_SUCCESSOR_NOT_OBSERVED"
    else:
        status="HOLD_RUST241_INDEPENDENT_ROTATION_CUSTODY_UNPROVEN"
    return {"status":status,"historical_receipts":records,
            "frozen_identity_head":previous,
            "revoked_key_pins":sorted(revoked),
            "independent_custody_verified":False,
            "rotation_authorized":False,"recovery_authorized":False,
            "active_successors":[]}
