#!/usr/bin/env python3
"""RUST-242: temporal revocation cutoffs and frozen successor receipts.

A revocation effective at sequence N leaves earlier valid signed evidence
readable, while rejecting all new authority from the revoked key at N or later.
Revocations and the external receipt pins must predate the replay being checked.
Observation-only: never grants successor activation, custody or recovery.
"""
from pinned_endpoint_identity_rust239 import identity,canonical
from external_receipt_acquisition_rust238 import sha
from key_rotation_rust182 import _verify
from historical_rotation_survival_rust241 import receipt, GENESIS

REVOCATION_FIELDS={"schema","key_sha256","effective_sequence","previous_revocation_sha256","challenge_sha256"}
SIGNED_FIELDS={"statement","public_key_pem","signature_b64"}

def _hex(v):
    if not isinstance(v,str) or len(v)!=64 or any(x not in "0123456789abcdef" for x in v):
        raise ValueError("RUST242_INVALID_DIGEST")

def revocation(key_sha256,effective_sequence,previous_revocation_sha256,challenge_sha256):
    _hex(key_sha256);_hex(previous_revocation_sha256);_hex(challenge_sha256)
    if type(effective_sequence) is not int or effective_sequence<1:
        raise ValueError("RUST242_INVALID_EFFECTIVE_SEQUENCE")
    return {"schema":"rust242-temporal-revocation-v1","key_sha256":key_sha256,
            "effective_sequence":effective_sequence,
            "previous_revocation_sha256":previous_revocation_sha256,
            "challenge_sha256":challenge_sha256}

def qualify(identity_history,signed_receipts,signed_revocations,
            revoker_key_pin,frozen_identity_pins,frozen_receipt_pins,
            frozen_revocation_pins,consumed_challenges=()):
    _hex(revoker_key_pin)
    if any(not isinstance(x,list) for x in (identity_history,signed_receipts,signed_revocations)):
        raise ValueError("RUST242_INVALID_HISTORY")
    if any(not isinstance(x,dict) for x in (frozen_identity_pins,frozen_receipt_pins,frozen_revocation_pins)):
        raise ValueError("RUST242_INVALID_FROZEN_PINS")
    if not isinstance(consumed_challenges,(list,tuple,set)):
        raise ValueError("RUST242_INVALID_CHALLENGE_REGISTER")
    used=set(consumed_challenges)
    for c in used:_hex(c)
    identities={};previous=GENESIS;owner=None
    for i,manifest in enumerate(identity_history,1):
        if not isinstance(manifest,dict):
            raise ValueError("RUST242_INVALID_IDENTITY")
        doc=identity(**{k:manifest[k] for k in (
            "custodian_id","endpoint_url","witness_key_pin","allowed_peer_ip",
            "identity_epoch","valid_until","prior_identity_sha256")})
        if doc!=manifest or doc["identity_epoch"]!=i:
            raise ValueError("RUST242_IDENTITY_EPOCH_CONFLICT")
        if owner is None:owner=doc["custodian_id"]
        if doc["custodian_id"]!=owner or doc["prior_identity_sha256"]!=previous:
            raise ValueError("RUST242_IDENTITY_ANCESTRY_CONFLICT")
        previous=sha(canonical(doc));identities[previous]=doc
    if set(frozen_identity_pins)!={str(i) for i in range(1,len(identity_history)+1)} or any(
            frozen_identity_pins[str(i)]!=sha(canonical(x))
            for i,x in enumerate(identity_history,1)):
        return _hold("HOLD_RUST242_IDENTITY_PIN_CONFLICT",[])
    cutoffs={};previous_revocation=GENESIS;revocation_log=[]
    for i,signed in enumerate(signed_revocations,1):
        if not isinstance(signed,dict) or set(signed)!=SIGNED_FIELDS:
            raise ValueError("RUST242_INVALID_SIGNED_REVOCATION")
        doc=signed["statement"]
        if not isinstance(doc,dict) or set(doc)!=REVOCATION_FIELDS:
            raise ValueError("RUST242_INVALID_REVOCATION")
        expected=revocation(doc["key_sha256"],doc["effective_sequence"],
                            doc["previous_revocation_sha256"],doc["challenge_sha256"])
        if expected!=doc or doc["previous_revocation_sha256"]!=previous_revocation:
            raise ValueError("RUST242_REVOCATION_ANCESTRY_CONFLICT")
        if doc["challenge_sha256"] in used:
            raise ValueError("RUST242_REPLAYED_REVOCATION_CHALLENGE")
        used.add(doc["challenge_sha256"])
        if doc["key_sha256"] in cutoffs:
            raise ValueError("RUST242_DUPLICATE_REVOCATION")
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST242_INVALID_REVOCATION_KEY")
        _verify(canonical(doc),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),revoker_key_pin)
        cutoffs[doc["key_sha256"]]=doc["effective_sequence"]
        previous_revocation=sha(canonical(doc))
        revocation_log.append({"sequence":i,"receipt_sha256":previous_revocation,
                               "key_sha256":doc["key_sha256"],
                               "effective_sequence":doc["effective_sequence"]})
    if set(frozen_revocation_pins)!={str(i) for i in range(1,len(revocation_log)+1)} or any(
            frozen_revocation_pins[str(r["sequence"])]!=r["receipt_sha256"] for r in revocation_log):
        return _hold("HOLD_RUST242_REVOCATION_PIN_CONFLICT",[])
    seen=[];previous_receipt=GENESIS
    for index,signed in enumerate(signed_receipts,1):
        if not isinstance(signed,dict) or set(signed)!=SIGNED_FIELDS:
            raise ValueError("RUST242_INVALID_SIGNED_RECEIPT")
        doc=signed["statement"]
        if not isinstance(doc,dict):
            raise ValueError("RUST242_INVALID_RECEIPT")
        expected=receipt(doc["custodian_id"],doc["sequence"],doc["identity_sha256"],
                         doc["prior_receipt_sha256"],doc["challenge_sha256"])
        if doc!=expected or doc["sequence"]!=index or doc["prior_receipt_sha256"]!=previous_receipt:
            raise ValueError("RUST242_RECEIPT_ANCESTRY_CONFLICT")
        if doc["identity_sha256"] not in identities or doc["custodian_id"]!=owner:
            raise ValueError("RUST242_UNKNOWN_IDENTITY")
        if doc["challenge_sha256"] in used:
            raise ValueError("RUST242_REPLAYED_SESSION_CHALLENGE")
        used.add(doc["challenge_sha256"])
        key=identities[doc["identity_sha256"]]["witness_key_pin"]
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST242_INVALID_RECEIPT_KEY")
        _verify(canonical(doc),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),key)
        previous_receipt=sha(canonical(doc))
        seen.append({"sequence":index,"receipt_sha256":previous_receipt,
                     "key_sha256":key,"revocation_applies":key in cutoffs and index>=cutoffs[key],
                     "identity_sha256":doc["identity_sha256"]})
    if set(frozen_receipt_pins)!={str(i) for i in range(1,len(seen)+1)} or any(
            frozen_receipt_pins[str(r["sequence"])]!=r["receipt_sha256"] for r in seen):
        return _hold("HOLD_RUST242_EXTERNAL_RECEIPT_PIN_CONFLICT",seen)
    if any(r["revocation_applies"] for r in seen):
        status="HOLD_RUST242_POST_REVOCATION_AUTHORITY_REJECTED"
    elif not seen or seen[-1]["identity_sha256"]!=previous:
        status="HOLD_RUST242_SUCCESSOR_COMMITMENT_MISSING"
    else:
        status="HOLD_RUST242_INDEPENDENT_SUCCESSOR_CUSTODY_UNPROVEN"
    result=_hold(status,seen)
    result["revocations"]=revocation_log
    return result

def _hold(status,seen):
    return {"status":status,"observed_receipts":seen,
            "historical_evidence_preserved":True,
            "independent_custody_verified":False,"recovery_authorized":False,
            "rotation_authorized":False,"active_successors":[]}
