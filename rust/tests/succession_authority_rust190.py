#!/usr/bin/env python3
"""RUST-190: dual-key authenticated succession; disputed claims never select a winner.

Local key pins and dual signatures authenticate bytes and key possession, not
legal authority or independent custody. A preexisting outside intent pin is
required for protection against coordinated re-signing.
"""
import hashlib
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from custodian_rejoin_rust189 import _verified

INTENT_KEYS={"schema","stable_id","prior_checkpoint_sha256","absence_head_sha256",
             "old_key_sha256","new_key_sha256","replacement_custodian_id",
             "run_id","nonce_sha256"}
CLAIM_KEYS={"intent","old_signature","new_signature","old_public_pem","new_public_pem",
            "replacement_claim","trusted_intent_pin"}

def intent(stable_id,prior_checkpoint_sha256,absence_head_sha256,old_key_sha256,
           new_key_sha256,replacement_custodian_id,run_id,nonce_sha256):
    if not all(isinstance(x,str) and x.strip() for x in (stable_id,replacement_custodian_id)):
        raise ValueError("INVALID_SUCCESSION_IDENTITY")
    if not isinstance(run_id,str) or not run_id.isascii() or not run_id.isdigit() or run_id.startswith("0"):
        raise ValueError("INVALID_SUCCESSION_RUN")
    for label,v in (("PRIOR",prior_checkpoint_sha256),("ABSENCE",absence_head_sha256),
                    ("OLD",old_key_sha256),("NEW",new_key_sha256),("NONCE",nonce_sha256)):
        _hash(v,label)
    if old_key_sha256==new_key_sha256:
        raise ValueError("SAME_KEY_SUCCESSION")
    return {"schema":"rust190-succession-v1","stable_id":stable_id,
            "prior_checkpoint_sha256":prior_checkpoint_sha256,
            "absence_head_sha256":absence_head_sha256,"old_key_sha256":old_key_sha256,
            "new_key_sha256":new_key_sha256,"replacement_custodian_id":replacement_custodian_id,
            "run_id":run_id,"nonce_sha256":nonce_sha256}

def verify_succession(claim,prior_claim,absence_claim,registry,stable_id,pinned_prior):
    if not isinstance(claim,dict) or set(claim)!=CLAIM_KEYS:
        raise ValueError("INVALID_SUCCESSION_CLAIM")
    doc=claim["intent"]
    if not isinstance(doc,dict) or set(doc)!=INTENT_KEYS:
        raise ValueError("INVALID_SUCCESSION_SCHEMA")
    expected=intent(**{k:doc[k] for k in
                       ("stable_id","prior_checkpoint_sha256","absence_head_sha256",
                        "old_key_sha256","new_key_sha256","replacement_custodian_id",
                        "run_id","nonce_sha256")})
    if doc!=expected or stable_id!=doc["stable_id"]:
        raise ValueError("INVALID_SUCCESSION_IDENTITY")
    if not isinstance(registry,dict) or stable_id not in registry.get("identities",{}):
        raise ValueError("UNREGISTERED_SUCCESSION_IDENTITY")
    # Authenticate the old, absence-window and replacement checkpoints too;
    # signing an intent alone must not bless an unsigned successor document.
    _verified(prior_claim)
    _verified(absence_claim)
    _verified(claim["replacement_claim"])
    prior=prior_claim["document"]
    absent=absence_claim["document"]
    newclaim=claim["replacement_claim"]
    new=newclaim["document"]
    actual_prior=hashlib.sha256(canonical(prior)).hexdigest()
    if actual_prior!=pinned_prior or doc["prior_checkpoint_sha256"]!=pinned_prior:
        raise ValueError("PRIOR_CHECKPOINT_CONFLICT")
    if doc["absence_head_sha256"]!=absent["head_sha256"]:
        raise ValueError("ABSENCE_HEAD_CONFLICT")
    if doc["old_key_sha256"]!=prior_claim["trusted_key_sha256"] or doc["new_key_sha256"]!=newclaim["trusted_key_sha256"]:
        raise ValueError("SUCCESSION_KEY_SUBSTITUTION")
    if new["custodian_id"]!=doc["replacement_custodian_id"] or new["parent_checkpoint_sha256"]!=pinned_prior:
        raise ValueError("SUCCESSION_ANCESTRY_OR_CUSTODIAN_CONFLICT")
    if new["head_sha256"]!=absent["head_sha256"] or new["records"]!=absent["records"]:
        raise ValueError("ABSENCE_HISTORY_REWRITE")
    if newclaim["public_key_pem"]!=claim["new_public_pem"] or prior_claim["public_key_pem"]!=claim["old_public_pem"]:
        raise ValueError("SUCCESSION_PUBLIC_KEY_SUBSTITUTION")
    payload=canonical(doc)
    digest=hashlib.sha256(payload).hexdigest()
    pin=claim["trusted_intent_pin"]
    if pin is not None:
        _hash(pin,"SUCCESSION_INTENT_PIN")
        if digest!=pin:
            raise ValueError("FIXED_SUCCESSION_INTENT_CONFLICT")
    for signer,sig,key,keypin in ((0,claim["old_signature"],claim["old_public_pem"],doc["old_key_sha256"]),
                                 (1,claim["new_signature"],claim["new_public_pem"],doc["new_key_sha256"])):
        if not isinstance(key,str):
            raise ValueError("INVALID_SUCCESSION_PUBLIC_KEY")
        _verify(payload,sig,key.encode("ascii"),keypin)
    return {"stable_id":stable_id,"intent_sha256":digest,
            "replacement_custodian_id":new["custodian_id"],
            "replacement_key_sha256":doc["new_key_sha256"],
            "dual_signatures_valid":True,"independent_custody_verified":False}

def arbitrate_successions(claims,prior_claim,absence_claim,registry,stable_id,pinned_prior):
    if not isinstance(claims,list) or not claims:
        raise ValueError("MISSING_SUCCESSION_CLAIMS")
    validated=[]
    observed=set()
    for claim in claims:
        record=verify_succession(claim,prior_claim,absence_claim,registry,stable_id,pinned_prior)
        if record["intent_sha256"] in observed:
            raise ValueError("REPLAYED_SUCCESSION_INTENT")
        observed.add(record["intent_sha256"])
        validated.append(record)
    return {"status":"HOLD_CONTESTED_SIGNED_SUCCESSIONS" if len(validated)>1 else "HOLD_SUCCESSION_AUTHORITY_UNVERIFIED",
            "claims":validated,"stable_identity_votes":1,
            "selected_successor":None,"historical_forks_retained":True,
            "external_authority_verified":False,"independent_custody_verified":False,
            "succession_finality_verified":False}
