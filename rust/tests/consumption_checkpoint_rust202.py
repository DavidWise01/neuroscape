#!/usr/bin/env python3
"""RUST-202: separately pinned multi-signer consumption evidence checkpoints.

Checks signed claims over the exact RUST-201 archive bytes (canonical JSON)
and a fixed outside commitment. All signed conflicting claims are retained
on HOLD. Distinct signing keys do NOT establish independent control. This
module performs no network custody operation and never grants finality.
"""
import hashlib
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from consumption_evidence_rust201 import load,replay

DOC_KEYS={"schema","namespace","batches","head_sha256","archive_sha256",
          "previous_checkpoint_sha256","checkpoint_epoch"}
CLAIM_KEYS={"checkpoint","witness_id","public_key_pem","signature_b64"}

def digest(obj):return hashlib.sha256(canonical(obj)).hexdigest()

def checkpoint(namespace,batches,head_sha256,archive_sha256,
               previous_checkpoint_sha256,checkpoint_epoch):
    if not isinstance(namespace,str) or not namespace.strip():
        raise ValueError("INVALID_CHECKPOINT_NAMESPACE")
    if type(batches) is not int or batches<0:
        raise ValueError("INVALID_CHECKPOINT_BATCHES")
    if type(checkpoint_epoch) is not int or checkpoint_epoch<1:
        raise ValueError("INVALID_CHECKPOINT_EPOCH")
    for label,value in (("HEAD",head_sha256),("ARCHIVE",archive_sha256),
                        ("PARENT",previous_checkpoint_sha256)):
        _hash(value,label)
    return {"schema":"rust202-consumption-checkpoint-v1",
            "namespace":namespace,"batches":batches,"head_sha256":head_sha256,
            "archive_sha256":archive_sha256,
            "previous_checkpoint_sha256":previous_checkpoint_sha256,
            "checkpoint_epoch":checkpoint_epoch}

def verify_checkpoint_claims(claims,trusted,external_pin,prior_checkpoint_pin,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    _hash(external_pin,"EXTERNAL_CHECKPOINT")
    _hash(prior_checkpoint_pin,"PRIOR_CHECKPOINT")
    if not isinstance(trusted,dict) or len(trusted)<required:
        raise ValueError("INSUFFICIENT_TRUSTED_WITNESSES")
    if not isinstance(claims,list) or len(claims)<required:
        raise ValueError("INSUFFICIENT_CHECKPOINT_CLAIMS")
    seen=set();keys=set();branches={}
    for claim in claims:
        if not isinstance(claim,dict) or set(claim)!=CLAIM_KEYS:
            raise ValueError("INVALID_CHECKPOINT_CLAIM")
        cid=claim["witness_id"]
        if not isinstance(cid,str) or cid in seen or cid not in trusted:
            raise ValueError("DUPLICATE_OR_UNKNOWN_CHECKPOINT_WITNESS")
        if trusted[cid] in keys:
            raise ValueError("REUSED_CHECKPOINT_SIGNER_KEY")
        signed=claim["checkpoint"]
        if not isinstance(signed,dict) or set(signed)!=DOC_KEYS:
            raise ValueError("INVALID_CHECKPOINT_SCHEMA")
        expected=checkpoint(**{key:signed[key] for key in (
            "namespace","batches","head_sha256","archive_sha256",
            "previous_checkpoint_sha256","checkpoint_epoch")})
        if signed!=expected:raise ValueError("NONCANONICAL_CHECKPOINT")
        if signed["previous_checkpoint_sha256"]!=prior_checkpoint_pin:
            raise ValueError("CHECKPOINT_ANCESTRY_CONFLICT")
        if not isinstance(claim["public_key_pem"],str):
            raise ValueError("INVALID_CHECKPOINT_PUBLIC_KEY")
        _verify(canonical(signed),claim["signature_b64"],
                claim["public_key_pem"].encode("ascii"),trusted[cid])
        seen.add(cid);keys.add(trusted[cid])
        sha=digest(signed)
        v=branches.setdefault(sha,{"checkpoint":signed,"checkpoint_sha256":sha,
                                   "witnesses":[]})
        v["witnesses"].append(cid)
    groups=[{**v,"witnesses":sorted(v["witnesses"])}
             for _,v in sorted(branches.items())]
    conflict=len(groups)>1
    selected=groups[0] if not conflict and len(groups[0]["witnesses"])>=required else None
    pinned=selected is not None and selected["checkpoint_sha256"]==external_pin
    if conflict:state="HOLD_SIGNED_CHECKPOINT_SPLIT_BRAIN"
    elif not selected:state="HOLD_INSUFFICIENT_CHECKPOINT_AGREEMENT"
    elif not pinned:state="HOLD_FIXED_OUTSIDE_CHECKPOINT_CONFLICT"
    else:state="HOLD_SIGNED_CHECKPOINT_PARITY_INDEPENDENCE_UNPROVEN"
    return {"status":state,"branches":groups,
            "candidate":selected if pinned and not conflict else None,
            "outside_pin_matched":bool(pinned),
            "independent_custody_verified":False,"recovery_authorized":False}

def observe_checkpoint(path,claims,trusted,external_pin,prior_checkpoint_pin,
                       required=3):
    outcome=verify_checkpoint_claims(claims,trusted,external_pin,
                                      prior_checkpoint_pin,required)
    outcome["archive_verified"]=False
    if outcome["candidate"] is None:return outcome
    doc=outcome["candidate"]["checkpoint"]
    archive=load(path)
    replay(archive,doc["head_sha256"])
    if len(archive)!=doc["batches"] or digest(archive)!=doc["archive_sha256"]:
        raise ValueError("CHECKPOINT_ARCHIVE_PARITY_CONFLICT")
    outcome["archive_verified"]=True
    outcome["historical_signatures_reverified"]=True
    return outcome
