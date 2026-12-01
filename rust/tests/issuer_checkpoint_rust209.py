#!/usr/bin/env python3
"""RUST-209 — signed durable issuer checkpoint reconciliation, always HOLD.

The historical RUST-208 evidence archive is replayed with original Ed25519
signatures; checkpoint claims are independently key-pinned by the caller.
A fixed outside checkpoint digest and fixed preceding checkpoint are required.
Distinct signatures are not proof of separately governed custody. No live
external acquisition and no authority-granting action are performed.
"""
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from durable_issuer_rust208 import load,replay
from publication_sessions_rust205 import digest

DOCUMENT_KEYS={"schema","namespace","evidence_sha256","consumption_head_sha256",
    "batch_count","previous_checkpoint_sha256","epoch"}
CLAIM_KEYS={"checkpoint","custodian_id","public_key_pem","signature_b64"}

def checkpoint(namespace,evidence_sha256,consumption_head_sha256,
               batch_count,previous_checkpoint_sha256,epoch):
    if not isinstance(namespace,str) or not namespace.strip():
        raise ValueError("INVALID_ISSUER_CHECKPOINT_NAMESPACE")
    for label,value in (("EVIDENCE",evidence_sha256),
             ("CONSUMPTION",consumption_head_sha256),
             ("PREDECESSOR",previous_checkpoint_sha256)):
        _hash(value,label)
    if type(batch_count) is not int or batch_count<1 or type(epoch) is not int or epoch<1:
        raise ValueError("INVALID_ISSUER_CHECKPOINT_EPOCH")
    return {"schema":"rust209-issuer-checkpoint-v1","namespace":namespace,
            "evidence_sha256":evidence_sha256,
            "consumption_head_sha256":consumption_head_sha256,
            "batch_count":batch_count,
            "previous_checkpoint_sha256":previous_checkpoint_sha256,
            "epoch":epoch}

def qualify_claims(claims,trust_roots,external_pin,prior_pin,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    _hash(external_pin,"EXTERNAL_ISSUER_CHECKPOINT")
    _hash(prior_pin,"PREVIOUS_ISSUER_CHECKPOINT")
    if not isinstance(claims,list) or not isinstance(trust_roots,dict) or len(trust_roots)<required:
        raise ValueError("INVALID_ISSUER_CHECKPOINT_CUSTODY")
    if len(claims)<required:
        raise ValueError("INSUFFICIENT_ISSUER_CHECKPOINT_CLAIMS")
    seen=set();keys=set();groups={}
    for claim in claims:
        if not isinstance(claim,dict) or set(claim)!=CLAIM_KEYS:
            raise ValueError("INVALID_ISSUER_CHECKPOINT_CLAIM")
        name=claim["custodian_id"]
        if not isinstance(name,str) or name in seen or name not in trust_roots:
            raise ValueError("DUPLICATE_OR_UNTRUSTED_ISSUER_CUSTODIAN")
        key_pin=trust_roots[name]
        _hash(key_pin,"CUSTODIAN_KEY")
        if key_pin in keys:
            raise ValueError("REUSED_ISSUER_CUSTODIAN_SIGNER")
        doc=claim["checkpoint"]
        if not isinstance(doc,dict) or set(doc)!=DOCUMENT_KEYS:
            raise ValueError("INVALID_ISSUER_CHECKPOINT_DOCUMENT")
        rebuilt=checkpoint(**{k:doc[k] for k in (
            "namespace","evidence_sha256","consumption_head_sha256",
            "batch_count","previous_checkpoint_sha256","epoch")})
        if doc!=rebuilt:
            raise ValueError("NONCANONICAL_ISSUER_CHECKPOINT")
        if doc["previous_checkpoint_sha256"]!=prior_pin:
            raise ValueError("ISSUER_CHECKPOINT_ANCESTRY_CONFLICT")
        if not isinstance(claim["public_key_pem"],str):
            raise ValueError("INVALID_ISSUER_CUSTODIAN_KEY")
        _verify(canonical(doc),claim["signature_b64"],
                claim["public_key_pem"].encode("ascii"),key_pin)
        seen.add(name);keys.add(key_pin)
        doc_hash=digest(doc)
        groups.setdefault(doc_hash,{"checkpoint":doc,
              "checkpoint_sha256":doc_hash,"custodians":[]})["custodians"].append(name)
    branches=[{**b,"custodians":sorted(b["custodians"])}
              for _,b in sorted(groups.items())]
    if len(branches)>1:
        status="HOLD_CONFLICTING_SIGNED_ISSUER_CHECKPOINTS"
        chosen=None
    else:
        chosen=branches[0]
        if chosen["checkpoint_sha256"]!=external_pin:
            status="HOLD_EXTERNALLY_PINNED_ISSUER_CHECKPOINT_CONFLICT"
            chosen=None
        else:
            status="HOLD_ISSUER_CHECKPOINT_PARITY_INDEPENDENCE_UNVERIFIED"
    return {"status":status,"branches":branches,"candidate":chosen,
            "fixed_checkpoint_matches":chosen is not None,
            "external_custody_independence_verified":False,
            "recovery_authorized":False}

def observe_archive(path,claims,trust_roots,external_pin,prior_pin,required=3):
    result=qualify_claims(claims,trust_roots,external_pin,prior_pin,required)
    result["archive_signature_replay_verified"]=False
    if result["candidate"] is None:
        return result
    doc=result["candidate"]["checkpoint"]
    rows=load(path)
    replay(rows,doc["consumption_head_sha256"])
    if len(rows)!=doc["batch_count"] or digest(rows)!=doc["evidence_sha256"]:
        raise ValueError("EXTERNALLY_PINNED_ISSUER_ARCHIVE_CONFLICT")
    result["archive_signature_replay_verified"]=True
    return result
