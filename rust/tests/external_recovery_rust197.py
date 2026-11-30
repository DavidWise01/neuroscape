#!/usr/bin/env python3
"""RUST-197: replay-resistant external recovery receipts and provenance qualification.

Receipt signatures prove control of registered private keys, not separate
administrative custody. The caller must supply fixed independent prior pins;
a single controller changing the registry, pins and archive defeats local
consistency checks. Missing quorum and every disputed branch remain HOLD.
"""
import hashlib
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from custody_survivability_rust196 import qualify_custody,observe_custody_recovery

RECEIPT_KEYS={"schema","custodian_id","controller_id","domain_id",
              "anchor_sha256","recovery_epoch","previous_receipt_sha256","nonce_sha256"}
ATTEST_KEYS={"receipt","public_key_pem","signature_b64"}
SCHEMA="rust197-external-recovery-v1"
GENESIS="0"*64

def receipt(custodian_id,controller_id,domain_id,anchor_sha256,
            recovery_epoch,previous_receipt_sha256,nonce_sha256):
    if any(not isinstance(x,str) or not x.strip() for x in
           (custodian_id,controller_id,domain_id)):
        raise ValueError("INVALID_RECOVERY_IDENTITY")
    for name,value in (("ANCHOR",anchor_sha256),("PRIOR_RECEIPT",previous_receipt_sha256),
                       ("NONCE",nonce_sha256)):
        _hash(value,name)
    if type(recovery_epoch) is not int or recovery_epoch<1:
        raise ValueError("INVALID_RECOVERY_EPOCH")
    if recovery_epoch==1 and previous_receipt_sha256!=GENESIS:
        raise ValueError("INVALID_RECOVERY_GENESIS")
    return {"schema":SCHEMA,"custodian_id":custodian_id,
            "controller_id":controller_id,"domain_id":domain_id,
            "anchor_sha256":anchor_sha256,"recovery_epoch":recovery_epoch,
            "previous_receipt_sha256":previous_receipt_sha256,
            "nonce_sha256":nonce_sha256}

def verify_receipts(attestations,registry,prior_pins,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(registry,dict) or not isinstance(registry.get("witnesses"),dict):
        raise ValueError("INVALID_CUSTODY_REGISTRY")
    if not isinstance(prior_pins,dict) or set(prior_pins)!=set(registry["witnesses"]):
        raise ValueError("MISSING_INDEPENDENT_PRIOR_PINS")
    for cid,pin in prior_pins.items():
        _hash(pin,"INDEPENDENT_PRIOR_PIN")
    if not isinstance(attestations,list):
        raise ValueError("INVALID_RECOVERY_RECEIPTS")
    seen=set();nonces=set();verified=[];distinct={}
    for item in attestations:
        if not isinstance(item,dict) or set(item)!=ATTEST_KEYS:
            raise ValueError("INVALID_RECOVERY_ATTESTATION")
        document=item["receipt"]
        if not isinstance(document,dict) or set(document)!=RECEIPT_KEYS:
            raise ValueError("INVALID_RECOVERY_RECEIPT_SCHEMA")
        expected=receipt(**{k:document[k] for k in ("custodian_id","controller_id",
                     "domain_id","anchor_sha256","recovery_epoch",
                     "previous_receipt_sha256","nonce_sha256")})
        if document!=expected:
            raise ValueError("NONCANONICAL_RECOVERY_RECEIPT")
        cid=document["custodian_id"]
        if cid not in registry["witnesses"] or cid in seen:
            raise ValueError("DUPLICATE_OR_UNREGISTERED_RECOVERY_WITNESS")
        metadata=registry["witnesses"][cid]
        if (document["controller_id"]!=metadata["controller_id"] or
            document["domain_id"]!=metadata["domain_id"]):
            raise ValueError("CUSTODY_PROVENANCE_REGISTRY_MISMATCH")
        if document["anchor_sha256"]!=metadata["anchor_sha256"]:
            raise ValueError("RECOVERY_ANCHOR_SUBSTITUTION")
        if document["previous_receipt_sha256"]!=prior_pins[cid]:
            raise ValueError("RECOVERY_RECEIPT_PIN_CONFLICT")
        if document["nonce_sha256"] in nonces:
            raise ValueError("REPLAYED_RECOVERY_NONCE")
        if not isinstance(item["public_key_pem"],str):
            raise ValueError("INVALID_RECOVERY_PUBLIC_KEY")
        payload=canonical(document)
        _verify(payload,item["signature_b64"],item["public_key_pem"].encode("ascii"),
                metadata["key_sha256"])
        seen.add(cid);nonces.add(document["nonce_sha256"])
        eligible=not metadata["compromised"]
        row={"custodian_id":cid,"receipt_sha256":hashlib.sha256(payload).hexdigest(),
             "anchor_sha256":document["anchor_sha256"],
             "controller_id":document["controller_id"],"domain_id":document["domain_id"],
             "eligible":eligible,"epoch":document["recovery_epoch"]}
        verified.append(row)
        key=(document["anchor_sha256"],document["recovery_epoch"])
        distinct.setdefault(key,[]).append(row)
    branches=[]
    for (anchor_digest,epoch),group in sorted(distinct.items()):
        eligible=[x for x in group if x["eligible"]]
        branches.append({"anchor_sha256":anchor_digest,"epoch":epoch,
                         "witnesses":sorted(x["custodian_id"] for x in group),
                         "eligible":len(eligible),
                         "claimed_controllers":len({x["controller_id"] for x in eligible}),
                         "claimed_domains":len({x["domain_id"] for x in eligible})})
    matched=[b for b in branches if b["eligible"]>=required and
             b["claimed_controllers"]>=required and b["claimed_domains"]>=required]
    if len(branches)>1:
        state="HOLD_CONFLICTING_SIGNED_RECOVERY_RECEIPTS"
    elif len(matched)!=1:
        state="HOLD_INSUFFICIENT_RECOVERY_RECEIPTS"
    else:
        state="HOLD_RECOVERY_RECEIPT_QUORUM_PROVENANCE_UNVERIFIED"
    return {"status":state,"verified_receipts":verified,"branches":branches,
            "missing":sorted(set(prior_pins)-seen),
            "candidate":matched[0] if len(branches)==1 and len(matched)==1 else None,
            "independent_custody_verified":False,"recovery_authorized":False,
            "succession_finality_verified":False}

def observe_external_recovery(path,archive_claims,attestations,registry,prior_pins,required=3):
    signed=verify_receipts(attestations,registry,prior_pins,required)
    signed["archive_replay_verified"]=False
    if signed["candidate"] is None:
        return signed
    archive=qualify_custody(archive_claims,registry,required)
    if archive["candidate"] is None or archive["candidate"]["anchor_sha256"]!=signed["candidate"]["anchor_sha256"]:
        signed["status"]="HOLD_ARCHIVE_RECEIPT_QUORUM_CONFLICT"
        return signed
    observed=observe_custody_recovery(path,archive_claims,registry,required)
    signed["archive_replay_verified"]=bool(observed["local_archive_matches"])
    signed["recovery_authorized"]=False
    return signed
