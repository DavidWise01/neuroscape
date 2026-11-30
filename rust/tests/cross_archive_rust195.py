#!/usr/bin/env python3
"""RUST-195 — cross-archive recovery against fixed, signed external-claim inputs.

Three distinct pinned Ed25519 keys attest to the SAME canonical snapshot
commitment. A fixed outside commitment digest guards against coordinated
replacement; it must have been retained beyond the attacker's control.
Witness labels, separate files and distinct signing keys do not prove
independent human, machine or organizational custody. Conflicting signed
claims remain visible on HOLD, never silently choose a winning branch.
"""
import hashlib
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from evidence_archive_rust194 import load_archive,replay_archive

ANCHOR_FIELDS={"schema","namespace","records","epoch_head_sha256",
               "archive_sha256","nonce_sha256"}
CLAIM_FIELDS={"anchor","custodian_id","public_key_pem","key_sha256","signature_b64"}
SCHEMA="rust195-archive-anchor-v1"

def anchor(namespace,records,epoch_head_sha256,archive_sha256,nonce_sha256):
    if not isinstance(namespace,str) or not namespace.strip():
        raise ValueError("INVALID_ANCHOR_NAMESPACE")
    if type(records) is not int or records<0:
        raise ValueError("INVALID_ANCHOR_RECORD_COUNT")
    for name,value in (("HEAD",epoch_head_sha256),("ARCHIVE",archive_sha256),
                       ("NONCE",nonce_sha256)):
        _hash(value,name)
    return {"schema":SCHEMA,"namespace":namespace,"records":records,
            "epoch_head_sha256":epoch_head_sha256,
            "archive_sha256":archive_sha256,"nonce_sha256":nonce_sha256}

def archive_digest(records):
    if not isinstance(records,list):
        raise ValueError("INVALID_ARCHIVE_COMMITMENT_INPUT")
    return hashlib.sha256(canonical(records)).hexdigest()

def reconcile_archive_claims(claims,trusted_keys,required=3,external_anchor_sha256=None):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(trusted_keys,dict) or len(trusted_keys)<required:
        raise ValueError("INSUFFICIENT_TRUSTED_KEYS")
    if not isinstance(claims,list) or len(claims)<required:
        raise ValueError("INSUFFICIENT_ARCHIVE_CLAIMS")
    if external_anchor_sha256 is not None:
        _hash(external_anchor_sha256,"OUTSIDE_ANCHOR")
    seen=set();used_keys=set();observed=[];branches={}
    for claim in claims:
        if not isinstance(claim,dict) or set(claim)!=CLAIM_FIELDS:
            raise ValueError("INVALID_ARCHIVE_CLAIM")
        cid=claim["custodian_id"]
        if not isinstance(cid,str) or cid not in trusted_keys or cid in seen:
            raise ValueError("UNREGISTERED_OR_DUPLICATE_ARCHIVE_CUSTODIAN")
        expected_key=trusted_keys[cid]
        _hash(expected_key,"TRUSTED_ARCHIVE_KEY")
        if expected_key in used_keys:
            raise ValueError("REUSED_CUSTODIAN_KEY")
        if claim["key_sha256"]!=expected_key:
            raise ValueError("ARCHIVE_KEY_SUBSTITUTION")
        a=claim["anchor"]
        if not isinstance(a,dict) or set(a)!=ANCHOR_FIELDS:
            raise ValueError("INVALID_ARCHIVE_ANCHOR_SCHEMA")
        canon=anchor(a["namespace"],a["records"],a["epoch_head_sha256"],
                     a["archive_sha256"],a["nonce_sha256"])
        if a!=canon:
            raise ValueError("NONCANONICAL_ARCHIVE_ANCHOR")
        if not isinstance(claim["public_key_pem"],str):
            raise ValueError("INVALID_ARCHIVE_PUBLIC_KEY")
        payload=canonical(a)
        digest=hashlib.sha256(payload).hexdigest()
        _verify(payload,claim["signature_b64"],claim["public_key_pem"].encode("ascii"),expected_key)
        seen.add(cid);used_keys.add(expected_key)
        observed.append({"custodian_id":cid,"key_sha256":expected_key,
                         "anchor_sha256":digest,"archive_sha256":a["archive_sha256"],
                         "epoch_head_sha256":a["epoch_head_sha256"]})
        branch=branches.setdefault(digest,{"anchor":a,"anchor_sha256":digest,"custodians":[]})
        branch["custodians"].append(cid)
    represented=[{**v,"custodians":sorted(v["custodians"])}
                 for _,v in sorted(branches.items())]
    conflict=len(represented)>1
    selected=represented[0] if not conflict and len(represented[0]["custodians"])>=required else None
    outside_match=selected is not None and external_anchor_sha256==selected["anchor_sha256"]
    if conflict:
        status="HOLD_SIGNED_CROSS_ARCHIVE_SPLIT_BRAIN"
    elif not selected:
        status="HOLD_NO_ARCHIVE_QUORUM"
    elif external_anchor_sha256 is None:
        status="HOLD_MISSING_INDEPENDENT_ANCHOR"
    elif not outside_match:
        status="HOLD_OUTSIDE_ANCHOR_CONFLICT"
    else:
        status="HOLD_SIGNED_ARCHIVE_AGREEMENT_CUSTODY_UNVERIFIED"
    return {"status":status,"branches":represented,"observations":observed,
            "candidate":selected if outside_match and not conflict else None,
            "required":required,"external_digest_matched":bool(outside_match),
            "witness_independence_verified":False,"succession_finality_verified":False}

def reconcile_local_archive(path,claims,trusted_keys,required=3,external_anchor_sha256=None):
    result=reconcile_archive_claims(claims,trusted_keys,required,external_anchor_sha256)
    candidate=result["candidate"]
    if candidate is None:
        result["local_archive_matches"]=False
        return result
    records=load_archive(path)
    a=candidate["anchor"]
    # Replay every original historical signature BEFORE accepting digest parity.
    replay_archive(records,a["epoch_head_sha256"])
    if len(records)!=a["records"] or archive_digest(records)!=a["archive_sha256"]:
        raise ValueError("SIGNED_ARCHIVE_CONTENT_MISMATCH")
    result["local_archive_matches"]=True
    result["historical_signatures_reverified"]=True
    return result
