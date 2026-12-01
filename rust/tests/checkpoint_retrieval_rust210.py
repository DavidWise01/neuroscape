#!/usr/bin/env python3
"""RUST-210: direct HTTPS signed checkpoint acquisition and external pin parity.

All endpoint receipts must be retrieved verbatim, pin-matched to an independently
held raw-body SHA256, and validated by RUST-209 against pre-pinned Ed25519 keys.
A successful HTTPS retrieval or three distinct hosts does NOT independently
prove custodial separation; retrieval fixture injection is labeled explicitly.
This module never authorizes recovery, changes remote state, or asserts finality.
"""
import hashlib
import json
from publication_acquisition_rust204 import _url,https_fetch,MAX_BYTES
from issuer_checkpoint_rust209 import observe_archive,CLAIM_KEYS
from key_rotation_rust182 import _hash

def retrieve_claims(sources,body_pins,fetch=None,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(sources,dict) or not isinstance(body_pins,dict) or set(sources)!=set(body_pins) or len(sources)<required:
        raise ValueError("INCOMPLETE_EXTERNAL_CHECKPOINT_SOURCES")
    if len(set(sources.values()))!=len(sources):
        raise ValueError("DUPLICATE_CHECKPOINT_URL")
    actual_fetch=https_fetch if fetch is None else fetch
    claims=[];observed=[]
    for custodian,url in sorted(sources.items()):
        _url(url)
        _hash(body_pins[custodian],"EXTERNALLY_PINNED_BODY")
        result=actual_fetch(url)
        if not isinstance(result,dict) or set(result)!={"body","url","status","content_type"}:
            raise ValueError("INVALID_CHECKPOINT_HTTP_RESPONSE")
        if result["status"]!=200 or result["url"]!=url:
            raise ValueError("CHECKPOINT_REDIRECT_OR_STATUS")
        raw=result["body"]
        if not isinstance(raw,bytes) or len(raw)>MAX_BYTES:
            raise ValueError("CHECKPOINT_RESPONSE_SIZE")
        if "application/json" not in str(result["content_type"]).lower():
            raise ValueError("CHECKPOINT_CONTENT_TYPE")
        raw_hash=hashlib.sha256(raw).hexdigest()
        if raw_hash!=body_pins[custodian]:
            raise ValueError("FIXED_CHECKPOINT_BODY_PIN_CONFLICT")
        try:
            claim=json.loads(raw.decode("utf-8"))
        except (ValueError,UnicodeError) as exc:
            raise ValueError("CHECKPOINT_BODY_NOT_JSON") from exc
        if not isinstance(claim,dict) or set(claim)!=CLAIM_KEYS:
            raise ValueError("INVALID_FETCHED_CHECKPOINT_CLAIM")
        if claim["custodian_id"]!=custodian:
            raise ValueError("CHECKPOINT_SOURCE_IDENTITY_SWAP")
        claims.append(claim)
        observed.append({"custodian_id":custodian,"source_url":url,
            "retrieved_body_sha256":raw_hash,"retrieved_bytes":len(raw),
            "mode":"direct-https" if fetch is None else "injected-fixture",
            "independent_control_verified":False})
    return {"claims":claims,"observations":observed,
            "live_https_retrieval":fetch is None,
            "independent_custody_verified":False}

def reconcile_live_checkpoint(path,sources,body_pins,key_pins,checkpoint_pin,
                              prior_checkpoint_pin,fetch=None,required=3):
    retrieved=retrieve_claims(sources,body_pins,fetch,required)
    audited=observe_archive(path,retrieved["claims"],key_pins,
                            checkpoint_pin,prior_checkpoint_pin,required)
    audited["acquisition_receipts"]=retrieved["observations"]
    audited["live_https_retrieval"]=retrieved["live_https_retrieval"]
    audited["independent_custody_verified"]=False
    audited["recovery_authorized"]=False
    return audited
