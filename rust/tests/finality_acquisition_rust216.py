#!/usr/bin/env python3
"""RUST-216 — bounded HTTPS acquisition of pinned succession finality.

External finality witness claims are obtained with direct HTTPS transport,
per-source raw-body pins and exact response receipts. They are then replayed
through RUST-215's signed multi-epoch verifier. Real HTTPS is opt-in, CI
uses injected fixtures; neither multiple hosts nor signed pins demonstrate
independent beneficial control. No successor activation or recovery.
"""
import hashlib
import json
from publication_acquisition_rust204 import _url,https_fetch,MAX_BYTES
from key_rotation_rust182 import _hash
from succession_finality_rust215 import qualify_finality,CLAIM_FIELDS

def acquire_finality(sources,body_pins,fetch=None,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if (not isinstance(sources,dict) or not isinstance(body_pins,dict) or
        len(sources)<required or set(sources)!=set(body_pins)):
        raise ValueError("INCOMPLETE_FINALITY_SOURCE_REGISTRY")
    if len(set(sources.values()))!=len(sources):
        raise ValueError("DUPLICATE_FINALITY_SOURCE_URL")
    received=[];receipts=[]
    transport=https_fetch if fetch is None else fetch
    for wid,url in sorted(sources.items()):
        _url(url)
        _hash(body_pins[wid],"FIXED_FINALITY_BODY_PIN")
        result=transport(url)
        if not isinstance(result,dict) or set(result)!={"body","url","status","content_type"}:
            raise ValueError("INVALID_FINALITY_HTTP_RESPONSE")
        if result["status"]!=200 or result["url"]!=url:
            raise ValueError("FINALITY_REDIRECT_OR_BAD_STATUS")
        body=result["body"]
        if not isinstance(body,bytes) or len(body)>MAX_BYTES:
            raise ValueError("FINALITY_RESPONSE_SIZE_CEILING")
        if "application/json" not in str(result["content_type"]).lower():
            raise ValueError("FINALITY_RESPONSE_NOT_JSON_CONTENT_TYPE")
        computed=hashlib.sha256(body).hexdigest()
        if computed!=body_pins[wid]:
            raise ValueError("FIXED_FINALITY_RESPONSE_BODY_CONFLICT")
        try:
            claim=json.loads(body.decode("utf-8"))
        except (UnicodeError,ValueError) as exc:
            raise ValueError("INVALID_FINALITY_BODY_JSON") from exc
        if not isinstance(claim,dict) or set(claim)!=CLAIM_FIELDS:
            raise ValueError("INVALID_ACQUIRED_FINALITY_CLAIM")
        if claim["witness_id"]!=wid:
            raise ValueError("FINALITY_SOURCE_WITNESS_SUBSTITUTION")
        received.append(claim)
        receipts.append({"witness_id":wid,"source_url":url,
                         "retrieved_body_sha256":computed,"retrieved_bytes":len(body),
                         "http_status":200,
                         "retrieval_mode":"direct-https" if fetch is None else "injected-fixture",
                         "independent_control_verified":False})
    return {"claims":received,"observations":receipts,
            "live_https_retrieval":fetch is None,
            "independent_custody_verified":False}

def reconcile_finality(sessions,session_head,checkpoint_pin,epochs,epoch_head,
                       sources,body_pins,trust_roots,finality_pin,prior_finality_pin,
                       fetch=None,required=3):
    fetched=acquire_finality(sources,body_pins,fetch,required)
    result=qualify_finality(sessions,session_head,checkpoint_pin,epochs,epoch_head,
                            fetched["claims"],trust_roots,finality_pin,
                            prior_finality_pin,required)
    result["acquisition_receipts"]=fetched["observations"]
    result["live_https_retrieval"]=fetched["live_https_retrieval"]
    result["independent_custody_verified"]=False
    result["active_successors"]=[]
    result["replacement_authorized"]=False
    result["recovery_authorized"]=False
    return result
