#!/usr/bin/env python3
"""RUST-211 — fixed-pinned multi-session checkpoint acquisition custody replay.

Sessions retain full RUST-210 acquisition observations, precise checkpoint
body hashes, source URLs, and the supplied trust-root commitments. The chain
and its final head must match a pin kept outside the mutable transcript.
Each new acquisition replays complete RUST-208 signed evidence through RUST-209.
Changing the evidence AND all caller-owned pins remains undetectable locally.
No independent beneficial custody or recovery authority is inferred.
"""
from key_rotation_rust182 import _hash
from publication_sessions_rust205 import digest
from checkpoint_retrieval_rust210 import reconcile_live_checkpoint

RECEIPT_KEYS={"schema","session_id","sequence","previous_sha256","checkpoint_sha256",
              "sources","body_pins","key_pins","observations","transport_mode",
              "session_sha256"}
GENESIS="0"*64

def session_receipt(session_id,sequence,previous_sha256,checkpoint_sha256,
                    sources,body_pins,key_pins,observations,transport_mode):
    if not isinstance(session_id,str) or not session_id.strip():
        raise ValueError("INVALID_CUSTODY_SESSION_ID")
    if type(sequence) is not int or sequence<1:
        raise ValueError("INVALID_CUSTODY_SESSION_SEQUENCE")
    _hash(previous_sha256,"CUSTODY_SESSION_PARENT")
    _hash(checkpoint_sha256,"CUSTODY_CHECKPOINT")
    if not isinstance(sources,dict) or len(sources)<3 or not isinstance(body_pins,dict) or not isinstance(key_pins,dict):
        raise ValueError("INVALID_CUSTODY_SESSION_REGISTRY")
    if set(sources)!=set(body_pins) or set(sources)!=set(key_pins):
        raise ValueError("INCOMPLETE_CUSTODY_SESSION_PINS")
    for v in body_pins.values():_hash(v,"BODY_PIN")
    for v in key_pins.values():_hash(v,"KEY_PIN")
    if transport_mode not in ("direct-https","injected-fixture"):
        raise ValueError("INVALID_CUSTODY_TRANSPORT_MODE")
    if not isinstance(observations,list) or set(sources)!={o.get("custodian_id") for o in observations if isinstance(o,dict)}:
        raise ValueError("INCOMPLETE_CUSTODY_SESSION_OBSERVATIONS")
    body={"schema":"rust211-custody-session-v1","session_id":session_id,
          "sequence":sequence,"previous_sha256":previous_sha256,
          "checkpoint_sha256":checkpoint_sha256,"sources":sources,
          "body_pins":body_pins,"key_pins":key_pins,
          "observations":observations,"transport_mode":transport_mode}
    return {**body,"session_sha256":digest(body)}

def audit_sessions(sessions,fixed_head,required=3):
    _hash(fixed_head,"FIXED_CUSTODY_SESSION_HEAD")
    if not isinstance(sessions,list) or len(sessions)<2:
        raise ValueError("MISSING_CROSS_SESSION_CUSTODY_HISTORY")
    previous=GENESIS;seen=set();baseline=None
    for index,record in enumerate(sessions):
        if not isinstance(record,dict) or set(record)!=RECEIPT_KEYS:
            raise ValueError("INVALID_CUSTODY_SESSION_RECORD")
        if record["session_id"] in seen:
            raise ValueError("REUSED_CUSTODY_SESSION_ID")
        seen.add(record["session_id"])
        if record["sequence"]!=index+1 or record["previous_sha256"]!=previous:
            raise ValueError("BROKEN_CUSTODY_SESSION_ANCESTRY")
        rebuilt=session_receipt(**{k:record[k] for k in (
            "session_id","sequence","previous_sha256","checkpoint_sha256",
            "sources","body_pins","key_pins","observations","transport_mode")})
        if rebuilt!=record:
            raise ValueError("CUSTODY_SESSION_RECEIPT_TAMPER")
        if len(record["sources"])<required:
            raise ValueError("INSUFFICIENT_CUSTODY_SOURCES")
        for obs in record["observations"]:
            cid=obs["custodian_id"]
            if obs.get("source_url")!=record["sources"][cid] or obs.get("retrieved_body_sha256")!=record["body_pins"][cid] or obs.get("mode")!=record["transport_mode"]:
                raise ValueError("ACQUISITION_RECEIPT_SOURCE_OR_PIN_CONFLICT")
        policy={"sources":record["sources"],"body_pins":record["body_pins"],
                "key_pins":record["key_pins"],"checkpoint_sha256":record["checkpoint_sha256"]}
        if baseline is not None and policy!=baseline:
            raise ValueError("CUSTODY_POLICY_REPIN_BETWEEN_SESSIONS")
        baseline=policy;previous=record["session_sha256"]
    if previous!=fixed_head:
        raise ValueError("FIXED_CUSTODY_SESSION_HEAD_CONFLICT")
    return {"status":"HOLD_CROSS_SESSION_CUSTODY_INDEPENDENCE_UNVERIFIED",
            "sessions":len(sessions),"head_sha256":previous,
            "historical_policy_consistent":True,
            "independently_retrieved_evidence_verified":False,
            "independent_custody_verified":False,"recovery_authorized":False}

def acquire_and_reconcile(path,session_id,sequence,previous_sha256,
                          sources,body_pins,key_pins,checkpoint_pin,prior_checkpoint_pin,
                          fetch=None,required=3):
    checked=reconcile_live_checkpoint(path,sources,body_pins,key_pins,
                                      checkpoint_pin,prior_checkpoint_pin,fetch,required)
    if not checked.get("archive_signature_replay_verified"):
        return {"status":checked["status"],"receipt":None,"recovery_authorized":False}
    mode="direct-https" if fetch is None else "injected-fixture"
    receipt=session_receipt(session_id,sequence,previous_sha256,checkpoint_pin,
                           sources,body_pins,key_pins,checked["acquisition_receipts"],mode)
    return {"status":"HOLD_ACQUIRED_SIGNED_CHECKPOINT_NO_EXTERNAL_FINALITY",
            "receipt":receipt,"historical_signatures_reverified":True,
            "live_https_retrieval":fetch is None,
            "independent_custody_verified":False,"recovery_authorized":False}
