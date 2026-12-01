#!/usr/bin/env python3
"""RUST-217 — hash-linked finality acquisition history with frozen witness policy.

Each acquisition replays signed RUST-215 finality and RUST-214 epoch ancestry.
History receipts preserve exact HTTPS source URL, body SHA-256, pinned public
key, checkpoint and epoch heads. A fixed final session digest must be retained
outside the mutable history. Local synchronized repinning of both history and
outside pins cannot be detected. No custody independence or recovery authority.
"""
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash
from finality_acquisition_rust216 import reconcile_finality

GENESIS="0"*64
FIELDS={"schema","session_id","sequence","previous_sha256","finality_pin",
        "epoch_head","custody_session_head","checkpoint_pin","sources",
        "body_pins","witness_key_pins","observations","retrieval_mode",
        "finality_branches","session_sha256"}

def acquisition_receipt(session_id,sequence,previous_sha256,finality_pin,
                        epoch_head,custody_session_head,checkpoint_pin,sources,
                        body_pins,witness_key_pins,observations,retrieval_mode,
                        finality_branches):
    if not isinstance(session_id,str) or not session_id.strip():
        raise ValueError("INVALID_FINALITY_SESSION_ID")
    if type(sequence) is not int or sequence<1:
        raise ValueError("INVALID_FINALITY_SESSION_SEQUENCE")
    for name,val in (("PARENT",previous_sha256),("FINALITY",finality_pin),
                     ("EPOCH_HEAD",epoch_head),("CUSTODY_HEAD",custody_session_head),
                     ("CHECKPOINT",checkpoint_pin)):
        _hash(val,name)
    if (not isinstance(sources,dict) or not isinstance(body_pins,dict) or
        not isinstance(witness_key_pins,dict) or len(sources)<3 or
        set(sources)!=set(body_pins) or set(sources)!=set(witness_key_pins)):
        raise ValueError("INVALID_FINALITY_SESSION_REGISTRY")
    for pinned in [*body_pins.values(),*witness_key_pins.values()]:
        _hash(pinned,"FINALITY_SESSION_POLICY")
    if retrieval_mode not in ("direct-https","injected-fixture"):
        raise ValueError("INVALID_FINALITY_RETRIEVAL_MODE")
    if not isinstance(observations,list) or len(observations)!=len(sources):
        raise ValueError("INCOMPLETE_FINALITY_SESSION_OBSERVATIONS")
    if not isinstance(finality_branches,list) or not finality_branches:
        raise ValueError("MISSING_FINALITY_SESSION_BRANCHES")
    body={"schema":"rust217-finality-session-v1","session_id":session_id,
          "sequence":sequence,"previous_sha256":previous_sha256,
          "finality_pin":finality_pin,"epoch_head":epoch_head,
          "custody_session_head":custody_session_head,
          "checkpoint_pin":checkpoint_pin,"sources":sources,
          "body_pins":body_pins,"witness_key_pins":witness_key_pins,
          "observations":observations,"retrieval_mode":retrieval_mode,
          "finality_branches":finality_branches}
    return {**body,"session_sha256":digest(body)}

def audit_history(receipts,fixed_head,required=3):
    _hash(fixed_head,"FROZEN_FINALITY_SESSION_HEAD")
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(receipts,list) or len(receipts)<2:
        raise ValueError("INSUFFICIENT_FINALITY_SESSION_HISTORY")
    previous=GENESIS;session_ids=set();policy=None;branch_history=[]
    for i,receipt in enumerate(receipts):
        if not isinstance(receipt,dict) or set(receipt)!=FIELDS:
            raise ValueError("INVALID_FINALITY_SESSION_RECEIPT")
        if receipt["session_id"] in session_ids:
            raise ValueError("DUPLICATE_FINALITY_SESSION_ID")
        session_ids.add(receipt["session_id"])
        if receipt["sequence"]!=i+1 or receipt["previous_sha256"]!=previous:
            raise ValueError("BROKEN_FINALITY_SESSION_ANCESTRY")
        rebuilt=acquisition_receipt(**{k:receipt[k] for k in (
            "session_id","sequence","previous_sha256","finality_pin",
            "epoch_head","custody_session_head","checkpoint_pin","sources",
            "body_pins","witness_key_pins","observations","retrieval_mode",
            "finality_branches")})
        if rebuilt!=receipt:
            raise ValueError("FINALITY_SESSION_RECORD_TAMPER")
        if len(receipt["sources"])<required:
            raise ValueError("FINALITY_SESSION_QUORUM_LOSS")
        observed=set()
        for row in receipt["observations"]:
            if not isinstance(row,dict) or "witness_id" not in row:
                raise ValueError("INVALID_FINALITY_RETRIEVAL_RECEIPT")
            wid=row["witness_id"]
            if wid not in receipt["sources"] or wid in observed:
                raise ValueError("DUPLICATE_OR_UNKNOWN_FINALITY_OBSERVATION")
            observed.add(wid)
            if (row.get("source_url")!=receipt["sources"][wid] or
                row.get("retrieved_body_sha256")!=receipt["body_pins"][wid] or
                row.get("retrieval_mode")!=receipt["retrieval_mode"] or
                row.get("http_status")!=200):
                raise ValueError("FINALITY_RETRIEVAL_POLICY_CONFLICT")
        if observed!=set(receipt["sources"]):
            raise ValueError("INCOMPLETE_FINALITY_RETRIEVALS")
        current={k:receipt[k] for k in (
            "finality_pin","epoch_head","custody_session_head","checkpoint_pin",
            "sources","body_pins","witness_key_pins")}
        if policy is not None and current!=policy:
            raise ValueError("COORDINATED_FINALITY_POLICY_REPIN")
        policy=current
        branch_history.append({"session":receipt["session_id"],
                               "branches":receipt["finality_branches"]})
        previous=receipt["session_sha256"]
    if previous!=fixed_head:
        raise ValueError("FROZEN_FINALITY_SESSION_HEAD_CONFLICT")
    return {"status":"HOLD_CROSS_SESSION_FINALITY_CONTROL_UNPROVEN",
            "session_count":len(receipts),"session_head_sha256":previous,
            "branch_history":branch_history,"historical_witness_policy_consistent":True,
            "independent_external_custody_verified":False,
            "active_successors":[],"replacement_authorized":False,
            "recovery_authorized":False}

def acquire_session(sessions,custody_session_head,checkpoint_pin,epochs,epoch_head,
                    sources,body_pins,witness_key_pins,finality_pin,prior_finality_pin,
                    session_id,sequence,previous_sha256,fetch=None,required=3):
    result=reconcile_finality(sessions,custody_session_head,checkpoint_pin,
             epochs,epoch_head,sources,body_pins,witness_key_pins,finality_pin,
             prior_finality_pin,fetch,required)
    receipt=acquisition_receipt(session_id,sequence,previous_sha256,
             finality_pin,epoch_head,custody_session_head,checkpoint_pin,
             sources,body_pins,witness_key_pins,result["acquisition_receipts"],
             "direct-https" if fetch is None else "injected-fixture",
             result["signed_branches"])
    return {"status":result["status"],"receipt":receipt,
            "historical_signatures_reverified":result["historical_signatures_reverified"],
            "live_https_retrieval":result["live_https_retrieval"],
            "independent_external_custody_verified":False,
            "active_successors":[],"replacement_authorized":False,
            "recovery_authorized":False}
