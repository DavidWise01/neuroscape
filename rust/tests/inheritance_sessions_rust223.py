#!/usr/bin/env python3
"""RUST-223: cross-session inheritance finality acquisitions (read-only HOLD).

Each fresh RUST-222 retrieval rechecks all RUST-220/221 signatures and records
exact HTTPS response receipts. A SHA-256 linked local transcript is compared
with a final caller-held head. Successive sessions must retain fixed witness
source, body, key and inheritance policy. This is not an independent external
anchor: a controller able to rewrite both history and the outside head defeats
local detection. No successor promotion or recovery is implemented.
"""
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash
from inheritance_acquisition_rust222 import reconcile_external_inheritance

GENESIS="0"*64
FIELDS={"schema","session_id","sequence","previous_sha256","sources",
        "body_pins","key_pins","statement_pin","prior_anchor_pin",
        "epoch_head","finality_pin","witness_session_head",
        "observations","signed_branches","retrieval_mode","session_sha256"}

def receipt(session_id,sequence,previous_sha256,sources,body_pins,key_pins,
            statement_pin,prior_anchor_pin,epoch_head,finality_pin,
            witness_session_head,observations,signed_branches,retrieval_mode):
    if not isinstance(session_id,str) or not session_id.strip():
        raise ValueError("INVALID_INHERITANCE_SESSION_ID")
    if type(sequence) is not int or sequence<1:
        raise ValueError("INVALID_INHERITANCE_SEQUENCE")
    for n,v in (("PARENT",previous_sha256),("STATEMENT",statement_pin),
                ("ANCHOR",prior_anchor_pin),("EPOCH",epoch_head),
                ("FINALITY",finality_pin),("WITNESS_SESSION",witness_session_head)):
        _hash(v,n)
    if (not isinstance(sources,dict) or not isinstance(body_pins,dict)
        or not isinstance(key_pins,dict) or len(sources)<3
        or set(sources)!=set(body_pins) or set(sources)!=set(key_pins)):
        raise ValueError("INCOMPLETE_INHERITANCE_WITNESS_POLICY")
    if len(set(sources.values()))!=len(sources):
        raise ValueError("DUPLICATE_INHERITANCE_ENDPOINT")
    for val in [*body_pins.values(),*key_pins.values()]:
        _hash(val,"INHERITANCE_POLICY_KEY_OR_BODY")
    if retrieval_mode not in ("direct-https","injected-fixture"):
        raise ValueError("INVALID_INHERITANCE_RETRIEVAL_MODE")
    if (not isinstance(observations,list) or len(observations)!=len(sources)
        or not isinstance(signed_branches,list) or not signed_branches):
        raise ValueError("INCOMPLETE_INHERITANCE_ACQUISITION")
    body={"schema":"rust223-inheritance-session-v1","session_id":session_id,
          "sequence":sequence,"previous_sha256":previous_sha256,
          "sources":sources,"body_pins":body_pins,"key_pins":key_pins,
          "statement_pin":statement_pin,"prior_anchor_pin":prior_anchor_pin,
          "epoch_head":epoch_head,"finality_pin":finality_pin,
          "witness_session_head":witness_session_head,
          "observations":observations,"signed_branches":signed_branches,
          "retrieval_mode":retrieval_mode}
    return {**body,"session_sha256":digest(body)}

def audit_sessions(sessions,fixed_head,required=3):
    _hash(fixed_head,"OUTSIDE_INHERITANCE_SESSION_HEAD")
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(sessions,list) or len(sessions)<2:
        raise ValueError("MISSING_INHERITANCE_SESSION_HISTORY")
    previous=GENESIS;ids=set();baseline=None;branches=[]
    fields=tuple(x for x in FIELDS if x not in ("schema","session_sha256"))
    for i,entry in enumerate(sessions):
        if not isinstance(entry,dict) or set(entry)!=FIELDS:
            raise ValueError("INVALID_INHERITANCE_SESSION_RECORD")
        if entry["session_id"] in ids:
            raise ValueError("DUPLICATE_INHERITANCE_SESSION_ID")
        ids.add(entry["session_id"])
        if entry["sequence"]!=i+1 or entry["previous_sha256"]!=previous:
            raise ValueError("BROKEN_INHERITANCE_SESSION_ANCESTRY")
        rebuilt=receipt(**{k:entry[k] for k in fields})
        if entry!=rebuilt:
            raise ValueError("INHERITANCE_SESSION_RECEIPT_TAMPER")
        if len(entry["sources"])<required:
            raise ValueError("INHERITANCE_WITNESS_QUORUM_LOST")
        observed=set()
        for obs in entry["observations"]:
            if not isinstance(obs,dict) or "witness_id" not in obs:
                raise ValueError("INVALID_INHERITANCE_OBSERVATION")
            wid=obs["witness_id"]
            if wid not in entry["sources"] or wid in observed:
                raise ValueError("DUPLICATE_OR_UNKNOWN_INHERITANCE_WITNESS")
            observed.add(wid)
            if (obs.get("source_url")!=entry["sources"][wid] or
                obs.get("retrieved_body_sha256")!=entry["body_pins"][wid] or
                obs.get("retrieval_mode")!=entry["retrieval_mode"] or
                obs.get("http_status")!=200 or
                obs.get("independent_control_verified") is not False):
                raise ValueError("INHERITANCE_OBSERVATION_POLICY_CONFLICT")
        if observed!=set(entry["sources"]):
            raise ValueError("INCOMPLETE_INHERITANCE_OBSERVATIONS")
        policy={k:entry[k] for k in ("sources","body_pins","key_pins","statement_pin",
            "prior_anchor_pin","epoch_head","finality_pin","witness_session_head")}
        if baseline is not None and policy!=baseline:
            raise ValueError("COORDINATED_INHERITANCE_POLICY_REPIN")
        baseline=policy
        branches.append({"session_id":entry["session_id"],
                         "signed_branches":entry["signed_branches"]})
        previous=entry["session_sha256"]
    if previous!=fixed_head:
        raise ValueError("OUTSIDE_INHERITANCE_SESSION_HEAD_CONFLICT")
    return {"status":"HOLD_CROSS_SESSION_INHERITANCE_CUSTODY_UNPROVEN",
            "session_count":len(sessions),"session_head_sha256":previous,
            "branch_history":branches,"historical_policy_unchanged":True,
            "independent_custody_verified":False,"active_successors":[],
            "replacement_authorized":False,"recovery_authorized":False}

def acquire_session(history,witness_session_head,finality_pin,epochs,epoch_head,
                    sources,body_pins,key_pins,statement_pin,prior_anchor_pin,
                    session_id,sequence,previous_sha256,fetch=None,required=3):
    checked=reconcile_external_inheritance(
        history,witness_session_head,finality_pin,epochs,epoch_head,
        sources,body_pins,key_pins,statement_pin,prior_anchor_pin,fetch,required)
    result=receipt(session_id,sequence,previous_sha256,sources,body_pins,key_pins,
                   statement_pin,prior_anchor_pin,epoch_head,finality_pin,
                   witness_session_head,checked["acquisition_receipts"],
                   checked["signed_branches"],
                   "direct-https" if fetch is None else "injected-fixture")
    return {"status":checked["status"],"receipt":result,
            "historical_signatures_reverified":checked["historical_signatures_reverified"],
            "live_https_retrieval":checked["live_https_retrieval"],
            "independent_custody_verified":False,"active_successors":[],
            "replacement_authorized":False,"recovery_authorized":False}
