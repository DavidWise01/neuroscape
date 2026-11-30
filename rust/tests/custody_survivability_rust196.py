#!/usr/bin/env python3
"""RUST-196 — custody-domain survivability and independently held anchor claims.

Trust roots and custody-domain assignments are supplied by the caller and
cannot, by themselves, prove organizational independence. Signed anchor
claims and externally pinned receipt hashes are checked for exact parity.
An unobserved, missing or compromised domain cannot count toward quorum.
Conflicting signed branches are retained on HOLD, including minority forks.
"""
import hashlib
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash
from cross_archive_rust195 import reconcile_archive_claims,archive_digest
from evidence_archive_rust194 import load_archive,replay_archive

DOMAIN_FIELDS={"controller_id","domain_id","key_sha256","anchor_sha256","compromised"}
def qualify_custody(claims,registry,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(registry,dict) or set(registry)!={"schema","witnesses"} or registry["schema"]!="rust196-custody-v1":
        raise ValueError("INVALID_CUSTODY_REGISTRY")
    witnesses=registry["witnesses"]
    if not isinstance(witnesses,dict) or len(witnesses)<required:
        raise ValueError("INSUFFICIENT_REGISTERED_CUSTODIANS")
    trusted={}
    controllers=set()
    for cid,v in witnesses.items():
        if not isinstance(cid,str) or not cid or not isinstance(v,dict) or set(v)!=DOMAIN_FIELDS:
            raise ValueError("INVALID_CUSTODY_RECORD")
        if not isinstance(v["controller_id"],str) or not v["controller_id"].strip():
            raise ValueError("INVALID_CONTROLLER_ID")
        if not isinstance(v["domain_id"],str) or not v["domain_id"].strip():
            raise ValueError("INVALID_DOMAIN_ID")
        if type(v["compromised"]) is not bool:
            raise ValueError("INVALID_COMPROMISE_FLAG")
        _hash(v["key_sha256"],"CUSTODY_KEY")
        _hash(v["anchor_sha256"],"CUSTODY_ANCHOR")
        trusted[cid]=v["key_sha256"]
        controllers.add(v["controller_id"])
    # Verify ALL supplied claims before evaluating partial availability.
    if not isinstance(claims,list):
        raise ValueError("INVALID_CUSTODY_CLAIMS")
    if not claims:
        return {"status":"HOLD_NO_AVAILABLE_CUSTODIANS","branches":[],
                "available":[],"missing":sorted(witnesses),
                "candidate":None,"custody_independence_verified":False,
                "recovery_authorized":False}
    verified=reconcile_archive_claims(claims,trusted,required=3,
                external_anchor_sha256=None) if len(claims)>=3 else None
    # For fewer than three, each signed claim is still verified by grouping
    # with an explicit temporary trusted-key subset in RUST-195 is not allowed;
    # instead reject insufficient witnesses rather than trust unchecked bytes.
    if verified is None:
        return {"status":"HOLD_INSUFFICIENT_AVAILABLE_CUSTODIANS",
                "branches":[],"available":[],"missing":sorted(witnesses),
                "candidate":None,"custody_independence_verified":False,
                "recovery_authorized":False}
    present={r["custodian_id"] for r in verified["observations"]}
    available=[];grouped={}
    for observed in verified["observations"]:
        cid=observed["custodian_id"];v=witnesses[cid]
        if observed["anchor_sha256"]!=v["anchor_sha256"]:
            raise ValueError("EXTERNAL_CUSTODY_PIN_CONFLICT")
        qualified=not v["compromised"]
        available.append({"custodian_id":cid,"controller_claim":v["controller_id"],
                          "domain_claim":v["domain_id"],"eligible":qualified,
                          "anchor_sha256":observed["anchor_sha256"]})
        b=grouped.setdefault(observed["anchor_sha256"],[])
        b.append(cid)
    branches=[]
    for anchor_sha,ids in sorted(grouped.items()):
        eligible=[x for x in available if x["custodian_id"] in ids and x["eligible"]]
        branches.append({"anchor_sha256":anchor_sha,"custodians":sorted(ids),
                         "eligible_count":len(eligible),
                         "claimed_controller_count":len({x["controller_claim"] for x in eligible}),
                         "claimed_domain_count":len({x["domain_claim"] for x in eligible})})
    eligible=[b for b in branches if b["eligible_count"]>=required
              and b["claimed_controller_count"]>=required
              and b["claimed_domain_count"]>=required]
    if len(branches)>1:
        status="HOLD_SIGNED_CUSTODY_SPLIT_BRAIN"
    elif len(eligible)!=1:
        status="HOLD_INSUFFICIENT_DISTINCT_CUSTODY_DOMAINS"
    else:
        status="HOLD_DECLARED_CUSTODY_QUORUM_NOT_INDEPENDENTLY_PROVEN"
    # Never grant recovery authority solely from self-asserted domain names.
    return {"status":status,"branches":branches,"available":available,
            "missing":sorted(set(witnesses)-present),
            "candidate":eligible[0] if len(branches)==1 and len(eligible)==1 else None,
            "custody_independence_verified":False,"recovery_authorized":False,
            "succession_finality_verified":False}

def observe_custody_recovery(path,claims,registry,required=3):
    result=qualify_custody(claims,registry,required)
    result["local_archive_matches"]=False
    if result["candidate"] is None:
        return result
    # All witnesses on the sole branch share the same authenticated anchor.
    matching=next(c for c in claims if c["custodian_id"] in result["candidate"]["custodians"])
    a=matching["anchor"]
    history=load_archive(path)
    replay_archive(history,a["epoch_head_sha256"])
    if len(history)!=a["records"] or archive_digest(history)!=a["archive_sha256"]:
        raise ValueError("LOCAL_ARCHIVE_CUSTODY_PARITY_FAILED")
    result["local_archive_matches"]=True
    result["historical_signatures_reverified"]=True
    return result
