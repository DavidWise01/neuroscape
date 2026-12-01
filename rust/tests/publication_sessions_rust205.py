#!/usr/bin/env python3
"""RUST-205: repeat-session publication provenance and common-controller HOLD.

RUST-204 validates publication contents and pinned heads. RUST-205 binds
two acquisition observations into tamper-evident session receipts, compares
their separately pinned predecessors, and flags declared shared controllers,
infrastructure, origins and issuer fingerprints. Acquisition receipts are
locally hashed, not third-party signatures; caller-held pins and declared
control metadata are NOT independent ownership evidence.
"""
import hashlib
import urllib.parse
from datetime import datetime, timezone
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash
from publication_acquisition_rust204 import acquire, https_fetch

FIELDS={"schema","session_id","observed_at_utc","prior_session_sha256",
        "publishers","session_sha256"}
META_FIELDS={"controller_id","infrastructure_id","issuer_fingerprint"}

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def receipt(session_id,observed_at_utc,prior_session_sha256,observations,metadata):
    if not isinstance(session_id,str) or not session_id.strip():
        raise ValueError("INVALID_SESSION_ID")
    _hash(prior_session_sha256,"PRIOR_SESSION")
    if not isinstance(observations,dict) or set(observations)!=set(metadata):
        raise ValueError("INVALID_SESSION_PUBLISHERS")
    if not isinstance(observed_at_utc,str) or not observed_at_utc.endswith("Z"):
        raise ValueError("INVALID_SESSION_TIMESTAMP")
    try:
        parsed=datetime.fromisoformat(observed_at_utc.replace("Z","+00:00"))
    except ValueError as exc:
        raise ValueError("INVALID_SESSION_TIMESTAMP") from exc
    if parsed.tzinfo is None:
        raise ValueError("INVALID_SESSION_TIMESTAMP")
    pubs={}
    for publisher,obs in sorted(observations.items()):
        m=metadata[publisher]
        if not isinstance(m,dict) or set(m)!=META_FIELDS:
            raise ValueError("INVALID_CONTROLLER_METADATA")
        if not all(isinstance(m[k],str) and m[k].strip() for k in META_FIELDS):
            raise ValueError("INVALID_CONTROLLER_METADATA")
        _hash(m["issuer_fingerprint"],"ISSUER_FINGERPRINT")
        if not isinstance(obs,dict) or "source_url" not in obs:
            raise ValueError("INVALID_ACQUISITION_OBSERVATION")
        origin=urllib.parse.urlsplit(obs["source_url"]).hostname
        pubs[publisher]={"observation":obs,"controller_claim":m["controller_id"],
              "infrastructure_claim":m["infrastructure_id"],
              "tls_issuer_fingerprint_claim":m["issuer_fingerprint"],
              "https_origin":origin}
    body={"schema":"rust205-session-v1","session_id":session_id,
          "observed_at_utc":observed_at_utc,
          "prior_session_sha256":prior_session_sha256,"publishers":pubs}
    return {**body,"session_sha256":digest(body)}

def verify_sessions(sessions,previously_pinned_head,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    _hash(previously_pinned_head,"EXTERNAL_SESSION_PIN")
    if not isinstance(sessions,list) or len(sessions)<2:
        raise ValueError("MISSING_MULTIPLE_ACQUISITION_SESSIONS")
    head="0"*64
    ids=set();observations=[]
    before=None
    for number,session in enumerate(sessions):
        if not isinstance(session,dict) or set(session)!=FIELDS:
            raise ValueError("INVALID_SESSION_RECEIPT")
        if session["session_id"] in ids:
            raise ValueError("DUPLICATE_ACQUISITION_SESSION")
        ids.add(session["session_id"])
        if session["prior_session_sha256"]!=head:
            raise ValueError("BROKEN_ACQUISITION_SESSION_ANCESTRY")
        publisher_records=session["publishers"]
        if not isinstance(publisher_records,dict) or len(publisher_records)<required:
            raise ValueError("INSUFFICIENT_ACQUISITION_PUBLISHERS")
        obs={cid:r["observation"] for cid,r in publisher_records.items()}
        meta={cid:{"controller_id":r["controller_claim"],
                   "infrastructure_id":r["infrastructure_claim"],
                   "issuer_fingerprint":r["tls_issuer_fingerprint_claim"]}
              for cid,r in publisher_records.items()}
        expected=receipt(session["session_id"],session["observed_at_utc"],
                         head,obs,meta)
        if expected!=session:
            raise ValueError("ACQUISITION_SESSION_TAMPER")
        if before is not None:
            if set(before)!=set(publisher_records):
                raise ValueError("PUBLISHER_SET_CHANGED_BETWEEN_SESSIONS")
            for cid,record in publisher_records.items():
                if (record["observation"]["published_head_sha256"]!=
                    before[cid]["observation"]["published_head_sha256"]):
                    raise ValueError("HISTORICAL_PUBLICATION_HEAD_CHANGED")
        before=publisher_records
        head=session["session_sha256"]
        observations.append({"session_id":session["session_id"],"head_sha256":head})
    if head!=previously_pinned_head:
        raise ValueError("FIXED_ACQUISITION_SESSION_PIN_CONFLICT")
    # Repeated observations do not prove separate administrative control.
    last=sessions[-1]["publishers"]
    issues={}
    for field,label in (("controller_claim","SHARED_CONTROLLER"),
                        ("infrastructure_claim","SHARED_INFRASTRUCTURE"),
                        ("https_origin","SHARED_ORIGIN"),
                        ("tls_issuer_fingerprint_claim","SHARED_ISSUER")):
        groups={}
        for pid,rec in last.items():
            groups.setdefault(rec[field],[]).append(pid)
        issues[label]=[sorted(v) for v in groups.values() if len(v)>1]
    has_sharing=any(issues.values())
    return {"status":"HOLD_SHARED_CONTROL_OR_INFRASTRUCTURE" if has_sharing
                     else "HOLD_CONTROL_INDEPENDENCE_UNPROVEN",
            "sessions":observations,"shared_indicators":issues,
            "repeated_source_observations":True,
            "independent_custody_verified":False,"recovery_authorized":False}

def acquire_session(sources,heads,metadata,session_id,observed_at_utc,
                    prior_session_sha256,fetch=https_fetch):
    observations=acquire(sources,heads,fetch)
    result=receipt(session_id,observed_at_utc,prior_session_sha256,
                   observations["observations"],metadata)
    return {"receipt":result,"transport_mode":"direct-https" if fetch is https_fetch else "injected-fixture",
            "independent_controller_verified":False}
