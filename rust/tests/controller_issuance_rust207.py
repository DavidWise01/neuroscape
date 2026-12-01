#!/usr/bin/env python3
"""RUST-207: issuer-authenticated controller challenge and replay ledger.

Controller signatures remain RUST-206 evidence. RUST-207 additionally
authenticates each challenge issuer against a caller-pinned trust root,
binds issuance to the same fixed acquisition session and controller statement,
and prepares an append-only one-use ledger. Issuance is not independent
external custody, even when keys and claimed issuers are distinct.
"""
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from publication_sessions_rust205 import digest
from controller_challenge_rust206 import qualify_controller_challenge

GENESIS="0"*64
ISSUE_FIELDS={"schema","issuer_id","publisher_id","controller_id","session_sha256",
              "checkpoint_sha256","challenge_sha256","prior_challenge_sha256",
              "consumption_head_sha256","sequence"}
ENVELOPE_FIELDS={"issue","issuer_public_pem","signature_b64"}
ENTRY_FIELDS={"schema","sequence","publisher_id","challenge_sha256",
              "issuer_receipt_sha256","controller_statement_sha256",
              "previous_head_sha256","entry_sha256"}

def issue(issuer_id,publisher_id,controller_id,session_sha256,checkpoint_sha256,
          challenge_sha256,prior_challenge_sha256,consumption_head_sha256,sequence):
    if any(not isinstance(v,str) or not v.strip() for v in (issuer_id,publisher_id,controller_id)):
        raise ValueError("INVALID_ISSUANCE_IDENTITY")
    for label,v in (("SESSION",session_sha256),("CHECKPOINT",checkpoint_sha256),
                    ("CHALLENGE",challenge_sha256),("CHALLENGE_PRIOR",prior_challenge_sha256),
                    ("CONSUMPTION_PRIOR",consumption_head_sha256)):
        _hash(v,label)
    if type(sequence) is not int or sequence<1:
        raise ValueError("INVALID_ISSUANCE_SEQUENCE")
    return {"schema":"rust207-issuer-controller-v1","issuer_id":issuer_id,
            "publisher_id":publisher_id,"controller_id":controller_id,
            "session_sha256":session_sha256,"checkpoint_sha256":checkpoint_sha256,
            "challenge_sha256":challenge_sha256,
            "prior_challenge_sha256":prior_challenge_sha256,
            "consumption_head_sha256":consumption_head_sha256,"sequence":sequence}

def entry(sequence,publisher_id,challenge_sha256,issuer_receipt_sha256,
          controller_statement_sha256,previous_head_sha256):
    if type(sequence) is not int or sequence<1 or not isinstance(publisher_id,str) or not publisher_id.strip():
        raise ValueError("INVALID_CONSUMPTION_SEQUENCE")
    for label,v in (("CHALLENGE",challenge_sha256),("ISSUANCE",issuer_receipt_sha256),
                    ("CONTROLLER",controller_statement_sha256),("ANCESTOR",previous_head_sha256)):
        _hash(v,label)
    b={"schema":"rust207-consumption-v1","sequence":sequence,
       "publisher_id":publisher_id,"challenge_sha256":challenge_sha256,
       "issuer_receipt_sha256":issuer_receipt_sha256,
       "controller_statement_sha256":controller_statement_sha256,
       "previous_head_sha256":previous_head_sha256}
    return {**b,"entry_sha256":digest(b)}

def audit(history,fixed_head):
    _hash(fixed_head,"FIXED_CONSUMPTION_HEAD")
    if not isinstance(history,list):
        raise ValueError("INVALID_ISSUER_CONSUMPTION_HISTORY")
    parent=GENESIS;used=set();issuances=set()
    for index,item in enumerate(history):
        if not isinstance(item,dict) or set(item)!=ENTRY_FIELDS:
            raise ValueError("INVALID_ISSUER_CONSUMPTION_ENTRY")
        expected=entry(item["sequence"],item["publisher_id"],item["challenge_sha256"],
                       item["issuer_receipt_sha256"],item["controller_statement_sha256"],
                       item["previous_head_sha256"])
        if item!=expected or item["previous_head_sha256"]!=parent or item["sequence"]!=index+1:
            raise ValueError("ISSUER_CONSUMPTION_CHAIN_REWRITE")
        if item["challenge_sha256"] in used or item["issuer_receipt_sha256"] in issuances:
            raise ValueError("ISSUED_CHALLENGE_ALREADY_CONSUMED")
        used.add(item["challenge_sha256"]);issuances.add(item["issuer_receipt_sha256"])
        parent=item["entry_sha256"]
    if parent!=fixed_head:
        raise ValueError("FIXED_ISSUER_CONSUMPTION_HEAD_CONFLICT")
    return {"head_sha256":parent,"challenges":used,"issuances":issuances}

def qualify(sessions,session_head,attestations,controller_roots,challenges,prior_challenges,
            issued,issuer_roots,history,fixed_head,required=3):
    old=audit(history,fixed_head)
    controller=qualify_controller_challenge(sessions,session_head,attestations,
                    controller_roots,challenges,prior_challenges,required)
    latest=sessions[-1]["publishers"]
    if not isinstance(issued,list) or not isinstance(issuer_roots,dict):
        raise ValueError("INVALID_ISSUER_CLAIMS")
    if set(challenges)!=set(latest):
        raise ValueError("INCOMPLETE_ISSUER_TARGETS")
    by_publisher={a["statement"]["publisher_id"]:a for a in attestations}
    seen=set();verified=[];keys=set()
    for signed in issued:
        if not isinstance(signed,dict) or set(signed)!=ENVELOPE_FIELDS:
            raise ValueError("INVALID_ISSUER_ENVELOPE")
        doc=signed["issue"]
        if not isinstance(doc,dict) or set(doc)!=ISSUE_FIELDS:
            raise ValueError("INVALID_ISSUER_RECORD")
        expected=issue(**{k:doc[k] for k in (
            "issuer_id","publisher_id","controller_id","session_sha256",
            "checkpoint_sha256","challenge_sha256","prior_challenge_sha256",
            "consumption_head_sha256","sequence")})
        if doc!=expected:
            raise ValueError("NONCANONICAL_ISSUER_RECORD")
        pid=doc["publisher_id"];issuer=doc["issuer_id"]
        if pid not in latest or pid in seen:
            raise ValueError("DUPLICATE_OR_UNKNOWN_ISSUER_TARGET")
        if issuer not in issuer_roots:
            raise ValueError("UNREGISTERED_ISSUANCE_AUTHORITY")
        _hash(issuer_roots[issuer],"PINNED_ISSUER_KEY")
        if issuer_roots[issuer] in keys:
            raise ValueError("SHARED_ISSUER_SIGNING_KEY")
        controller_doc=by_publisher.get(pid,{}).get("statement")
        if controller_doc is None:
            raise ValueError("ISSUER_WITHOUT_CONTROLLER_ATTESTATION")
        for key in ("publisher_id","controller_id","session_sha256","checkpoint_sha256",
                    "challenge_sha256","prior_challenge_sha256"):
            if doc[key]!=controller_doc[key]:
                raise ValueError("ISSUER_CONTROLLER_BINDING_CONFLICT")
        if doc["consumption_head_sha256"]!=fixed_head or doc["sequence"]!=len(history)+1:
            raise ValueError("STALE_ISSUER_STARTING_INVENTORY")
        if not isinstance(signed["issuer_public_pem"],str):
            raise ValueError("INVALID_ISSUER_PUBLIC_KEY")
        _verify(canonical(doc),signed["signature_b64"],
                signed["issuer_public_pem"].encode("ascii"),issuer_roots[issuer])
        item_hash=digest(doc)
        if doc["challenge_sha256"] in old["challenges"] or item_hash in old["issuances"]:
            raise ValueError("ISSUED_CHALLENGE_ALREADY_CONSUMED")
        seen.add(pid);keys.add(issuer_roots[issuer])
        verified.append((pid,item_hash,digest(controller_doc),doc["challenge_sha256"]))
    if set(seen)!=set(latest):
        raise ValueError("MISSING_ISSUER_TARGETS")
    if controller["missing"] or len(controller["verified"])<required:
        return {"status":"HOLD_MISSING_CONTROLLER_QUORUM","proposed":[],"recovery_authorized":False}
    parent=fixed_head;proposed=[]
    for pid,issuer_hash,controller_hash,challenge in sorted(verified):
        new=entry(len(history)+len(proposed)+1,pid,challenge,issuer_hash,controller_hash,parent)
        proposed.append(new);parent=new["entry_sha256"]
    audit([*history,*proposed],parent)
    return {"status":"HOLD_PREPARED_ISSUER_CONSUMPTION_NOT_EXTERNALLY_FINAL",
            "proposed":proposed,"candidate_head_sha256":parent,
            "controller_status":controller["status"],
            "authenticated_issuance_count":len(verified),
            "independent_issuer_custody_verified":False,
            "independent_controller_custody_verified":False,
            "recovery_authorized":False}
