#!/usr/bin/env python3
"""RUST-206: signed cross-controller challenge for pinned acquisition sessions.

Signatures are bound to the latest RUST-205 session head, publisher identity,
challenge, checkpoint and a fixed prior challenge head. Keys and challenge
values must be supplied from an independently retained policy. Distinct
private keys do not establish separate beneficial control. HOLD always.
"""
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from publication_sessions_rust205 import verify_sessions,digest

DOC_KEYS={"schema","publisher_id","controller_id","session_sha256",
          "checkpoint_sha256","challenge_sha256","prior_challenge_sha256","epoch"}
ATT_KEYS={"statement","public_key_pem","signature_b64"}
def statement(publisher_id,controller_id,session_sha256,checkpoint_sha256,
              challenge_sha256,prior_challenge_sha256,epoch):
    if any(not isinstance(v,str) or not v.strip() for v in (publisher_id,controller_id)):
        raise ValueError("INVALID_CONTROLLER_ID")
    if type(epoch) is not int or epoch<1:
        raise ValueError("INVALID_ATTESTATION_EPOCH")
    for name,v in (("SESSION",session_sha256),("CHECKPOINT",checkpoint_sha256),
                   ("CHALLENGE",challenge_sha256),("PARENT",prior_challenge_sha256)):
        _hash(v,name)
    return {"schema":"rust206-controller-challenge-v1","publisher_id":publisher_id,
            "controller_id":controller_id,"session_sha256":session_sha256,
            "checkpoint_sha256":checkpoint_sha256,"challenge_sha256":challenge_sha256,
            "prior_challenge_sha256":prior_challenge_sha256,"epoch":epoch}

def qualify_controller_challenge(sessions,session_pin,attestations,trust_roots,
                                 externally_pinned_challenges,prior_pins,required=3):
    session_evidence=verify_sessions(sessions,session_pin,required)
    latest=sessions[-1]["publishers"]
    if not isinstance(trust_roots,dict) or not isinstance(externally_pinned_challenges,dict) or not isinstance(prior_pins,dict):
        raise ValueError("INVALID_CONTROLLER_TRUST_INPUT")
    if set(trust_roots)!=set(latest) or set(externally_pinned_challenges)!=set(latest) or set(prior_pins)!=set(latest):
        raise ValueError("INCOMPLETE_CONTROLLER_PIN_SET")
    if not isinstance(attestations,list):
        raise ValueError("INVALID_CONTROLLER_ATTESTATIONS")
    for pid in latest:
        _hash(trust_roots[pid],"PINNED_CONTROLLER_KEY")
        _hash(externally_pinned_challenges[pid],"PINNED_CONTROLLER_CHALLENGE")
        _hash(prior_pins[pid],"PRIOR_CONTROLLER_CHALLENGE")
    if len(set(externally_pinned_challenges.values()))!=len(latest):
        raise ValueError("SHARED_CONTROLLER_CHALLENGE")
    observed=[];seen=set();keys=set();branches={}
    for att in attestations:
        if not isinstance(att,dict) or set(att)!=ATT_KEYS:
            raise ValueError("INVALID_CONTROLLER_ATTESTATION")
        d=att["statement"]
        if not isinstance(d,dict) or set(d)!=DOC_KEYS:
            raise ValueError("INVALID_CONTROLLER_STATEMENT")
        expected=statement(**{key:d[key] for key in (
            "publisher_id","controller_id","session_sha256","checkpoint_sha256",
            "challenge_sha256","prior_challenge_sha256","epoch")})
        if d!=expected:
            raise ValueError("NONCANONICAL_CONTROLLER_STATEMENT")
        pid=d["publisher_id"]
        if pid not in latest or pid in seen:
            raise ValueError("DUPLICATE_OR_UNKNOWN_CONTROLLER")
        if trust_roots[pid] in keys:
            raise ValueError("SHARED_CONTROLLER_SIGNING_KEY")
        record=latest[pid]
        if d["controller_id"]!=record["controller_claim"] or d["session_sha256"]!=session_pin:
            raise ValueError("CONTROLLER_SESSION_IDENTITY_CONFLICT")
        if d["checkpoint_sha256"]!=record["observation"]["published_head_sha256"]:
            raise ValueError("CONTROLLER_PUBLICATION_HEAD_CONFLICT")
        if d["challenge_sha256"]!=externally_pinned_challenges[pid]:
            raise ValueError("STALE_OR_SUBSTITUTED_CONTROLLER_CHALLENGE")
        if d["prior_challenge_sha256"]!=prior_pins[pid]:
            raise ValueError("CONTROLLER_CHALLENGE_ANCESTRY_CONFLICT")
        if not isinstance(att["public_key_pem"],str):
            raise ValueError("INVALID_CONTROLLER_PUBLIC_KEY")
        _verify(canonical(d),att["signature_b64"],att["public_key_pem"].encode("ascii"),trust_roots[pid])
        seen.add(pid);keys.add(trust_roots[pid])
        observed.append({"publisher_id":pid,"controller_claim":d["controller_id"],
                         "checkpoint_sha256":d["checkpoint_sha256"],
                         "statement_sha256":digest(d)})
        branches.setdefault(d["checkpoint_sha256"],[]).append(pid)
    branch_list=[{"checkpoint_sha256":key,"publishers":sorted(ids)} for key,ids in sorted(branches.items())]
    shared_controllers=len({v["controller_claim"] for v in observed})!=len(observed)
    split=len(branch_list)>1
    if split:status="HOLD_SIGNED_CONTROLLER_CHECKPOINT_SPLIT"
    elif shared_controllers or session_evidence["status"]=="HOLD_SHARED_CONTROL_OR_INFRASTRUCTURE":
        status="HOLD_SHARED_CONTROLLER_INDICATORS"
    elif len(observed)<required:
        status="HOLD_INSUFFICIENT_CONTROLLER_ATTESTATIONS"
    else:status="HOLD_SIGNED_CONTROLLER_CHALLENGE_INDEPENDENCE_UNVERIFIED"
    return {"status":status,"verified":observed,"branches":branch_list,
            "missing":sorted(set(latest)-seen),
            "session_provenance_verified":True,
            "signed_controller_challenges_verified":True,
            "externally_observed_challenge_issuers":False,
            "independent_custody_verified":False,"recovery_authorized":False}
