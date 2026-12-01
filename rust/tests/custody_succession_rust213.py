#!/usr/bin/env python3
"""RUST-213 — dual-signed custodian succession qualification, observation only.

The predecessor and proposed successor must each sign the SAME canonical
succession statement. A separately held key policy fixes both signing keys,
the RUST-211 ancestry, and the prior succession head. Competing valid
succession candidates are preserved as HOLD branches, never majority-selected.
This does NOT replace any historical custodian, change trusted pins, or
establish beneficial independence. External custody remains unverified.
"""
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from publication_sessions_rust205 import digest
from custody_sessions_rust211 import audit_sessions

DOC_KEYS={"schema","predecessor_id","successor_id","session_head_sha256",
          "checkpoint_sha256","predecessor_key_sha256","successor_key_sha256",
          "previous_succession_sha256","challenge_sha256","epoch"}
PAIR_KEYS={"statement","predecessor_public_pem","predecessor_signature_b64",
           "successor_public_pem","successor_signature_b64"}
GENESIS="0"*64

def succession(predecessor_id,successor_id,session_head_sha256,checkpoint_sha256,
               predecessor_key_sha256,successor_key_sha256,
               previous_succession_sha256,challenge_sha256,epoch):
    if any(not isinstance(x,str) or not x.strip() for x in (predecessor_id,successor_id)):
        raise ValueError("INVALID_SUCCESSION_IDENTITY")
    if predecessor_id==successor_id:
        raise ValueError("SELF_SUCCESSION_REJECTED")
    if type(epoch) is not int or epoch<1:
        raise ValueError("INVALID_SUCCESSION_EPOCH")
    for name,value in (("SESSION",session_head_sha256),
                       ("CHECKPOINT",checkpoint_sha256),
                       ("PREDECESSOR_KEY",predecessor_key_sha256),
                       ("SUCCESSOR_KEY",successor_key_sha256),
                       ("PREVIOUS_SUCCESSION",previous_succession_sha256),
                       ("SUCCESSION_CHALLENGE",challenge_sha256)):
        _hash(value,name)
    if predecessor_key_sha256==successor_key_sha256:
        raise ValueError("SHARED_SUCCESSION_SIGNING_KEY")
    return {"schema":"rust213-custodian-succession-v1",
            "predecessor_id":predecessor_id,"successor_id":successor_id,
            "session_head_sha256":session_head_sha256,
            "checkpoint_sha256":checkpoint_sha256,
            "predecessor_key_sha256":predecessor_key_sha256,
            "successor_key_sha256":successor_key_sha256,
            "previous_succession_sha256":previous_succession_sha256,
            "challenge_sha256":challenge_sha256,"epoch":epoch}

def qualify_succession(sessions,fixed_session_head,checkpoint_pin,claims,
                       pinned_predecessor_keys,pinned_successor_keys,
                       fixed_prior_succession_head,used_challenges=(),
                       expected_epoch=1,required=3):
    historical=audit_sessions(sessions,fixed_session_head,required)
    _hash(checkpoint_pin,"FIXED_SUCCESSION_CHECKPOINT")
    _hash(fixed_prior_succession_head,"FIXED_PRIOR_SUCCESSION_HEAD")
    registry=sessions[0]
    if registry["checkpoint_sha256"]!=checkpoint_pin:
        raise ValueError("SUCCESSION_CHECKPOINT_REPIN")
    if not isinstance(pinned_predecessor_keys,dict) or not isinstance(pinned_successor_keys,dict):
        raise ValueError("INVALID_SUCCESSION_KEY_POLICY")
    if pinned_predecessor_keys!=registry["key_pins"]:
        raise ValueError("PREDECESSOR_KEY_POLICY_REPIN")
    if not isinstance(used_challenges,(list,tuple,set)):
        raise ValueError("INVALID_CONSUMED_SUCCESSION_CHALLENGES")
    for challenge in used_challenges:_hash(challenge,"CONSUMED_SUCCESSION_CHALLENGE")
    if not isinstance(claims,list) or not claims:
        raise ValueError("MISSING_SUCCESSION_CLAIMS")
    if type(expected_epoch) is not int or expected_epoch<1:
        raise ValueError("INVALID_EXPECTED_SUCCESSION_EPOCH")
    branches={};seen_pairs=set();seen_successor_keys=set();seen_challenges=set()
    for claim in claims:
        if not isinstance(claim,dict) or set(claim)!=PAIR_KEYS:
            raise ValueError("INVALID_SUCCESSION_CLAIM")
        document=claim["statement"]
        if not isinstance(document,dict) or set(document)!=DOC_KEYS:
            raise ValueError("INVALID_SUCCESSION_STATEMENT")
        expected=succession(**{k:document[k] for k in (
            "predecessor_id","successor_id","session_head_sha256",
            "checkpoint_sha256","predecessor_key_sha256",
            "successor_key_sha256","previous_succession_sha256",
            "challenge_sha256","epoch")})
        if expected!=document:
            raise ValueError("NONCANONICAL_SUCCESSION_STATEMENT")
        predecessor=document["predecessor_id"];successor=document["successor_id"]
        if predecessor not in registry["sources"] or successor in registry["sources"]:
            raise ValueError("INVALID_OR_ALREADY_REGISTERED_SUCCESSOR")
        if successor not in pinned_successor_keys:
            raise ValueError("UNPINNED_SUCCESSOR_KEY")
        if (predecessor,successor) in seen_pairs:
            raise ValueError("DUPLICATE_SUCCESSION_CLAIM")
        seen_pairs.add((predecessor,successor))
        if document["session_head_sha256"]!=fixed_session_head or document["checkpoint_sha256"]!=checkpoint_pin:
            raise ValueError("SUCCESSION_ANCESTRY_CONFLICT")
        if document["previous_succession_sha256"]!=fixed_prior_succession_head or document["epoch"]!=expected_epoch:
            raise ValueError("STALE_SUCCESSION_EPOCH_OR_PARENT")
        if document["predecessor_key_sha256"]!=pinned_predecessor_keys[predecessor]:
            raise ValueError("PREDECESSOR_SIGNER_SUBSTITUTION")
        if document["successor_key_sha256"]!=pinned_successor_keys[successor]:
            raise ValueError("SUCCESSOR_SIGNER_SUBSTITUTION")
        if document["successor_key_sha256"] in seen_successor_keys:
            raise ValueError("REUSED_SUCCESSOR_KEY")
        seen_successor_keys.add(document["successor_key_sha256"])
        challenge=document["challenge_sha256"]
        if challenge in used_challenges or challenge in seen_challenges:
            raise ValueError("REPLAYED_SUCCESSION_CHALLENGE")
        seen_challenges.add(challenge)
        if not isinstance(claim["predecessor_public_pem"],str) or not isinstance(claim["successor_public_pem"],str):
            raise ValueError("INVALID_SUCCESSION_PUBLIC_KEY")
        message=canonical(document)
        _verify(message,claim["predecessor_signature_b64"],
                claim["predecessor_public_pem"].encode("ascii"),
                pinned_predecessor_keys[predecessor])
        _verify(message,claim["successor_signature_b64"],
                claim["successor_public_pem"].encode("ascii"),
                pinned_successor_keys[successor])
        branches.setdefault(predecessor,[]).append({
            "successor_id":successor,"statement_sha256":digest(document),
            "challenge_sha256":challenge})
    competing={k:sorted(v,key=lambda x:x["successor_id"]) for k,v in branches.items() if len(v)>1}
    status=("HOLD_COMPETING_SIGNED_SUCCESSORS" if competing
           else "HOLD_DUAL_SIGNED_SUCCESSION_NO_AUTHORITY_TRANSFER")
    return {"status":status,"qualified_candidates":sum(len(v) for v in branches.values()),
            "competing_predecessors":competing,
            "historical_session_head_sha256":historical["head_sha256"],
            "signed_predecessor_successor_agreement_verified":True,
            "external_successor_control_verified":False,
            "replacement_authorized":False,"independent_custody_verified":False,
            "recovery_authorized":False}
