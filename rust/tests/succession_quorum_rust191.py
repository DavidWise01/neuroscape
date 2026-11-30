#!/usr/bin/env python3
"""RUST-191: authenticated historical succession quorum and fork retention.

Three distinct historical stable identities sign the same RUST-190 intent.
This is consistency qualification, not proof of independent controllers or
authority. Conflicting valid proposals are preserved and never auto-selected.
"""
import hashlib
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash, _verify
from succession_authority_rust190 import verify_succession

VOTE_KEYS={"schema","stable_id","intent_sha256","prior_checkpoint_sha256",
           "absence_head_sha256","epoch","decision"}
BALLOT_KEYS={"vote","signer_stable_id","signer_public_pem","signature_b64"}

def vote(stable_id,intent_sha256,prior_checkpoint_sha256,absence_head_sha256,epoch):
    if not isinstance(stable_id,str) or not stable_id.strip():
        raise ValueError("INVALID_VOTE_IDENTITY")
    for name,value in (("INTENT",intent_sha256),("PRIOR",prior_checkpoint_sha256),
                       ("ABSENCE",absence_head_sha256)):
        _hash(value,name)
    if type(epoch) is not int or epoch<1:
        raise ValueError("INVALID_VOTE_EPOCH")
    return {"schema":"rust191-succession-ballot-v1","stable_id":stable_id,
            "intent_sha256":intent_sha256,
            "prior_checkpoint_sha256":prior_checkpoint_sha256,
            "absence_head_sha256":absence_head_sha256,
            "epoch":epoch,"decision":"AUTHORIZE"}

def qualify_ballots(claim,ballots,prior_claim,absence_claim,registry,
                    stable_id,pinned_prior,revoked_keys=(),required=3):
    if type(required) is not int or required<3:
        raise ValueError("INSUFFICIENT_REQUIRED_QUORUM")
    if not isinstance(registry,dict) or set(registry)!={"schema","identities"} or registry["schema"]!="rust189-identity-v1":
        raise ValueError("INVALID_HISTORICAL_REGISTRY")
    identities=registry["identities"]
    if not isinstance(identities,dict) or not isinstance(ballots,list):
        raise ValueError("INVALID_BALLOTS_OR_REGISTRY")
    if not isinstance(revoked_keys,(list,tuple,set)):
        raise ValueError("INVALID_REVOCATION_HISTORY")
    for k in revoked_keys:
        _hash(k,"REVOKED_KEY")
    signed=verify_succession(claim,prior_claim,absence_claim,registry,stable_id,pinned_prior)
    payload=claim["intent"]
    # The retiring key must match the previously registered historical seat.
    incumbent=identities.get(stable_id)
    if not isinstance(incumbent,dict) or incumbent.get("key_sha256")!=payload["old_key_sha256"]:
        raise ValueError("INCUMBENT_HISTORICAL_KEY_MISMATCH")
    if payload["new_key_sha256"] in revoked_keys:
        raise ValueError("REVOKED_SUCCESSOR_KEY")
    authorizers=[]
    seen_ids=set()
    seen_keys=set()
    domains=set()
    all_votes=[]
    for ballot in ballots:
        if not isinstance(ballot,dict) or set(ballot)!=BALLOT_KEYS:
            raise ValueError("INVALID_BALLOT_SCHEMA")
        sid=ballot["signer_stable_id"]
        if sid not in identities or sid in seen_ids:
            raise ValueError("UNREGISTERED_OR_DUPLICATE_HISTORICAL_VOTER")
        registered=identities[sid]
        if not isinstance(registered,dict) or set(registered)!={"custodian_id","key_sha256","custody_domain"}:
            raise ValueError("INVALID_HISTORICAL_VOTER")
        key=registered["key_sha256"]
        _hash(key,"REGISTERED_VOTER_KEY")
        if key in seen_keys:
            raise ValueError("REUSED_HISTORICAL_VOTER_KEY")
        if not isinstance(registered["custody_domain"],str) or not registered["custody_domain"].strip():
            raise ValueError("INVALID_CUSTODY_DOMAIN")
        document=ballot["vote"]
        if not isinstance(document,dict) or set(document)!=VOTE_KEYS:
            raise ValueError("INVALID_VOTE_DOCUMENT")
        expected=vote(stable_id,signed["intent_sha256"],pinned_prior,
                      payload["absence_head_sha256"],int(payload["run_id"]))
        if document!=expected:
            raise ValueError("VOTE_INTENT_OR_ANCESTRY_MISMATCH")
        pem=ballot["signer_public_pem"]
        if not isinstance(pem,str):
            raise ValueError("INVALID_VOTER_PUBLIC_KEY")
        _verify(canonical(document),ballot["signature_b64"],pem.encode("ascii"),key)
        seen_ids.add(sid)
        seen_keys.add(key)
        eligible=key not in revoked_keys
        all_votes.append({"historical_id":sid,"key_sha256":key,
                          "vote_sha256":hashlib.sha256(canonical(document)).hexdigest(),
                          "eligible":eligible,"declared_domain":registered["custody_domain"]})
        if eligible:
            authorizers.append(sid)
            domains.add(registered["custody_domain"])
    if len(authorizers)>=required and len(domains)>=required:
        status="HOLD_SIGNED_HISTORICAL_QUORUM_AUTHORITY_UNVERIFIED"
    else:
        status="HOLD_INSUFFICIENT_ELIGIBLE_HISTORICAL_QUORUM"
    return {"status":status,"intent_sha256":signed["intent_sha256"],
            "stable_identity":stable_id,
            "eligible_historical_voters":sorted(authorizers),
            "eligible_count":len(authorizers),
            "declared_domain_count":len(domains),
            "ballots":all_votes,"required":required,
            "succession_candidate_authenticated":len(authorizers)>=required and len(domains)>=required,
            "historical_identity_votes":1,
            "selected_successor":None,"independent_custody_verified":False,
            "succession_finality_verified":False}

def arbitrate_quorum(proposals,prior_claim,absence_claim,registry,stable_id,
                     pinned_prior,revoked_keys=(),required=3):
    if not isinstance(proposals,list) or not proposals:
        raise ValueError("MISSING_SUCCESSION_PROPOSALS")
    branches=[]
    seen=set()
    for proposal in proposals:
        if not isinstance(proposal,dict) or set(proposal)!={"claim","ballots"}:
            raise ValueError("INVALID_SUCCESSION_PROPOSAL")
        result=qualify_ballots(proposal["claim"],proposal["ballots"],
                prior_claim,absence_claim,registry,stable_id,pinned_prior,revoked_keys,required)
        if result["intent_sha256"] in seen:
            raise ValueError("REPLAYED_SUCCESSION_PROPOSAL")
        seen.add(result["intent_sha256"])
        branches.append(result)
    conflict=len(branches)>1
    return {"status":"HOLD_CONTESTED_SUCCESSION_QUORUM" if conflict else branches[0]["status"],
            "branches":branches,"conflicting_proposals":conflict,
            "selected_successor":None,"historical_identity_votes":1,
            "historical_forks_retained":True,
            "independent_custody_verified":False,"succession_finality_verified":False}
