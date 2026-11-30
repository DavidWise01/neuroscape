#!/usr/bin/env python3
"""RUST-198 — historical recovery chain and independently supplied challenge checks.

Every historical receipt is Ed25519 verified, parent-linked and epoch-monotone.
The most recent receipt must match a fresh challenge value supplied separately
from the receipt. A previously fixed predecessor digest is required for each
witness; changing that external pin together with the local chain defeats
rollback protection. Signatures and declared controllers are not proof of
independently governed custody. No automatic recovery authorization.
"""
import hashlib
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from external_recovery_rust197 import receipt,RECEIPT_KEYS,ATTEST_KEYS,GENESIS
from custody_survivability_rust196 import observe_custody_recovery

def _digest(doc):
    return hashlib.sha256(canonical(doc)).hexdigest()

def qualify_challenged_chains(chains,registry,fixed_predecessors,
                             challenges,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(registry,dict) or registry.get("schema")!="rust196-custody-v1" or not isinstance(registry.get("witnesses"),dict):
        raise ValueError("INVALID_CUSTODY_REGISTRY")
    witnesses=registry["witnesses"]
    if not isinstance(chains,dict) or not isinstance(fixed_predecessors,dict) or not isinstance(challenges,dict):
        raise ValueError("INVALID_RECOVERY_CHAIN_INPUT")
    if set(fixed_predecessors)!=set(witnesses) or set(challenges)!=set(witnesses):
        raise ValueError("INCOMPLETE_EXTERNAL_CHALLENGES_OR_PINS")
    for cid in witnesses:
        _hash(fixed_predecessors[cid],"FIXED_PREDECESSOR")
        _hash(challenges[cid],"CHALLENGE")
    if len(set(challenges.values()))!=len(challenges):
        raise ValueError("RECYCLED_OR_DUPLICATE_CHALLENGE")
    if not set(chains).issubset(witnesses):
        raise ValueError("UNREGISTERED_RECOVERY_CHAIN")
    seen_nonces=set();verified=[];branches={}
    for cid,chain in sorted(chains.items()):
        if not isinstance(chain,list) or len(chain)<2:
            raise ValueError("MISSING_HISTORICAL_RECOVERY_CHAIN")
        meta=witnesses[cid]
        predecessor=GENESIS
        last_epoch=0
        for i,attestation in enumerate(chain):
            if not isinstance(attestation,dict) or set(attestation)!=ATTEST_KEYS:
                raise ValueError("INVALID_CHAIN_ATTESTATION")
            document=attestation["receipt"]
            if not isinstance(document,dict) or set(document)!=RECEIPT_KEYS:
                raise ValueError("INVALID_CHAIN_RECEIPT")
            canonical_doc=receipt(**{k:document[k] for k in (
                "custodian_id","controller_id","domain_id","anchor_sha256",
                "recovery_epoch","previous_receipt_sha256","nonce_sha256")})
            if document!=canonical_doc or document["custodian_id"]!=cid:
                raise ValueError("NONCANONICAL_CHAIN_IDENTITY")
            if (document["controller_id"]!=meta["controller_id"] or
                document["domain_id"]!=meta["domain_id"] or
                document["anchor_sha256"]!=meta["anchor_sha256"]):
                raise ValueError("HISTORICAL_CUSTODY_OR_ANCHOR_REWRITE")
            if document["recovery_epoch"]!=last_epoch+1:
                raise ValueError("RECOVERY_EPOCH_GAP_OR_REPLAY")
            if document["previous_receipt_sha256"]!=predecessor:
                raise ValueError("BROKEN_RECOVERY_RECEIPT_PARENT")
            nonce=document["nonce_sha256"]
            if nonce in seen_nonces:
                raise ValueError("REPLAYED_CHAIN_NONCE")
            seen_nonces.add(nonce)
            if not isinstance(attestation["public_key_pem"],str):
                raise ValueError("INVALID_CHAIN_PUBLIC_KEY")
            payload=canonical(document)
            _verify(payload,attestation["signature_b64"],
                    attestation["public_key_pem"].encode("ascii"),meta["key_sha256"])
            last_epoch=document["recovery_epoch"]
            if i==len(chain)-2 and _digest(document)!=fixed_predecessors[cid]:
                raise ValueError("EXTERNAL_PREDECESSOR_PIN_CONFLICT")
            if i==len(chain)-1 and nonce!=challenges[cid]:
                raise ValueError("STALE_OR_UNEXPECTED_WITNESS_CHALLENGE")
            predecessor=_digest(document)
        record={"custodian_id":cid,"anchor_sha256":chain[-1]["receipt"]["anchor_sha256"],
                "epoch":last_epoch,"head_sha256":predecessor,
                "eligible":not meta["compromised"],"controller":meta["controller_id"],
                "domain":meta["domain_id"]}
        verified.append(record)
        key=(record["anchor_sha256"],record["epoch"])
        branches.setdefault(key,[]).append(record)
    represented=[]
    for (anchor_sha,epoch),members in sorted(branches.items()):
        active=[m for m in members if m["eligible"]]
        represented.append({"anchor_sha256":anchor_sha,"epoch":epoch,
            "custodians":sorted(m["custodian_id"] for m in members),
            "eligible":len(active),
            "claimed_controllers":len({m["controller"] for m in active}),
            "claimed_domains":len({m["domain"] for m in active})})
    candidates=[b for b in represented if b["eligible"]>=required
             and b["claimed_controllers"]>=required and b["claimed_domains"]>=required]
    if len(represented)>1:
        state="HOLD_CONFLICTING_CHALLENGED_RECOVERY_CHAINS"
    elif len(candidates)!=1:
        state="HOLD_INSUFFICIENT_CHALLENGED_RECOVERY_QUORUM"
    else:
        state="HOLD_CHALLENGED_QUORUM_CUSTODY_UNVERIFIED"
    return {"status":state,"branches":represented,"verified":verified,
            "missing":sorted(set(witnesses)-set(chains)),
            "candidate":candidates[0] if len(represented)==1 and len(candidates)==1 else None,
            "historical_signature_replay":True,"freshness_source_independent_verified":False,
            "custody_independence_verified":False,"recovery_authorized":False}

def observe_challenged_recovery(path,archive_claims,chains,registry,
                               fixed_predecessors,challenges,required=3):
    result=qualify_challenged_chains(chains,registry,fixed_predecessors,challenges,required)
    result["archive_replay_verified"]=False
    if result["candidate"] is None:
        return result
    replay=observe_custody_recovery(path,archive_claims,registry,required)
    if replay["candidate"] is None or replay["candidate"]["anchor_sha256"]!=result["candidate"]["anchor_sha256"]:
        result["status"]="HOLD_ARCHIVE_AND_CHALLENGE_QUORUM_CONFLICT"
        return result
    result["archive_replay_verified"]=bool(replay["local_archive_matches"])
    return result
