#!/usr/bin/env python3
"""RUST-199: signed challenge issuance and one-use recovery challenge ledger.

Issuer key is pre-pinned by the caller. An append-only consumption chain binds
the exact issued challenge to the matching signed recovery receipt. A fixed
prior head is essential: self-repinning or a single shared controller can still
rewrite local evidence. This verifier NEVER grants independent recovery power.
"""
import hashlib
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from recovery_chain_rust198 import qualify_challenged_chains

GENESIS="0"*64
ISSUE_KEYS={"schema","issuer_id","custodian_id","challenge_sha256","anchor_sha256",
            "recovery_epoch","prior_consumption_head_sha256","issue_sequence"}
ENVELOPE_KEYS={"issue","issuer_key_sha256","issuer_public_pem","signature_b64"}
CONSUME_KEYS={"schema","sequence","custodian_id","challenge_sha256",
              "issuance_sha256","receipt_sha256","previous_head_sha256",
              "entry_sha256"}

def digest(document):
    return hashlib.sha256(canonical(document)).hexdigest()

def issuance(issuer_id,custodian_id,challenge_sha256,anchor_sha256,
             recovery_epoch,prior_consumption_head_sha256,issue_sequence):
    if any(not isinstance(v,str) or not v.strip() for v in (issuer_id,custodian_id)):
        raise ValueError("INVALID_CHALLENGE_IDENTITY")
    for name,v in (("CHALLENGE",challenge_sha256),("ANCHOR",anchor_sha256),
                   ("PRIOR_HEAD",prior_consumption_head_sha256)):
        _hash(v,name)
    if type(recovery_epoch) is not int or recovery_epoch<1 or type(issue_sequence) is not int or issue_sequence<1:
        raise ValueError("INVALID_CHALLENGE_SEQUENCE")
    return {"schema":"rust199-issued-challenge-v1","issuer_id":issuer_id,
            "custodian_id":custodian_id,"challenge_sha256":challenge_sha256,
            "anchor_sha256":anchor_sha256,"recovery_epoch":recovery_epoch,
            "prior_consumption_head_sha256":prior_consumption_head_sha256,
            "issue_sequence":issue_sequence}

def verify_issuance(envelope,trusted_issuers):
    if not isinstance(envelope,dict) or set(envelope)!=ENVELOPE_KEYS or not isinstance(trusted_issuers,dict):
        raise ValueError("INVALID_ISSUANCE_ENVELOPE")
    doc=envelope["issue"]
    if not isinstance(doc,dict) or set(doc)!=ISSUE_KEYS:
        raise ValueError("INVALID_ISSUANCE_SCHEMA")
    expected=issuance(**{key:doc[key] for key in (
            "issuer_id","custodian_id","challenge_sha256","anchor_sha256",
            "recovery_epoch","prior_consumption_head_sha256","issue_sequence")})
    if doc!=expected:
        raise ValueError("NONCANONICAL_CHALLENGE")
    issuer=doc["issuer_id"]
    if issuer not in trusted_issuers:
        raise ValueError("UNREGISTERED_CHALLENGE_ISSUER")
    _hash(trusted_issuers[issuer],"TRUSTED_ISSUER_KEY")
    if envelope["issuer_key_sha256"]!=trusted_issuers[issuer]:
        raise ValueError("ISSUER_KEY_REPIN")
    if not isinstance(envelope["issuer_public_pem"],str):
        raise ValueError("INVALID_ISSUER_PUBLIC_KEY")
    _verify(canonical(doc),envelope["signature_b64"],
            envelope["issuer_public_pem"].encode("ascii"),trusted_issuers[issuer])
    return digest(doc)

def consumption_entry(sequence,custodian_id,challenge_sha256,
                      issuance_sha256,receipt_sha256,previous_head_sha256):
    if type(sequence) is not int or sequence<1 or not isinstance(custodian_id,str) or not custodian_id.strip():
        raise ValueError("INVALID_CONSUMPTION_SEQUENCE")
    for label,value in (("CHALLENGE",challenge_sha256),("ISSUANCE",issuance_sha256),
                        ("RECEIPT",receipt_sha256),("PARENT",previous_head_sha256)):
        _hash(value,label)
    body={"schema":"rust199-consumption-v1","sequence":sequence,
          "custodian_id":custodian_id,"challenge_sha256":challenge_sha256,
          "issuance_sha256":issuance_sha256,"receipt_sha256":receipt_sha256,
          "previous_head_sha256":previous_head_sha256}
    return {**body,"entry_sha256":digest(body)}

def audit_consumption(history,fixed_head):
    _hash(fixed_head,"FIXED_CONSUMPTION_HEAD")
    if not isinstance(history,list):
        raise ValueError("INVALID_CONSUMPTION_HISTORY")
    used=set();issues=set();head=GENESIS
    for i,entry in enumerate(history):
        if not isinstance(entry,dict) or set(entry)!=CONSUME_KEYS:
            raise ValueError("INVALID_CONSUMPTION_ENTRY")
        expected=consumption_entry(entry["sequence"],entry["custodian_id"],
            entry["challenge_sha256"],entry["issuance_sha256"],
            entry["receipt_sha256"],entry["previous_head_sha256"])
        if entry!=expected or entry["previous_head_sha256"]!=head:
            raise ValueError("CONSUMPTION_CHAIN_REWRITE")
        if entry["sequence"]!=i+1:
            raise ValueError("CONSUMPTION_SEQUENCE_GAP")
        if entry["challenge_sha256"] in used or entry["issuance_sha256"] in issues:
            raise ValueError("CHALLENGE_ALREADY_CONSUMED")
        used.add(entry["challenge_sha256"]);issues.add(entry["issuance_sha256"])
        head=entry["entry_sha256"]
    if head!=fixed_head:
        raise ValueError("FIXED_CONSUMPTION_HEAD_CONFLICT")
    return {"head_sha256":head,"used_challenges":used,"used_issuances":issues}

def qualify_and_consume(chains,registry,fixed_predecessors,envelopes,
                        trusted_issuers,history,fixed_head,required=3):
    prior=audit_consumption(history,fixed_head)
    if not isinstance(envelopes,list) or not envelopes:
        raise ValueError("MISSING_SIGNED_CHALLENGES")
    challenges={};verified={}
    for env in envelopes:
        issue_hash=verify_issuance(env,trusted_issuers)
        doc=env["issue"];cid=doc["custodian_id"]
        if cid in challenges or cid not in registry["witnesses"]:
            raise ValueError("DUPLICATE_OR_UNKNOWN_CHALLENGE_TARGET")
        if doc["challenge_sha256"] in prior["used_challenges"] or issue_hash in prior["used_issuances"]:
            raise ValueError("CHALLENGE_ALREADY_CONSUMED")
        if doc["prior_consumption_head_sha256"]!=fixed_head or doc["issue_sequence"]!=len(history)+1:
            raise ValueError("STALE_ISSUANCE_HIGHWATER")
        if doc["anchor_sha256"]!=registry["witnesses"][cid]["anchor_sha256"]:
            raise ValueError("ISSUED_ANCHOR_SUBSTITUTION")
        challenges[cid]=doc["challenge_sha256"]
        verified[cid]=(issue_hash,doc)
    if set(challenges)!=set(registry["witnesses"]):
        raise ValueError("INCOMPLETE_ISSUANCE_TARGET_SET")
    result=qualify_challenged_chains(chains,registry,fixed_predecessors,challenges,required)
    result["consumption_candidate"]=None
    result["recovery_authorized"]=False
    if result["candidate"] is None:
        result["status"]="HOLD_SIGNED_ISSUANCE_WITHOUT_RECOVERY_QUORUM"
        return result
    # Qualification is read-only. Even a quorum is NOT actual custody proof.
    proposed=[];current=fixed_head
    for cid in sorted(chains):
        if cid not in verified:
            raise ValueError("MISSING_ISSUANCE_FOR_CHAIN")
        doc=chains[cid][-1]["receipt"]
        issue_hash,issue_doc=verified[cid]
        if doc["recovery_epoch"]!=issue_doc["recovery_epoch"] or doc["nonce_sha256"]!=issue_doc["challenge_sha256"]:
            raise ValueError("ISSUANCE_RECEIPT_BINDING_MISMATCH")
        if issue_doc["challenge_sha256"] in prior["used_challenges"]:
            raise ValueError("CHALLENGE_ALREADY_CONSUMED")
        entry=consumption_entry(len(history)+len(proposed)+1,cid,
            issue_doc["challenge_sha256"],issue_hash,digest(doc),current)
        current=entry["entry_sha256"];proposed.append(entry)
    result["consumption_candidate"]=proposed
    result["candidate_head_sha256"]=current
    result["status"]="HOLD_PREPARED_CHALLENGE_CONSUMPTION_NOT_FINAL"
    result["issuer_independence_verified"]=False
    return result
