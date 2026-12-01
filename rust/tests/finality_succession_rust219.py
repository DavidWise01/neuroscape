#!/usr/bin/env python3
"""RUST-219 — dual-signed finality-witness succession, read-only HOLD.

The historical RUST-217 witness registry remains frozen. Each proposed
replacement must be endorsed by its registered predecessor and the candidate,
using independent pre-pinned Ed25519 signing keys. The statement is tied to
the fixed acquisition head, finality commitment and a one-use challenge.
This qualification DOES NOT promote a replacement, confer recovery authority,
or prove that witness operators have independent beneficial control.
"""
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from publication_sessions_rust205 import digest
from finality_sessions_rust217 import audit_history

KEYS={"schema","predecessor_id","successor_id","session_head_sha256",
      "finality_pin","predecessor_key_sha256","successor_key_sha256",
      "previous_succession_sha256","challenge_sha256","epoch"}
CLAIM_KEYS={"statement","predecessor_public_pem","predecessor_signature_b64",
            "successor_public_pem","successor_signature_b64"}

def statement(predecessor_id,successor_id,session_head_sha256,finality_pin,
              predecessor_key_sha256,successor_key_sha256,
              previous_succession_sha256,challenge_sha256,epoch):
    if (not isinstance(predecessor_id,str) or not predecessor_id.strip() or
        not isinstance(successor_id,str) or not successor_id.strip() or
        predecessor_id==successor_id):
        raise ValueError("INVALID_FINALITY_SUCCESSION_IDENTITIES")
    if type(epoch) is not int or epoch<1:
        raise ValueError("INVALID_FINALITY_SUCCESSION_EPOCH")
    for name,value in (("SESSION",session_head_sha256),("FINALITY",finality_pin),
            ("OLD_KEY",predecessor_key_sha256),("NEW_KEY",successor_key_sha256),
            ("PARENT",previous_succession_sha256),("CHALLENGE",challenge_sha256)):
        _hash(value,name)
    if predecessor_key_sha256==successor_key_sha256:
        raise ValueError("FINALITY_SUCCESSION_SHARED_SIGNING_KEY")
    return {"schema":"rust219-finality-witness-succession-v1",
            "predecessor_id":predecessor_id,"successor_id":successor_id,
            "session_head_sha256":session_head_sha256,"finality_pin":finality_pin,
            "predecessor_key_sha256":predecessor_key_sha256,
            "successor_key_sha256":successor_key_sha256,
            "previous_succession_sha256":previous_succession_sha256,
            "challenge_sha256":challenge_sha256,"epoch":epoch}

def qualify(history,fixed_session_head,finality_pin,claims,successor_roots,
            fixed_prior_succession_head,used_challenges=(),expected_epoch=1,
            required=3):
    audit=audit_history(history,fixed_session_head,required)
    _hash(finality_pin,"FIXED_FINALITY_SUCCESSION_PIN")
    _hash(fixed_prior_succession_head,"FIXED_FINALITY_SUCCESSION_PARENT")
    if history[0]["finality_pin"]!=finality_pin:
        raise ValueError("FINALITY_SUCCESSION_FIXED_PIN_CONFLICT")
    if not isinstance(successor_roots,dict) or not isinstance(claims,list) or not claims:
        raise ValueError("MISSING_FINALITY_SUCCESSION_POLICY")
    if type(expected_epoch) is not int or expected_epoch<1:
        raise ValueError("INVALID_EXPECTED_FINALITY_SUCCESSION_EPOCH")
    if not isinstance(used_challenges,(list,set,tuple)):
        raise ValueError("INVALID_FINALITY_SUCCESSION_USED_CHALLENGES")
    for used in used_challenges:_hash(used,"CONSUMED_CHALLENGE")
    registry=history[0]["witness_key_pins"]
    seen_pairs=set();seen_keys=set();seen_challenges=set();branches={}
    for claim in claims:
        if not isinstance(claim,dict) or set(claim)!=CLAIM_KEYS:
            raise ValueError("INVALID_FINALITY_SUCCESSION_CLAIM")
        doc=claim["statement"]
        if not isinstance(doc,dict) or set(doc)!=KEYS:
            raise ValueError("INVALID_FINALITY_SUCCESSION_STATEMENT")
        expected=statement(**{k:doc[k] for k in (
            "predecessor_id","successor_id","session_head_sha256","finality_pin",
            "predecessor_key_sha256","successor_key_sha256",
            "previous_succession_sha256","challenge_sha256","epoch")})
        if doc!=expected:raise ValueError("NONCANONICAL_FINALITY_SUCCESSION")
        predecessor=doc["predecessor_id"];successor=doc["successor_id"]
        if predecessor not in registry or successor in registry:
            raise ValueError("FINALITY_SUCCESSION_UNREGISTERED_OR_EXISTING_WITNESS")
        if successor not in successor_roots:
            raise ValueError("FINALITY_SUCCESSION_UNPINNED_CANDIDATE")
        if (predecessor,successor) in seen_pairs:
            raise ValueError("DUPLICATE_FINALITY_SUCCESSION_PAIR")
        seen_pairs.add((predecessor,successor))
        if doc["session_head_sha256"]!=fixed_session_head or doc["finality_pin"]!=finality_pin:
            raise ValueError("FINALITY_SUCCESSION_ANCESTRY_CONFLICT")
        if (doc["previous_succession_sha256"]!=fixed_prior_succession_head or
            doc["epoch"]!=expected_epoch):
            raise ValueError("FINALITY_SUCCESSION_STALE_EPOCH_OR_PARENT")
        if doc["predecessor_key_sha256"]!=registry[predecessor]:
            raise ValueError("FINALITY_SUCCESSION_PREDECESSOR_REPIN")
        if doc["successor_key_sha256"]!=successor_roots[successor]:
            raise ValueError("FINALITY_SUCCESSION_SUCCESSOR_REPIN")
        if doc["successor_key_sha256"] in seen_keys:
            raise ValueError("FINALITY_SUCCESSION_REUSED_SUCCESSOR_KEY")
        seen_keys.add(doc["successor_key_sha256"])
        challenge=doc["challenge_sha256"]
        if challenge in seen_challenges or challenge in used_challenges:
            raise ValueError("FINALITY_SUCCESSION_REPLAYED_CHALLENGE")
        seen_challenges.add(challenge)
        if not isinstance(claim["predecessor_public_pem"],str) or not isinstance(claim["successor_public_pem"],str):
            raise ValueError("INVALID_FINALITY_SUCCESSION_PUBLIC_KEY")
        encoded=canonical(doc)
        _verify(encoded,claim["predecessor_signature_b64"],
                claim["predecessor_public_pem"].encode("ascii"),registry[predecessor])
        _verify(encoded,claim["successor_signature_b64"],
                claim["successor_public_pem"].encode("ascii"),successor_roots[successor])
        branches.setdefault(predecessor,[]).append({
            "successor_id":successor,"statement_sha256":digest(doc),
            "challenge_sha256":challenge})
    disputes={k:sorted(v,key=lambda p:p["successor_id"])
              for k,v in branches.items() if len(v)>1}
    return {"status":("HOLD_COMPETING_FINALITY_WITNESS_SUCCESSORS" if disputes
                else "HOLD_DUAL_SIGNED_FINALITY_SUCCESSION_UNAUTHORIZED"),
            "candidates":sum(len(v) for v in branches.values()),
            "contested_predecessors":disputes,
            "fixed_session_head_sha256":audit["session_head_sha256"],
            "signatures_verified":True,"independent_custody_verified":False,
            "active_successors":[],"replacement_authorized":False,
            "recovery_authorized":False}
