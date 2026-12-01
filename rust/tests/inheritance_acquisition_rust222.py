#!/usr/bin/env python3
"""RUST-222 — bounded HTTPS acquisition of inheritance-finality witnesses.

RUST-216 transport validates exact raw-body SHA-256 pins, witness identity,
HTTPS URLs, response status, size, and redirect refusal. RUST-221 replays
all RUST-220 signed succession history before evaluating competing claims.
Every external source/pin is caller-provided, not proof of independent custody.
The output never activates successors, changes witness keys, or grants recovery.
"""
from finality_acquisition_rust216 import acquire_finality
from finality_inheritance_rust221 import qualify_inheritance

def reconcile_external_inheritance(history,session_head,finality_pin,epochs,epoch_head,
                                  sources,body_pins,key_pins,statement_pin,
                                  prior_anchor_pin,fetch=None,required=3,
                                  consumed_challenges=()):
    acquired=acquire_finality(sources,body_pins,fetch,required)
    qualified=qualify_inheritance(history,session_head,finality_pin,epochs,epoch_head,
            acquired["claims"],key_pins,statement_pin,prior_anchor_pin,
            consumed_challenges,required)
    return {**qualified,
            "acquisition_receipts":acquired["observations"],
            "live_https_retrieval":acquired["live_https_retrieval"],
            "independent_custody_verified":False,
            "active_successors":[],
            "replacement_authorized":False,
            "recovery_authorized":False}
