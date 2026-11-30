#!/usr/bin/env python3
"""RUST-174: replay retained temporal window from exact prefix anchor.

This proves integrity of retained local samples against a local commitment,
not completeness of discarded samples or independent custody.
"""
import hashlib
import json
import re

def replay_window(trace: dict) -> str:
    samples=trace.get("samples")
    total=trace.get("sample_count_total")
    start=trace.get("retained_start_index")
    anchor=trace.get("retained_prefix_sha256")
    final=trace.get("trace_chain_sha256")
    if (not isinstance(samples,list) or not samples or len(samples)>64
            or type(total) is not int or type(start) is not int
            or start<0 or total != start+len(samples)):
        raise ValueError("INVALID_WINDOW_BOUNDARIES")
    if any(not isinstance(x,str) or re.fullmatch("[0-9a-f]{64}",x) is None
           for x in (anchor,final)):
        raise ValueError("INVALID_CHAIN_DIGEST")
    if start==0 and anchor != "0"*64:
        raise ValueError("INVALID_GENESIS_ANCHOR")
    digest=anchor
    prior=-1
    for sample in samples:
        if not isinstance(sample,dict) or set(sample)!={"elapsed_ms","turn","rhythm","active","result","changed"}:
            raise ValueError("INVALID_SAMPLE_SCHEMA")
        elapsed=sample["elapsed_ms"]
        if type(elapsed) is not int or elapsed < 0 or elapsed < prior:
            raise ValueError("NONMONOTONIC_OBSERVATION_TIME")
        if type(sample["changed"]) is not bool:
            raise ValueError("INVALID_CHANGED_FLAG")
        prior=elapsed
        raw=json.dumps(sample,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("utf-8")
        digest=hashlib.sha256(bytes.fromhex(digest)+raw).hexdigest()
    if digest != final:
        raise ValueError("TRACE_REPLAY_MISMATCH")
    return digest
