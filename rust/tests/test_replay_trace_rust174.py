#!/usr/bin/env python3
"""RUST-174 deterministic positive and adversarial replay fixtures."""
import copy
import unittest
from cabinet_progress_rust172 import ProgressMonitor
from replay_trace_rust174 import replay_window

BASE={"turn":"TURN 1 / PLAYER","rhythm":"phase-0","active":"p","event":"boot","result":"","terminal":False}
def trace(n):
    m=ProgressMonitor(stall_seconds=10000)
    for i in range(n):
        m.observe(float(i),{**BASE,"event":str(i),"turn":f"TURN {i+1} / PLAYER"})
    return m.summary(float(n))

class ReplayCases(unittest.TestCase):
    def reject(self,t):
        with self.assertRaises(ValueError):replay_window(t)
    def test_short_replay(self):
        t=trace(6);self.assertEqual(replay_window(t),t["trace_chain_sha256"])
    def test_evicted_prefix_replay(self):
        t=trace(100);self.assertEqual(t["retained_start_index"],36)
        self.assertEqual(replay_window(t),t["trace_chain_sha256"])
    def test_reorder_rejected(self):
        t=trace(5);t["samples"][2],t["samples"][3]=t["samples"][3],t["samples"][2];self.reject(t)
    def test_missing_sample_rejected(self):
        t=trace(6);del t["samples"][2];self.reject(t)
    def test_forged_content_rejected(self):
        t=trace(4);t["samples"][1]["turn"]="FORGED";self.reject(t)
    def test_modified_final_rejected(self):
        t=trace(100);t["trace_chain_sha256"]="f"*64;self.reject(t)
    def test_modified_anchor_rejected(self):
        t=trace(100);t["retained_prefix_sha256"]="f"*64;self.reject(t)
    def test_bad_genesis_rejected(self):
        t=trace(4);t["retained_prefix_sha256"]="a"*64;self.reject(t)
    def test_bad_window_count_rejected(self):
        t=trace(4);t["sample_count_total"]=7;self.reject(t)
    def test_backward_time_rejected(self):
        t=trace(4);t["samples"][3]["elapsed_ms"]=-1;self.reject(t)
    def test_extra_field_rejected(self):
        t=trace(4);t["samples"][0]["pretend_pass"]=True;self.reject(t)

if __name__=="__main__":
    unittest.main()
