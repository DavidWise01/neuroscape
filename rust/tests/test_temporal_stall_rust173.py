#!/usr/bin/env python3
"""RUST-173 deterministic hash-chain and restart evidence boundary cases."""
import hashlib
import json
import unittest
from cabinet_progress_rust172 import ProgressMonitor

BASE={"turn":"TURN 1 / PLAYER","rhythm":"phase-0","active":"p",
      "event":"start","result":"","terminal":False}

class TemporalEvidenceTests(unittest.TestCase):
    def make(self, n=5):
        m=ProgressMonitor(stall_seconds=30)
        for i in range(n):
            m.observe(float(i),{**BASE,"event":str(i)})
        return m
    def test_deterministic_trace(self):
        self.assertEqual(self.make().trace_chain,self.make().trace_chain)
    def test_observation_change_changes_digest(self):
        m=self.make()
        k=self.make()
        k.observe(6,{**BASE,"event":"different"})
        self.assertNotEqual(m.trace_chain,k.trace_chain)
    def test_bounded_retention_full_commitment(self):
        m=self.make(100)
        self.assertEqual(len(m.samples),64)
        self.assertEqual(m.summary(100)["sample_count_total"],100)
        self.assertRegex(m.trace_chain,"^[0-9a-f]{64}$")
    def test_manual_first_link(self):
        m=ProgressMonitor()
        m.observe(0,BASE)
        sample=m.samples[0]
        raw=json.dumps(sample,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("utf-8")
        expected=hashlib.sha256(bytes(32)+raw).hexdigest()
        self.assertEqual(m.trace_chain,expected)
    def test_terminal_does_not_rewrite_chain(self):
        m=self.make()
        old=m.trace_chain
        self.assertEqual(m.observe(5,{**BASE,"terminal":True,"result":"DRAW"}),"TERMINAL")
        self.assertNotEqual(old,m.trace_chain)
        self.assertEqual(m.summary(5)["trace_chain_sha256"],m.trace_chain)
    def test_restart_is_new_observation_only(self):
        m=self.make()
        previous=m.trace_chain
        m.observe(7,{**BASE,"turn":"TURN 1 / PLAYER","event":"new match"})
        self.assertNotEqual(previous,m.trace_chain)
        self.assertEqual(m.sample_count,6)
    def test_stall_keeps_digest(self):
        m=ProgressMonitor(stall_seconds=10)
        m.observe(0,BASE)
        self.assertEqual(m.observe(10,BASE),"STALL_HOLD")
        self.assertEqual(m.sample_count,2)
        self.assertEqual(len(m.trace_chain),64)
    def test_trace_scope_is_local(self):
        self.assertEqual(self.make().summary(5)["trace_scope"],"local_observation_only_not_external_custody")

if __name__=="__main__":
    unittest.main()
