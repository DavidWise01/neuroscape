#!/usr/bin/env python3
"""RUST-172 synthetic tests for observer-only progress bounds."""
import unittest
from cabinet_progress_rust172 import ProgressMonitor

BASE={"turn":"TURN 1 / PLAYER","rhythm":"phase-0","active":"p","event":"begin","result":"","terminal":False}
class MonitorTests(unittest.TestCase):
    def test_initial_change(self):
        self.assertEqual(ProgressMonitor().observe(0,BASE),"ADVANCING")
    def test_short_idle(self):
        m=ProgressMonitor(stall_seconds=10);m.observe(0,BASE)
        self.assertEqual(m.observe(5,BASE),"WAITING")
    def test_stall(self):
        m=ProgressMonitor(stall_seconds=10);m.observe(0,BASE)
        self.assertEqual(m.observe(10,BASE),"STALL_HOLD")
    def test_action_changes_in_same_turn(self):
        m=ProgressMonitor(stall_seconds=10);m.observe(0,BASE)
        self.assertEqual(m.observe(9,{**BASE,"event":"draw"}),"ADVANCING")
        self.assertEqual(m.observe(15,BASE | {"event":"draw"}),"WAITING")
    def test_phase_advance(self):
        m=ProgressMonitor(stall_seconds=10);m.observe(0,BASE)
        self.assertEqual(m.observe(9,{**BASE,"rhythm":"phase-1"}),"ADVANCING")
    def test_terminal_precedes_stall(self):
        m=ProgressMonitor(stall_seconds=10);m.observe(0,BASE)
        self.assertEqual(m.observe(11,{**BASE,"terminal":True,"result":"DRAW"}),"TERMINAL")
    def test_bounded_memory(self):
        m=ProgressMonitor(stall_seconds=1000);m.observe(0,BASE)
        for n in range(1,200):m.observe(n,{**BASE,"event":str(n)})
        self.assertEqual(len(m.samples),64)
    def test_time_reversal_rejected(self):
        m=ProgressMonitor();m.observe(10,BASE)
        with self.assertRaises(ValueError):m.observe(9,BASE)
    def test_summary(self):
        m=ProgressMonitor(stall_seconds=10);m.observe(0,BASE)
        self.assertEqual(m.summary(3)["seconds_since_progress"],3)
if __name__ == "__main__":unittest.main()
