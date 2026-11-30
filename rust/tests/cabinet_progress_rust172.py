#!/usr/bin/env python3
"""RUST-172 observational, bounded progress monitor for a turn-based arcade.

No game-state writes, synthetic terminal, or automated recovery. HOLD is
diagnostic only. Monotonic wall time prevents clock rollback affecting bounds.
"""
from collections import deque
import hashlib
import json
from dataclasses import dataclass, field
from typing import Optional

@dataclass
class ProgressMonitor:
    stall_seconds: float = 25.0
    max_samples: int = 64
    started_at: Optional[float] = None
    last_progress_at: Optional[float] = None
    prior_fingerprint: Optional[tuple] = None
    changes: int = 0
    samples: deque = field(default_factory=lambda: deque(maxlen=64))
    trace_chain: str = "0" * 64
    sample_count: int = 0
    retained_prefix_sha256: str = "0" * 64
    retained_chain: deque = field(default_factory=lambda: deque(maxlen=64))

    def observe(self, now: float, view: dict) -> str:
        if self.started_at is None:
            self.started_at = now
            self.last_progress_at = now
        if now < self.last_progress_at:
            raise ValueError("MONOTONIC_TIME_REVERSED")
        fingerprint = (view.get("turn"), view.get("rhythm"), view.get("active"),
                       view.get("event"), view.get("result"))
        changed = fingerprint != self.prior_fingerprint
        if changed:
            self.prior_fingerprint = fingerprint
            self.last_progress_at = now
            self.changes += 1
        sample = {
            "elapsed_ms": round((now-self.started_at)*1000),
            "turn": view.get("turn"), "rhythm": view.get("rhythm"),
            "active": view.get("active"), "result": view.get("result"),
            "changed": changed,
        }
        serialized = json.dumps(sample, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        self.trace_chain = hashlib.sha256(bytes.fromhex(self.trace_chain) + serialized).hexdigest()
        self.sample_count += 1
        if len(self.samples) == 64:
            self.retained_prefix_sha256 = self.retained_chain.popleft()
        self.samples.append(sample)
        self.retained_chain.append(self.trace_chain)
        if view.get("terminal"):
            return "TERMINAL"
        if now - self.last_progress_at >= self.stall_seconds:
            return "STALL_HOLD"
        return "ADVANCING" if changed else "WAITING"

    def summary(self, now: float) -> dict:
        return {
            "changes": self.changes,
            "sample_count_total": self.sample_count,
            "retained_prefix_sha256": self.retained_prefix_sha256,
            "retained_start_index": self.sample_count - len(self.samples),
            "trace_chain_sha256": self.trace_chain,
            "trace_scope": "local_observation_only_not_external_custody",
            "sample_count_retained": len(self.samples),
            "elapsed_seconds": round(now-self.started_at, 3) if self.started_at is not None else 0,
            "seconds_since_progress": round(now-self.last_progress_at, 3)
                if self.last_progress_at is not None else 0,
            "stall_seconds": self.stall_seconds,
            "samples": list(self.samples),
        }
