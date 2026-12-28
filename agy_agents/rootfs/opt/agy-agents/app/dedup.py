"""SQLite TTL cooldown cache for deduplicating noisy webhook alerts."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Any

from app.store import AgentStore


@dataclass(frozen=True)
class DedupDecision:
    """Result of checking a webhook dedup key against the TTL cache."""

    is_duplicate: bool
    remaining_seconds: int
    hit_count: int
    dedup_key: str


class DedupCache:
    """Atomic per-agent SQLite cooldown cache shared with the store DB."""

    def __init__(self, store: AgentStore) -> None:
        self.store = store

    @staticmethod
    def compute_key(extracted_fields: dict[str, Any], keys: list[str]) -> str:
        """Build a canonical normalized key string, or '' if all fields are empty."""
        parts: list[str] = []
        has_value = False
        for key in keys:
            k = key.strip()
            if not k:
                continue
            raw = extracted_fields.get(k)
            val = "" if raw is None else str(raw).strip().lower()
            if val:
                has_value = True
            parts.append(f"{k}={val}")
        if not has_value:
            return ""
        return "|".join(parts)

    def check_and_record(
        self,
        agent_id: str,
        dedup_key: str,
        cooldown_seconds: int,
        *,
        now: float | None = None,
    ) -> DedupDecision:
        """Atomically purge expired entries and record or reject a duplicate key."""
        if not dedup_key or cooldown_seconds <= 0:
            return DedupDecision(
                is_duplicate=False,
                remaining_seconds=0,
                hit_count=1,
                dedup_key=dedup_key,
            )

        ts = time.time() if now is None else now
        fingerprint = hashlib.sha256(f"{agent_id}:{dedup_key}".encode()).hexdigest()

        with self.store._db_lock, self.store.connect_db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM dedup_cache WHERE expires_at <= ?", (ts,))
            row = conn.execute(
                """
                SELECT expires_at, hit_count FROM dedup_cache
                WHERE agent_id = ? AND dedup_key = ?
                """,
                (agent_id, dedup_key),
            ).fetchone()
            if row is not None:
                hit_count = int(row["hit_count"]) + 1
                remaining = max(1, int(round(float(row["expires_at"]) - ts)))
                conn.execute(
                    """
                    UPDATE dedup_cache SET hit_count = ?
                    WHERE agent_id = ? AND dedup_key = ?
                    """,
                    (hit_count, agent_id, dedup_key),
                )
                conn.commit()
                return DedupDecision(
                    is_duplicate=True,
                    remaining_seconds=remaining,
                    hit_count=hit_count,
                    dedup_key=dedup_key,
                )

            expires_at = ts + cooldown_seconds
            conn.execute(
                """
                INSERT INTO dedup_cache (
                    agent_id, dedup_key, fingerprint, created_at, expires_at, hit_count
                )
                VALUES (?, ?, ?, ?, ?, 1)
                """,
                (agent_id, dedup_key, fingerprint, ts, expires_at),
            )
            conn.commit()
            return DedupDecision(
                is_duplicate=False,
                remaining_seconds=cooldown_seconds,
                hit_count=1,
                dedup_key=dedup_key,
            )
