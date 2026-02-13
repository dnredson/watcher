#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Central Firestore watcher for SmartSentinel.

Reads:
  - watcher.toml (central config: firestore credentials + defaults)
  - entities.json (device_id list + per-entity rules)

Checks per entity:
  1) Freshness (staleness): if now - last_timestamp > stale_intervals * interval
     - interval is read from payload.meta.sample_interval_config_sec when available
     - otherwise falls back to rules.expected_interval_sec (useful during agent rollout)

  2) Docker health (optional): only if rules.require_docker=true OR docker.enabled==true
     - checks docker.unavailable, docker.count_running, and optional critical containers

  3) Process health (optional): ensures configured match_target entries have instances > 0

Notes:
  - The agent writes samples at: telemetry/{device_id}/samples/{auto_id}
  - The watcher fetches the latest sample by ordering the 'timestamp' string.
"""

import json
import time
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

# TOML loader
try:
    import tomllib  # py>=3.11
except Exception:
    import tomli as tomllib  # type: ignore

from google.cloud import firestore
from google.oauth2 import service_account


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("central-watcher")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_iso(s: str) -> Optional[datetime]:
    """Parse ISO-8601 timestamps, handling trailing 'Z'."""
    if not s or not isinstance(s, str):
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def load_toml(path: str) -> Dict[str, Any]:
    with open(path, "rb") as f:
        return tomllib.load(f)


def load_json(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def get_latest_sample(db, collection: str, device_id: str) -> Optional[Dict[str, Any]]:
    """Fetch latest sample for a device_id.

    Agent path: collection/{device_id}/samples/{auto_id}
    """
    q = (
        db.collection(collection)
        .document(device_id)
        .collection("samples")
        .order_by("timestamp", direction=firestore.Query.DESCENDING)
        .limit(1)
    )
    docs = list(q.stream())
    if not docs:
        return None
    return docs[0].to_dict()


def _int_or_none(x: Any) -> Optional[int]:
    try:
        if x is None:
            return None
        return int(x)
    except Exception:
        return None


def check_stale(
    payload: Dict[str, Any],
    stale_intervals: int,
    expected_interval_sec: Optional[int],
) -> Tuple[bool, str, Dict[str, Any]]:
    """Return (is_bad, message, details)."""

    ts = payload.get("timestamp")
    dt = parse_iso(ts) if isinstance(ts, str) else None

    # Prefer meta.sample_interval_config_sec
    interval: Optional[int] = None
    meta = payload.get("meta") or {}
    if isinstance(meta, dict):
        interval = _int_or_none(meta.get("sample_interval_config_sec"))

    # Fallback during rollout
    if interval is None and expected_interval_sec is not None:
        interval = _int_or_none(expected_interval_sec)

    if dt is None or interval is None or interval <= 0:
        return (
            True,
            "schema_missing(timestamp invalid or missing interval)",
            {
                "timestamp": ts,
                "interval": interval,
                "expected_interval_sec": expected_interval_sec,
            },
        )

    age = (utcnow() - dt).total_seconds()
    deadline = stale_intervals * interval

    if age > deadline:
        return (
            True,
            f"STALE age={int(age)}s > {deadline}s ({stale_intervals}x{interval})",
            {
                "age_sec": age,
                "deadline_sec": deadline,
                "interval_sec": interval,
                "last_timestamp": ts,
            },
        )

    return (
        False,
        f"OK age={int(age)}s <= {deadline}s",
        {
            "age_sec": age,
            "deadline_sec": deadline,
            "interval_sec": interval,
            "last_timestamp": ts,
        },
    )


def docker_enabled_in_payload(payload: Dict[str, Any]) -> bool:
    dock = payload.get("docker")
    return isinstance(dock, dict) and dock.get("enabled") is True


def check_docker(
    payload: Dict[str, Any], min_running: int, critical: List[str]
) -> List[str]:
    msgs: List[str] = []
    dock = payload.get("docker") or {}
    if not isinstance(dock, dict):
        return ["docker missing/not a map"]

    enabled = dock.get("enabled")
    unavailable = dock.get("unavailable")
    count_running = dock.get("count_running")
    containers = dock.get("containers") or []

    if enabled is not True:
        msgs.append("docker.enabled != true")

    if unavailable is True:
        msgs.append("docker.unavailable == true (docker metrics failed)")

    cr = _int_or_none(count_running)
    if cr is None:
        msgs.append("docker.count_running inválido")
    else:
        if cr < min_running:
            msgs.append(f"docker.count_running={cr} < min_running={min_running}")

    # Only check critical names (avoid huge lists)
    critical = [c for c in (critical or []) if isinstance(c, str) and c.strip()]
    if critical:
        names = set()
        if isinstance(containers, list):
            for c in containers:
                if isinstance(c, dict) and isinstance(c.get("name"), str):
                    names.add(c["name"])
        for need in critical:
            if need not in names:
                msgs.append(f"critical container missing: {need}")

    return msgs


def check_processes(payload: Dict[str, Any], critical_targets: List[str]) -> List[str]:
    """Ensure configured match_target entries are running (instances > 0)."""
    msgs: List[str] = []
    critical_targets = [
        t for t in (critical_targets or []) if isinstance(t, str) and t.strip()
    ]
    if not critical_targets:
        return msgs

    procs = payload.get("processes") or {}
    if not isinstance(procs, dict):
        return ["processes missing/not a map"]

    ok = {t: False for t in critical_targets}

    for info in procs.values():
        if not isinstance(info, dict):
            continue
        mt = info.get("match_target")
        inst = info.get("instances")
        if isinstance(mt, str) and mt in ok:
            if (_int_or_none(inst) or 0) > 0:
                ok[mt] = True

    for t, v in ok.items():
        if not v:
            msgs.append(f"critical process not running: {t}")

    return msgs


def main():
    import argparse

    p = argparse.ArgumentParser(description="Central Watcher (Firestore)")
    p.add_argument("--config", required=True, help="watcher.toml (central)")
    p.add_argument("--entities", required=True, help="entities.json (device_id list)")
    p.add_argument("--once", action="store_true", help="run one cycle and exit")
    args = p.parse_args()

    cfg = load_toml(args.config)
    fb = cfg.get("firebase", {}) or {}
    wcfg = cfg.get("watcher", {}) or {}

    project_id = fb["project_id"]
    cred_path = fb["credentials_json_path"]
    collection = fb.get("collection", "telemetry")

    poll = int(wcfg.get("poll_interval_sec", 300))
    default_stale_intervals = int(wcfg.get("default_stale_intervals", 3))
    default_min_running = int(wcfg.get("default_min_running_containers", 1))

    creds = service_account.Credentials.from_service_account_file(cred_path)
    db = firestore.Client(project=project_id, credentials=creds)

    ent_cfg = load_json(args.entities)
    entities = ent_cfg.get("entities", [])

    log.info(
        "Central watcher up | project=%s collection=%s poll=%ss entities=%s",
        project_id,
        collection,
        poll,
        len(entities),
    )

    def run_cycle():
        for e in entities:
            device_id = e.get("device_id")
            rules = e.get("rules", {}) or {}
            if not device_id:
                continue

            payload = get_latest_sample(db, collection, device_id)
            if payload is None:
                log.error("[MISSING] %s | no samples found", device_id)
                continue

            stale_intervals = int(rules.get("stale_intervals", default_stale_intervals))
            expected_interval = _int_or_none(rules.get("expected_interval_sec", None))

            # Freshness
            bad, stale_msg, stale_details = check_stale(
                payload, stale_intervals, expected_interval
            )

            # Processes
            critical_proc_targets = list(
                rules.get("critical_process_match_targets", []) or []
            )
            proc_msgs = check_processes(payload, critical_proc_targets)

            # Docker (optional)
            require_docker = bool(rules.get("require_docker", False))
            min_running = int(rules.get("min_running_containers", default_min_running))
            critical_containers = list(rules.get("critical_containers", []) or [])

            docker_msgs: List[str] = []
            if require_docker or docker_enabled_in_payload(payload):
                docker_msgs = check_docker(payload, min_running, critical_containers)

            if bad or docker_msgs or proc_msgs:
                log.error("[FAIL] %s | %s | %s", device_id, stale_msg, stale_details)
                for m in docker_msgs:
                    log.error("  - docker: %s", m)
                for m in proc_msgs:
                    log.error("  - process: %s", m)
            else:
                log.info("[OK] %s | %s", device_id, stale_msg)

    while True:
        t0 = time.time()
        run_cycle()
        if args.once:
            break
        elapsed = time.time() - t0
        time.sleep(max(1, poll - elapsed))


if __name__ == "__main__":
    main()
