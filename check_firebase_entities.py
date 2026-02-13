#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import time
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

# TOML (Python 3.11+)
try:
    import tomllib
except Exception:
    import tomli as tomllib  # type: ignore

from google.cloud import firestore
from google.oauth2 import service_account


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("firebase-checker")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_iso(s: str) -> Optional[datetime]:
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
    """
    Seu agent grava: collection/{device_id}/samples/{auto_id}
    Então a query correta é em: collection(device_id).collection("samples")
    ordenando por "timestamp" (string ISO).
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


def check_stale(
    payload: Dict[str, Any], stale_intervals: int = 3
) -> Tuple[bool, str, Dict[str, Any]]:
    ts = payload.get("timestamp")
    dt = parse_iso(ts) if isinstance(ts, str) else None

    interval = None
    meta = payload.get("meta") or {}
    if isinstance(meta, dict):
        interval = meta.get("sample_interval_config_sec")

    try:
        interval = int(interval)
    except Exception:
        interval = None

    if dt is None or interval is None or interval <= 0:
        return (
            True,
            "schema_missing(timestamp/meta.sample_interval_config_sec inválidos)",
            {"timestamp": ts, "interval": interval},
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


def check_docker(
    payload: Dict[str, Any], min_running: int = 1, critical: Optional[List[str]] = None
) -> List[str]:
    msgs = []
    dock = payload.get("docker") or {}
    if not isinstance(dock, dict):
        return ["docker field missing/not a map"]

    enabled = dock.get("enabled")
    unavailable = dock.get("unavailable")
    count_running = dock.get("count_running")
    containers = dock.get("containers") or []

    if enabled is not True:
        msgs.append("docker.enabled != true")
    if unavailable is True:
        msgs.append("docker.unavailable == true (docker metrics failed)")
    try:
        cr = int(count_running)
        if cr < min_running:
            msgs.append(f"docker.count_running={cr} < min_running={min_running}")
    except Exception:
        msgs.append("docker.count_running inválido")

    # Checa apenas containers críticos (não precisa listar todos)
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


def check_processes(
    payload: Dict[str, Any], critical_match_targets: Optional[List[str]] = None
) -> List[str]:
    """
    Seu schema de processes é um map:
      processes: { <key>: { match_target, instances, states, pids, ... }, ... }
    Vamos procurar por match_target e garantir instances > 0.
    """
    msgs = []
    procs = payload.get("processes") or {}
    if not isinstance(procs, dict):
        return ["processes field missing/not a map"]

    if not critical_match_targets:
        return msgs

    found_targets = {t: False for t in critical_match_targets}

    for _, info in procs.items():
        if not isinstance(info, dict):
            continue
        mt = info.get("match_target")
        inst = info.get("instances")
        if isinstance(mt, str) and mt in found_targets:
            try:
                if int(inst) > 0:
                    found_targets[mt] = True
            except Exception:
                pass

    for t, ok in found_targets.items():
        if not ok:
            msgs.append(f"critical process not running (instances=0): {t}")

    return msgs


def main():
    import argparse

    p = argparse.ArgumentParser(description="Check SmartSentinel entities in Firestore")
    p.add_argument("config_toml", help="config.toml (mesmo do agent)")
    p.add_argument("entities_json", help="entities.json (lista de device_id e regras)")
    p.add_argument("--once", action="store_true", help="executa um ciclo e sai")
    args = p.parse_args()

    cfg = load_toml(args.config_toml)
    fb = cfg.get("firebase", {}) or {}

    if not fb.get("enable", False):
        raise SystemExit("firebase.enable=false no config.toml")

    project_id = fb["project_id"]
    cred_path = fb["credentials_json_path"]
    collection = fb.get("collection", "telemetry")

    creds = service_account.Credentials.from_service_account_file(cred_path)
    db = firestore.Client(project=project_id, credentials=creds)

    ent_cfg = load_json(args.entities_json)
    poll = int(ent_cfg.get("poll_interval_sec", 300))
    entities = ent_cfg.get("entities", [])

    def run_cycle():
        for e in entities:
            device_id = e.get("device_id")
            rules = e.get("rules", {}) or {}
            if not device_id:
                continue

            payload = get_latest_sample(db, collection, device_id)
            if payload is None:
                log.error("[MISSING] %s (no samples found)", device_id)
                continue

            stale_intervals = int(rules.get("stale_intervals", 3))
            min_running = int(rules.get("min_running_containers", 1))
            critical_containers = list(rules.get("critical_containers", []) or [])
            critical_proc_targets = list(
                rules.get("critical_process_match_targets", []) or []
            )

            is_bad, msg, details = check_stale(payload, stale_intervals=stale_intervals)
            docker_msgs = check_docker(
                payload, min_running=min_running, critical=critical_containers
            )
            proc_msgs = check_processes(
                payload, critical_match_targets=critical_proc_targets
            )

            if is_bad or docker_msgs or proc_msgs:
                log.error("[FAIL] %s | %s | stale_details=%s", device_id, msg, details)
                for m in docker_msgs:
                    log.error("  - docker: %s", m)
                for m in proc_msgs:
                    log.error("  - process: %s", m)
            else:
                log.info("[OK] %s | %s", device_id, msg)

    while True:
        t0 = time.time()
        run_cycle()
        if args.once:
            break
        elapsed = time.time() - t0
        time.sleep(max(1, poll - elapsed))


if __name__ == "__main__":
    main()
