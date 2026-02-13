#!/usr/bin/env python3
"""SmartSentinel Central Watcher (v2)

- Reads live entity/rule config from Firestore collection: watcher_entities
- Reads latest telemetry from Firestore collection: telemetry
- Detects stale/health issues and:
  - writes a local JSONL queue (FAIL / RECOVERY) for downstream processing
  - sends email notifications with incident-based anti-spam
  - persists incident state locally so restarts don't spam

Run:
  python3 watcher_v2_firestore_entities.py --config watcher.toml

watcher.toml (minimum):
  [firebase]
  enable = true
  project_id = "monitor-f49c8"
  credentials_json_path = "/path/to/service-account.json"
  collection = "telemetry"

  [watcher]
  poll_interval_sec = 300
  entities_collection = "watcher_entities"
  entities_refresh_sec = 60
  state_path = "watcher_state.json"
  queue_enable = true
  queue_path = "alerts_queue.jsonl"
  default_stale_intervals = 3
  default_min_running_containers = 1

  [notify.email]
  enable = true
  smtp_host = "smtp.gmail.com"
  smtp_port = 587
  starttls = true
  username = "you@gmail.com"
  password = "APP_PASSWORD"
  from = "you@gmail.com"
  to = ["you@gmail.com"]
  cooldown_sec = 900
  reminder_sec = 21600
  send_recovery = true

Firestore schema:
  watcher_entities/{device_id}:
    enabled: bool (default true)
    rules: map
      expected_interval_sec: int
      stale_intervals: int
      require_docker: bool
      min_running_containers: int
      critical_containers: array[string]
      critical_process_match_targets: array[string]

  telemetry/{device_id}/samples/{sample_id}:
    (payload produced by agent)

  Note: some environments may also write "append-only" docs directly under telemetry/ with fields like device_id + ts.

"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import smtplib
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# TOML loader compat:
# - Python 3.11+: tomllib (stdlib)
# - Older: use `toml` package (pip install toml)
try:
    import tomllib  # type: ignore
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore
    import toml  # type: ignore

from google.cloud import firestore
from google.oauth2 import service_account


# -------------------------
# Logging
# -------------------------
LOG_LEVEL = os.environ.get("WATCHER_LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("watcher")


# -------------------------
# Utils
# -------------------------


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_any_timestamp(ts: Any) -> Optional[datetime]:
    """Parse timestamps coming from Firestore payload.

    Supports:
      - datetime (tz-aware or naive)
      - ISO8601 strings (with Z or +/-HH:MM)
      - numeric epoch seconds or milliseconds

    Returns tz-aware UTC datetime.
    """
    if ts is None:
        return None

    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc)
        return ts.astimezone(timezone.utc)

    # Epoch seconds / ms
    if isinstance(ts, (int, float)):
        v = float(ts)
        # Heuristic: treat big numbers as milliseconds
        if v > 1e12:
            v = v / 1000.0
        try:
            return datetime.fromtimestamp(v, tz=timezone.utc)
        except Exception:
            return None

    if isinstance(ts, str):
        s = ts.strip()
        # Handle trailing Z
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except Exception:
            return None

    return None


def _int_or_none(x: Any) -> Optional[int]:
    if x is None:
        return None
    try:
        return int(x)
    except Exception:
        return None


# -------------------------
# Email notify
# -------------------------


def send_email_smtp(
    smtp_host: str,
    smtp_port: int,
    username: str,
    password: str,
    mail_from: str,
    mail_to: List[str],
    subject: str,
    body: str,
    use_starttls: bool = True,
) -> None:
    msg = EmailMessage()
    msg["From"] = mail_from
    msg["To"] = ", ".join(mail_to)
    msg["Subject"] = subject
    msg.set_content(body)

    if use_starttls:
        context = ssl.create_default_context()
        with smtplib.SMTP(smtp_host, smtp_port, timeout=20) as s:
            s.ehlo()
            s.starttls(context=context)
            s.ehlo()
            if username:
                s.login(username, password)
            s.send_message(msg)
    else:
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL(smtp_host, smtp_port, context=context, timeout=20) as s:
            if username:
                s.login(username, password)
            s.send_message(msg)


# -------------------------
# State + queue
# -------------------------


def load_state(path: Path) -> Dict[str, Any]:
    try:
        if path.exists():
            with path.open("r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {"incidents": {}}


def save_state(path: Path, state: Dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        tmp.replace(path)
    except Exception:
        pass


def append_jsonl(path: Path, obj: Dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")
    except Exception:
        pass


# -------------------------
# Checks
# -------------------------


def check_stale(
    payload: Dict[str, Any], stale_intervals: int, expected_interval_sec: Optional[int]
) -> Tuple[bool, str, Dict[str, Any]]:
    """Returns (bad, msg, details).

    Timestamp sources (first found wins):
      - payload['timestamp']
      - payload['system']['timestamp']

    Interval sources (first found wins):
      - rules.expected_interval_sec (passed as expected_interval_sec)
      - payload['meta']['sample_interval_config_sec']

    Notes:
      - Some agents may store timestamp under system.timestamp only.
      - If timestamp/interval are missing, we return schema_missing.
    """

    # Timestamp
    # Some agents use 'timestamp', others 'system.timestamp', and some minimalist agents use 'ts'.
    ts_raw = payload.get("timestamp")
    if ts_raw is None:
        sys = payload.get("system") or {}
        if isinstance(sys, dict):
            ts_raw = sys.get("timestamp")
    if ts_raw is None:
        ts_raw = payload.get("ts")
    ts = parse_any_timestamp(ts_raw)

    # Interval
    interval = expected_interval_sec
    if interval is None:
        meta = payload.get("meta") or {}
        interval = _int_or_none(meta.get("sample_interval_config_sec"))

    if ts is None or interval is None or interval <= 0:
        return (
            True,
            "schema_missing(timestamp/interval)",
            {"timestamp": ts_raw, "interval": interval},
        )

    age_s = (utcnow() - ts).total_seconds()
    limit_s = stale_intervals * interval

    if age_s > limit_s:
        return (
            True,
            f"STALE age={int(age_s)}s > {int(limit_s)}s",
            {"age_s": age_s, "limit_s": limit_s, "interval": interval},
        )

    return (
        False,
        f"OK age={int(age_s)}s <= {int(limit_s)}s",
        {"age_s": age_s, "limit_s": limit_s, "interval": interval},
    )


def docker_enabled_in_payload(payload: Dict[str, Any]) -> bool:
    d = payload.get("docker") or {}
    if not isinstance(d, dict):
        return False
    return bool(d.get("enabled") is True)


def check_docker(
    payload: Dict[str, Any], min_running: int, critical_containers: List[str]
) -> List[str]:
    msgs: List[str] = []
    d = payload.get("docker") or {}
    if not isinstance(d, dict):
        msgs.append("docker.enabled != true")
        return msgs

    if d.get("enabled") is not True:
        msgs.append("docker.enabled != true")
        return msgs

    if d.get("unavailable") is True:
        msgs.append("docker.unavailable == true")
        return msgs

    count_running = _int_or_none(d.get("count_running"))
    if count_running is None:
        msgs.append("docker.count_running inválido")
    else:
        if count_running < min_running:
            msgs.append(f"docker.count_running {count_running} < {min_running}")

    # Normalize critical container list
    critical = [
        c.strip()
        for c in (critical_containers or [])
        if isinstance(c, str) and c.strip()
    ]

    containers = d.get("containers") or []
    names = set()
    if isinstance(containers, list):
        for c in containers:
            if isinstance(c, dict):
                n = c.get("name")
                if isinstance(n, str):
                    names.add(n)

    for need in critical:
        if need not in names:
            msgs.append(f"critical container missing: {need}")

    return msgs


def slugify(s: str) -> str:
    # Mirror agent's process keys: cmd__... with non-alnum -> _
    s = s.strip()
    s = s.replace(" ", "_")
    s = re.sub(r"[^a-zA-Z0-9_]+", "_", s)
    return s


def check_processes(payload: Dict[str, Any], critical_targets: List[str]) -> List[str]:
    msgs: List[str] = []
    procs = payload.get("processes") or {}
    if not isinstance(procs, dict):
        procs = {}

    # Normalize: ignore empty targets
    targets = [
        t.strip() for t in (critical_targets or []) if isinstance(t, str) and t.strip()
    ]
    if not targets:
        return msgs

    # Two strategies:
    # 1) If agent included match_target in each proc entry, we can search by value.
    # 2) Otherwise try to compute likely key from target (cmd__...)

    # Strategy 1: scan entries
    found_by_target: Dict[str, bool] = {t: False for t in targets}
    for _, info in procs.items():
        if isinstance(info, dict):
            mt = info.get("match_target")
            if isinstance(mt, str):
                for t in targets:
                    if mt == t:
                        found_by_target[t] = True

    # Strategy 2: heuristic keys
    for t in targets:
        if found_by_target.get(t):
            continue
        k = "cmd__" + slugify(t)
        if k in procs and isinstance(procs.get(k), dict):
            found_by_target[t] = True

    for t, ok in found_by_target.items():
        if not ok:
            msgs.append(f"critical process missing: {t}")

    return msgs


# -------------------------
# Firestore I/O
# -------------------------


@dataclass
class EntityRule:
    device_id: str
    enabled: bool
    rules: Dict[str, Any]


def load_entities_from_firestore(
    db: firestore.Client, entities_collection: str
) -> List[EntityRule]:
    """Fetch enabled entities from Firestore.

    Accepts docs with missing `enabled` (defaults to true).
    Expects doc id == device_id (recommended).
    """
    entities: List[EntityRule] = []
    try:
        # Prefer query filter
        q = db.collection(entities_collection)
        # Firestore allows where('enabled', '==', True), but some docs may miss 'enabled'.
        # We'll fetch all and filter client-side for robustness.
        for doc in q.stream():
            data = doc.to_dict() or {}
            device_id = doc.id
            enabled = data.get("enabled")
            if enabled is None:
                enabled = True
            enabled = bool(enabled)
            if not enabled:
                continue
            rules = data.get("rules") or {}
            if not isinstance(rules, dict):
                rules = {}
            entities.append(EntityRule(device_id=device_id, enabled=True, rules=rules))
    except Exception as e:
        log.error("Failed to load entities from Firestore: %r", e)

    return entities


def get_latest_sample(
    db: firestore.Client, telemetry_collection: str, device_id: str
) -> Optional[Dict[str, Any]]:
    """Get latest telemetry payload for device.

    Supports 3 telemetry layouts:
      A) Subcollection-per-device (your current layout):
           telemetry/{device_id}/samples/{sample_id}
      B) One-doc-per-device (legacy):
           telemetry/{device_id}
      C) Append-only root docs (legacy/minimal):
           telemetry/{autoId} with field device_id and ts/timestamp

    IMPORTANT:
      - Layout A needs no composite indexes (no where clause). We try order_by on common timestamp fields.
      - Layout C may need composite indexes for where+order_by; we fall back to index-free client-side selection.
    """

    # -----------------
    # Layout A: telemetry/{device_id}/samples/{...}
    # -----------------
    try:
        samples = (
            db.collection(telemetry_collection)
            .document(device_id)
            .collection("samples")
        )

        # Try server-side ordering (single-field index)
        for field_path in ("timestamp", "system.timestamp", "ts"):
            try:
                docs = list(
                    samples.order_by(field_path, direction=firestore.Query.DESCENDING)
                    .limit(1)
                    .stream()
                )
                if docs:
                    return docs[0].to_dict() or {}
            except Exception as e_ord:
                log.debug(
                    "samples.order_by(%s) failed for %s: %r",
                    field_path,
                    device_id,
                    e_ord,
                )

        # Fallback: document id ordering (often ISO timestamp)
        try:
            docs = list(
                samples.order_by("__name__", direction=firestore.Query.DESCENDING)
                .limit(1)
                .stream()
            )
            if docs:
                return docs[0].to_dict() or {}
        except Exception as e_name:
            log.debug("samples.order_by(__name__) failed for %s: %r", device_id, e_name)

        # Last resort: small window + pick newest locally
        docs = list(samples.limit(25).stream())
        if docs:
            best_payload: Optional[Dict[str, Any]] = None
            best_ts: Optional[datetime] = None
            for d in docs:
                p = d.to_dict() or {}
                ts_raw = p.get("timestamp")
                if ts_raw is None:
                    sys = p.get("system") or {}
                    if isinstance(sys, dict):
                        ts_raw = sys.get("timestamp")
                if ts_raw is None:
                    ts_raw = p.get("ts")
                ts = parse_any_timestamp(ts_raw)
                if ts is None:
                    continue
                if best_ts is None or ts > best_ts:
                    best_ts = ts
                    best_payload = p
            return (
                best_payload if best_payload is not None else (docs[0].to_dict() or {})
            )

        # If the subcollection exists but is empty
        return None
    except Exception as e:
        log.debug("Subcollection samples lookup failed for %s: %r", device_id, e)

    # -----------------
    # Layout B: telemetry/{device_id}
    # -----------------
    try:
        doc = db.collection(telemetry_collection).document(device_id).get()
        if doc.exists:
            data = doc.to_dict() or {}
            if data:
                return data
    except Exception as e:
        log.debug("Direct doc lookup failed for %s: %r", device_id, e)

    # -----------------
    # Layout C: append-only root docs with device_id field
    # -----------------
    try:
        col = db.collection(telemetry_collection)
        field_candidates = ["device_id", "deviceId", "device"]
        q = None
        for f_name in field_candidates:
            try:
                q = col.where(f_name, "==", device_id)
                probe = list(q.limit(1).stream())
                if probe:
                    break
                q = None
            except Exception:
                q = None
        if q is None:
            try:
                any_docs = list(col.limit(1).stream())
                if any_docs:
                    sd = any_docs[0].to_dict() or {}
                    log.debug(
                        "No telemetry match for %s using %s. Example doc has device_id=%r keys=%r",
                        device_id,
                        field_candidates,
                        sd.get("device_id"),
                        sorted(list(sd.keys()))[:30],
                    )
            except Exception:
                pass
            return None

        for field_path in ("timestamp", "system.timestamp", "ts"):
            try:
                docs = list(
                    q.order_by(field_path, direction=firestore.Query.DESCENDING)
                    .limit(1)
                    .stream()
                )
                if docs:
                    return docs[0].to_dict() or {}
            except Exception as e_ord:
                log.debug(
                    "order_by(%s) failed for %s: %r", field_path, device_id, e_ord
                )

        docs = list(q.limit(25).stream())
        if not docs:
            return None

        best_payload: Optional[Dict[str, Any]] = None
        best_ts: Optional[datetime] = None
        for d in docs:
            p = d.to_dict() or {}
            ts_raw = p.get("timestamp")
            if ts_raw is None:
                sys = p.get("system") or {}
                if isinstance(sys, dict):
                    ts_raw = sys.get("timestamp")
            if ts_raw is None:
                ts_raw = p.get("ts")
            ts = parse_any_timestamp(ts_raw)
            if ts is None:
                continue
            if best_ts is None or ts > best_ts:
                best_ts = ts
                best_payload = p

        return best_payload if best_payload is not None else (docs[0].to_dict() or {})

    except Exception as e:
        log.error("Failed to query telemetry for %s: %r", device_id, e)
        return None


# -------------------------
# Main
# -------------------------


def load_toml(path: str) -> Dict[str, Any]:
    """Load TOML across Python versions.

    Python 3.11+: uses stdlib tomllib
    Python <=3.10: uses `toml` third-party package
    """
    if tomllib is not None:
        with open(path, "rb") as f:
            return tomllib.load(f)  # type: ignore
    # Fallback
    with open(path, "r", encoding="utf-8") as f:
        return toml.load(f)  # type: ignore


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True, help="watcher TOML config")
    ap.add_argument("--once", action="store_true", help="run single cycle and exit")
    args = ap.parse_args()

    cfg = load_toml(args.config)
    fb = cfg.get("firebase", {}) or {}
    wcfg = cfg.get("watcher", {}) or {}
    ncfg = cfg.get("notify", {}) or {}
    email_cfg = ncfg.get("email", {}) or {}

    project_id = str(fb.get("project_id", "")).strip()
    cred_path = str(fb.get("credentials_json_path", "")).strip()
    telemetry_collection = str(fb.get("collection", "telemetry")).strip()

    if not project_id or not cred_path:
        raise SystemExit(
            "watcher.toml: firebase.project_id and firebase.credentials_json_path are required"
        )

    poll = int(wcfg.get("poll_interval_sec", 300))
    default_stale_intervals = int(wcfg.get("default_stale_intervals", 3))
    default_min_running = int(wcfg.get("default_min_running_containers", 1))

    entities_collection = str(
        wcfg.get("entities_collection", "watcher_entities")
    ).strip()
    entities_refresh_sec = int(wcfg.get("entities_refresh_sec", 60))

    # Queue + state
    state_path = Path(str(wcfg.get("state_path", "watcher_state.json")))
    queue_path = Path(str(wcfg.get("queue_path", "alerts_queue.jsonl")))
    queue_enable = bool(wcfg.get("queue_enable", True))

    # Email
    email_enabled = bool(email_cfg.get("enable", False))
    smtp_host = str(email_cfg.get("smtp_host", ""))
    smtp_port = int(email_cfg.get("smtp_port", 587))
    smtp_user = str(email_cfg.get("username", ""))
    smtp_pass = str(email_cfg.get("password", ""))
    mail_from = str(email_cfg.get("from", smtp_user))
    mail_to = list(email_cfg.get("to", []) or [])
    use_starttls = bool(email_cfg.get("starttls", True))
    email_cooldown_sec = int(email_cfg.get("cooldown_sec", 900))
    email_reminder_sec = int(email_cfg.get("reminder_sec", 21600))
    email_send_recovery = bool(email_cfg.get("send_recovery", True))

    # Firestore client
    creds = service_account.Credentials.from_service_account_file(cred_path)
    db = firestore.Client(project=project_id, credentials=creds)

    # Incident state
    state = load_state(state_path)
    incidents: Dict[str, Any] = (
        state.get("incidents", {}) if isinstance(state.get("incidents"), dict) else {}
    )

    # Entities cache
    entities_cache: List[EntityRule] = []
    last_refresh: float = 0.0

    log.info(
        "Central watcher up | project=%s telemetry=%s entities=%s poll=%ss refresh=%ss",
        project_id,
        telemetry_collection,
        entities_collection,
        poll,
        entities_refresh_sec,
    )

    def maybe_email(device_id: str, kind: str, subject: str, body: str) -> None:
        if not email_enabled:
            return
        if not smtp_host or not mail_to:
            log.error("Email enabled but smtp_host/to missing in watcher.toml")
            return
        try:
            send_email_smtp(
                smtp_host=smtp_host,
                smtp_port=smtp_port,
                username=smtp_user,
                password=smtp_pass,
                mail_from=mail_from,
                mail_to=mail_to,
                subject=subject,
                body=body,
                use_starttls=use_starttls,
            )
            log.info("[EMAIL] sent | %s | %s", device_id, kind)
        except Exception as e:
            log.error("[EMAIL] failed | %s | %s | %r", device_id, kind, e)

    def refresh_entities_if_needed() -> None:
        nonlocal entities_cache, last_refresh
        now = time.time()
        if (now - last_refresh) < entities_refresh_sec and entities_cache:
            return
        entities_cache = load_entities_from_firestore(db, entities_collection)
        last_refresh = now
        log.info("Entities refreshed | count=%d", len(entities_cache))

    def persist() -> None:
        save_state(state_path, {"incidents": incidents})

    def enqueue(event: Dict[str, Any]) -> None:
        if queue_enable:
            append_jsonl(queue_path, event)

    def run_cycle() -> None:
        refresh_entities_if_needed()

        if not entities_cache:
            log.warning("No enabled entities in %s", entities_collection)
            return

        now_epoch = time.time()
        for ent in entities_cache:
            device_id = ent.device_id
            rules = ent.rules or {}

            payload = get_latest_sample(db, telemetry_collection, device_id)
            if payload is None:
                # Treat missing doc as failure (incident)
                stale_msg = "MISSING telemetry doc"
                stale_details: Dict[str, Any] = {}
                docker_msgs: List[str] = []
                proc_msgs: List[str] = []
                bad = True
            else:
                stale_intervals = int(
                    rules.get("stale_intervals", default_stale_intervals)
                )
                expected_interval = _int_or_none(rules.get("expected_interval_sec"))

                bad, stale_msg, stale_details = check_stale(
                    payload, stale_intervals, expected_interval
                )

                critical_proc_targets = list(
                    rules.get("critical_process_match_targets", []) or []
                )
                proc_msgs = check_processes(payload, critical_proc_targets)

                require_docker = bool(rules.get("require_docker", False))
                min_running = int(
                    rules.get("min_running_containers", default_min_running)
                )
                critical_containers = list(rules.get("critical_containers", []) or [])

                docker_msgs = []
                if require_docker:
                    docker_msgs = check_docker(
                        payload, min_running, critical_containers
                    )

            failed = bad or bool(docker_msgs) or bool(proc_msgs)

            if failed:
                log.error("[FAIL] %s | %s | %s", device_id, stale_msg, stale_details)
                for m in docker_msgs:
                    log.error("  - docker: %s", m)
                for m in proc_msgs:
                    log.error("  - process: %s", m)

                kind = "stale" if bad else ("docker" if docker_msgs else "process")

                inc = incidents.get(device_id)
                is_new = not (isinstance(inc, dict) and inc.get("open") is True)
                if is_new:
                    inc = {
                        "open": True,
                        "kind": kind,
                        "first_seen": now_epoch,
                        "last_seen": now_epoch,
                        "count": 1,
                        "last_email_sent": 0.0,
                    }
                else:
                    inc["last_seen"] = now_epoch
                    inc["count"] = int(inc.get("count", 0)) + 1
                    inc["kind"] = kind

                inc["summary"] = stale_msg
                inc["details"] = {
                    "stale": stale_details,
                    "docker": docker_msgs,
                    "process": proc_msgs,
                }
                incidents[device_id] = inc

                enqueue(
                    {
                        "event": "FAIL",
                        "device_id": device_id,
                        "kind": kind,
                        "time_utc": utcnow().isoformat(),
                        "summary": stale_msg,
                        "details": inc.get("details"),
                        "incident": {
                            "open": True,
                            "first_seen": inc.get("first_seen"),
                            "last_seen": inc.get("last_seen"),
                            "count": inc.get("count"),
                        },
                    }
                )

                last_email = float(inc.get("last_email_sent", 0.0) or 0.0)
                should_email = is_new or (
                    (now_epoch - last_email)
                    >= max(email_reminder_sec, email_cooldown_sec)
                )
                if email_enabled and should_email:
                    subject = f"[SmartSentinel] FAIL {device_id} ({kind})"
                    body_lines = [
                        f"Device: {device_id}",
                        f"Time (UTC): {utcnow().isoformat()}",
                        f"Incident: {'NEW' if is_new else 'REMINDER'}",
                        f"Kind: {kind}",
                        f"Occurrences: {inc.get('count')}",
                        "",
                        f"Summary: {stale_msg}",
                        f"Details: {stale_details}",
                    ]
                    if docker_msgs:
                        body_lines.append("")
                        body_lines.append("Docker issues:")
                        body_lines.extend([f"- {x}" for x in docker_msgs])
                    if proc_msgs:
                        body_lines.append("")
                        body_lines.append("Process issues:")
                        body_lines.extend([f"- {x}" for x in proc_msgs])

                    maybe_email(device_id, kind, subject, "\n".join(body_lines))
                    inc["last_email_sent"] = now_epoch
                    incidents[device_id] = inc

            else:
                log.info("[OK] %s | %s", device_id, stale_msg)

                inc = incidents.get(device_id)
                if isinstance(inc, dict) and inc.get("open") is True:
                    inc["open"] = False
                    inc["closed_at"] = now_epoch
                    incidents[device_id] = inc

                    enqueue(
                        {
                            "event": "RECOVERY",
                            "device_id": device_id,
                            "time_utc": utcnow().isoformat(),
                            "incident": inc,
                        }
                    )

                    if email_enabled and email_send_recovery:
                        subject = f"[SmartSentinel] RECOVERY {device_id}"
                        body = "\n".join(
                            [
                                f"Device: {device_id}",
                                f"Time (UTC): {utcnow().isoformat()}",
                                "Status: RECOVERED",
                                "",
                                f"Incident kind: {inc.get('kind')}",
                                f"First seen (epoch): {inc.get('first_seen')}",
                                f"Closed at (epoch): {inc.get('closed_at')}",
                                f"Occurrences: {inc.get('count')}",
                            ]
                        )
                        maybe_email(device_id, "recovery", subject, body)

    while True:
        t0 = time.time()
        log.info("--- cycle start ---")
        run_cycle()
        persist()

        if args.once:
            log.info("--- once mode: exiting ---")
            break

        elapsed = time.time() - t0
        sleep_s = max(1, poll - elapsed)
        log.info(
            "--- cycle done (elapsed=%ss). sleeping %ss ---", int(elapsed), int(sleep_s)
        )
        try:
            time.sleep(sleep_s)
        except KeyboardInterrupt:
            log.info("Interrupted by user. Exiting.")
            break


if __name__ == "__main__":
    main()
