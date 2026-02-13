# SmartSentinel Central Watcher (v2)

Central monitoring service for SmartSentinel agents.

This watcher:

* Reads **entities + rules dynamically from Firestore** (`watcher_entities` collection)
* Reads latest telemetry from Firestore (`telemetry` collection)
* Detects:

  * Stale agents
  * Docker failures
  * Missing critical containers
  * Missing critical processes
* Sends email notifications (with anti-spam logic)
* Writes a local JSONL event queue (FAIL / RECOVERY)
* Persists incident state locally (prevents spam after restart)

---

## 🔥 Firestore Structure

### 1️⃣ Entities (dynamic config)

Collection:

```
watcher_entities/{device_id}
```

Example document:

```json
{
  "enabled": true,
  "rules": {
    "expected_interval_sec": 600,
    "stale_intervals": 3,
    "require_docker": true,
    "min_running_containers": 1,
    "critical_containers": ["magistrala-timescale"],
    "critical_process_match_targets": [
      "/usr/bin/python3 /home/ubuntu/adapter/src/main.py"
    ]
  }
}
```

> The document ID must be the `device_id`.

---

### 2️⃣ Telemetry (agent output)

Current layout supported:

```
telemetry/{device_id}/samples/{sample_id}
```

The watcher automatically finds the latest sample.

Legacy layouts are also supported.

---

## 🚀 Installation

### 1️⃣ Create virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2️⃣ Install dependencies

```bash
pip install -r requirements.txt
```

---

## 📦 requirements.txt

```
google-cloud-firestore>=2.11.0
google-auth>=2.22.0
toml>=0.10.2; python_version < "3.11"
```

> Python 3.11+ does not need `toml` (uses stdlib `tomllib`).

---

## ⚙️ watcher.toml (example)

```toml
[firebase]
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
```

---

## ▶️ Running

### Run normally (looping mode)

```bash
python3 watcher_v2_firestore_entities.py --config watcher.toml
```

### Run once (debug mode)

```bash
WATCHER_LOG_LEVEL=DEBUG python3 watcher_v2_firestore_entities.py --config watcher.toml --once
```

---

## 📬 Email Anti-Spam Logic

The watcher:

* Sends email on NEW incident
* Sends reminder after `reminder_sec`
* Respects `cooldown_sec`
* Sends recovery email (if enabled)
* Persists state in `watcher_state.json`

This prevents email storms.

---

## 🧾 Generated Files (runtime)

These are created automatically:

* `watcher_state.json`
* `alerts_queue.jsonl`

They should NOT be committed to Git.

---

## 🚫 .gitignore Recommendation

```
.venv/
__pycache__/
*.pyc
*.log
*.json
!*.example.json
watcher_state.json
alerts_queue.jsonl
```

---

## 🧠 Design Notes

* Entities are fully dynamic (no restart needed)
* Supports multiple telemetry layouts
* No composite index required for normal layout
* Works with Python 3.9+
* Designed for large multi-agent environments

---

## ❤️ Future Ideas

* Web UI dashboard
* Slack/Telegram integration
* Prometheus metrics
* Auto-remediation hooks
* Incident history persistence in Firestore

---

Built with ❤️ for SmartSentinel
