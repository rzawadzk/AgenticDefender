# AgenticDefender

**Autonomous AI-powered security defender framework.**
Hunt, analyse, detect, respond, and recover — as a pipeline of composable plugins on an async event bus.

Attackers are using agentic AI to behave like humans. This is the fire-with-fire answer: a lightweight, open, extensible defender core that you can drop your own detection, response, and LLM-powered reasoning plugins into.

---

## Highlights

- **Agentic-native architecture** — goals + tools + autonomy, not rigid SOAR playbooks
- **Plugin-based** — every capability (ingest, detect, respond, notify) is a ~50-line Python file
- **Event-driven** — decoupled async pub/sub between plugins, zero tight coupling
- **NIST IR lifecycle built in** — Hunt → Analyse → Detect → Respond → Recover
- **Production foundations** — FastAPI server, Prometheus metrics, JSON logs, SQLite/Postgres persistence, Docker, Kubernetes manifests
- **Safe by default** — responses run in `dry_run: true` until you tune them

---

## Quick start

```bash
# 1. Install
pip install -r requirements.txt

# 2. See it work against a simulated attack chain
python demo.py

# 3. Run as HTTP server
python -m agentic_defender --serve --port 8080

# 4. Send a test event
curl -X POST http://localhost:8080/v1/events \
  -H 'content-type: application/json' \
  -d '{"event_type":"log.ingested","source":"edr","data":{"raw":"powershell -EncodedCommand ..."},"severity":"medium"}'
```

Or with Docker:

```bash
docker compose up --build
```

### Backtest new detection rules against historical data

```bash
# Drop new Sigma rules in detections/, then:
python -m agentic_defender backtest \
    --events samples/events.jsonl \
    --rules detections/ \
    --report report.json
```

You get a report of Sigma matches by rule, MITRE ATT&CK coverage, incidents triggered, and severity breakdown — before deploying the rules to production.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                       DATA SOURCES                                   │
│       EDR • Firewall • Cloud • Identity • Webhooks • Syslog          │
└──────────────────────────────┬───────────────────────────────────────┘
                               │
            ┌──────────────────▼──────────────────┐
            │         COLLECTORS (plugins)        │
            │  HTTP API · Syslog UDP · File tail  │
            └──────────────────┬──────────────────┘
                               │  SecurityEvent
┌──────────────────────────────▼───────────────────────────────────────┐
│                     EVENT BUS  (async pub/sub)                       │
│                                                                      │
│  ┌─────┐   ┌─────────┐   ┌──────┐   ┌────────┐   ┌─────────┐         │
│  │HUNT │──▶│ANALYSE  │──▶│DETECT│──▶│RESPOND │──▶│ RECOVER │         │
│  │ IOC │   │correl.  │   │anom. │   │playbook│   │ reverse │         │
│  │regex│   │ score   │   │rate  │   │ actions│   │ harden  │         │
│  └─────┘   └─────────┘   └──────┘   └────────┘   └─────────┘         │
│                                                                      │
│  Cross-cutting plugins: Persistence · Slack · SIEM fwd · Metrics     │
└──────────────────────────────────────────────────────────────────────┘
                               │
         ┌─────────────────────┼─────────────────────┐
         ▼                     ▼                     ▼
┌───────────────┐     ┌────────────────┐    ┌────────────────┐
│ ENFORCEMENT   │     │ NOTIFICATION   │    │ CASE MGMT      │
│ Firewall API  │     │ Slack          │    │ Jira           │
│ EDR isolate   │     │ PagerDuty      │    │ ServiceNow     │
│ IdP disable   │     │ Email          │    │ TheHive        │
└───────────────┘     └────────────────┘    └────────────────┘
```

---

## Project layout

```
agentic_defender/
├── engine.py                 # Orchestrator — plugin lifecycle & event ingestion
├── event_bus.py              # Async pub/sub — SecurityEvent, Severity
├── plugin.py                 # DefenderPlugin base class + registry
├── server.py                 # FastAPI HTTP control plane
├── metrics.py                # Dependency-free Prometheus metrics
├── storage.py                # Pluggable persistence (SQLite default)
├── logging_setup.py          # JSON or text structured logging
├── __main__.py               # CLI entrypoint
│
├── modules/                  # Built-in NIST IR lifecycle plugins
│   ├── hunt.py               #  ThreatHunter     — IOC regex scanning
│   ├── analyse.py            #  ThreatAnalyser   — correlation + risk scoring
│   ├── detect.py             #  AnomalyDetector  — rate-based anomalies
│   ├── respond.py            #  IncidentResponder— playbook actions
│   └── recover.py            #  RecoveryManager  — reversal + hardening
│
└── plugins/                  # Optional / third-party plugins
    ├── persistence.py        #  SQLite/Postgres event + incident store
    ├── notifier_slack.py     #  Slack webhook alerts
    ├── collector_syslog.py   #  Syslog UDP listener
    ├── collector_file.py     #  File tailer (`tail -F`)
    └── example_siem_forwarder.py

configs/default.yaml          # Example configuration
tests/                        # 14 integration tests (pytest-asyncio)
k8s/                          # Production Kubernetes manifests
Dockerfile                    # Non-root, readonly rootfs, healthcheck
docker-compose.yml            # Single-command local deployment
demo.py                       # Simulated attack chain demo
```

---

## HTTP API

| Method | Path | Purpose | Auth |
|---|---|---|---|
| GET  | `/healthz` | Liveness probe | — |
| GET  | `/readyz`  | Readiness + plugin list | — |
| GET  | `/metrics` | Prometheus exposition | — |
| POST | `/v1/events` | Generic webhook ingestion | Bearer |
| POST | `/v1/events/syslog` | Raw syslog line ingestion | Bearer |
| GET  | `/v1/plugins` | List active plugins | Bearer |
| GET  | `/v1/events/recent?n=50&severity=high` | Recent event log | Bearer |
| POST | `/v1/incidents/{id}/resolve` | Close incident (triggers recovery) | Bearer |
| POST | `/v1/simulate` | Inject synthetic event (debug) | Bearer |
| GET  | `/docs` | OpenAPI / Swagger UI | — |

Enable auth by setting `DEFENDER_API_KEY=<secret>` in the environment. When unset, `/v1/*` is open — convenient for dev, don't do it in prod.

---

## Configuration

`configs/default.yaml`:

```yaml
logging:
  level: INFO
  format: json        # or "text"

plugins:
  threat_hunter:
    enabled: true
    # patterns:       # extend IOC patterns
    #   - name: my_custom_ioc
    #     pattern: "suspicious_string"

  threat_analyser:
    enabled: true
    correlation_window_seconds: 300
    score_threshold: 50

  anomaly_detector:
    enabled: true
    window_seconds: 120
    rate_threshold: 10

  incident_responder:
    enabled: true
    dry_run: true                     # set false ONLY after tuning
    auto_respond_threshold: 70

  persistence:
    enabled: true
    db_path: defender.db

  slack_notifier:
    enabled: false
    webhook_url: ""                   # or env SLACK_WEBHOOK_URL
    min_severity: high

  syslog_collector:
    enabled: false
    host: 0.0.0.0
    port: 5514

  file_tail_collector:
    enabled: false
    path: /var/log/auth.log
```

---

## Extending — write your own plugin

Create a file in `agentic_defender/plugins/` (or anywhere; just import it):

```python
from agentic_defender.event_bus import SecurityEvent, Severity
from agentic_defender.plugin import DefenderPlugin, PluginPhase, registry


@registry.register
class MyPlugin(DefenderPlugin):
    name = "my_plugin"
    phase = PluginPhase.DETECT

    async def setup(self):
        self.bus.subscribe("log.ingested", self.handle_event)
        self.my_threshold = self.config.get("threshold", 10)

    async def handle_event(self, event: SecurityEvent):
        if "suspicious" in event.data.get("raw", ""):
            await self.emit(
                "threat.my_detection",
                {"event_id": event.id},
                severity=Severity.HIGH,
            )
```

Register it by adding to `configs/default.yaml` and importing it from `__main__.py` or `server.py`. That's it — the engine handles lifecycle, event routing, and metrics.

---

## Deployment

### Local — Docker Compose
```bash
docker compose up --build
```

### Production — Kubernetes
```bash
docker build -t agentic-defender:0.1.0 .
kubectl apply -k k8s/
kubectl -n agentic-defender port-forward svc/agentic-defender 8080:8080
```

The k8s manifests include:
- Non-root container with read-only root filesystem
- Liveness + readiness probes
- PersistentVolumeClaim for the SQLite database
- ConfigMap for config, Secret for API keys
- Prometheus `ServiceMonitor` for auto-scrape (kube-prometheus-stack compatible)

### Hardware sizing

| Tier | EPS | vCPU | RAM | Disk |
|---|---|---|---|---|
| Lab | < 500 | 2 | 4 GB | 50 GB |
| Mid-market | 500–10k | 8 | 32 GB | 500 GB |
| Enterprise | 10k–100k+ | 16–32/node × 3–10 | 64–128 GB/node | 2–10 TB + S3 |

Rule of thumb: **~1 vCPU per 1,000 EPS**.

---

## Testing

```bash
python -m pytest tests/ -v
```

14 integration tests covering: pipeline end-to-end, HTTP server, persistence, Slack notifier, API auth.

---

## Progressive autonomy — recommended rollout

Don't turn on auto-response day one. Run this schedule instead:

```
Week 1–2:  dry_run: true              → observe only
Week 3–4:  dry_run: true + alerts     → human sees what would happen
Week 5–6:  auto-respond LOW severity  → e.g. create tickets automatically
Week 7–8:  auto-respond MEDIUM        → e.g. add IP to watchlist
Week 9+:   auto-respond HIGH/CRITICAL → block, isolate, disable
```

Measure false-positive rate at each stage; only promote when it's acceptable.

---

## Roadmap

**Shipped**
- [x] Core engine, event bus, plugin registry
- [x] Five built-in NIST IR modules (Hunt, Analyse, Detect, Respond, Recover)
- [x] FastAPI HTTP server with auth, metrics, OpenAPI docs
- [x] SQLite persistence (Postgres-ready interface)
- [x] Structured JSON logging
- [x] Syslog UDP + file tail collectors
- [x] Slack notifier
- [x] Docker + Kubernetes manifests
- [x] **Sigma rule engine** — YAML detection format, community-rule compatible
- [x] **MITRE ATT&CK mapping** — auto-extracted from Sigma tags, coverage reports
- [x] **Backtest harness** — replay historical events to validate new rules
- [x] 25 integration tests

**Next**
- [ ] Postgres backend for multi-replica deploys
- [ ] LLM-powered hunter (novel-pattern detection via Claude/GPT/local)
- [ ] LLM playbook chooser with tool use for response
- [ ] More collectors (Kafka, CloudTrail, Windows Event Log)
- [ ] More response integrations (CrowdStrike, Okta, AWS Security Groups)
- [ ] Backtest / replay harness against historical logs
- [ ] Multi-instance coordination (Redis lock) for HA

---

## Why this over a commercial SOAR

| | Splunk SOAR | Palo Alto XSOAR | Tines | AgenticDefender |
|---|---|---|---|---|
| Agentic-native AI | 🟡 | 🟡 | 🟡 | 🟢 |
| Open & extensible | 🔴 | 🔴 | 🔴 | 🟢 |
| Cost | $100k+/yr | $200k+/yr | $50–150k/yr | Compute + LLM tokens |
| Transparent decisions | 🟡 | 🟡 | 🟢 | 🟢 |
| Mid-market accessible | 🔴 | 🔴 | 🟡 | 🟢 |
| 100s of prebuilt integrations | 🟢 | 🟢 | 🟢 | 🔴 (DIY) |
| Enterprise support | 🟢 | 🟢 | 🟢 | 🔴 (community) |

**The wedge**: agentic-native architecture + open extensibility + transparent decisions + 10× lower cost. Give up turnkey integrations and enterprise 24/7 support — everything else is a straight win.

---

## License

TBD — add before releasing publicly.

## Contributing

This is a framework. The point is you extend it. PRs welcome for: new collectors, new response integrations, new detection plugins, LLM-powered modules.
