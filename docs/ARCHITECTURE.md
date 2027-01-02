# CYVERAX HORUS SHIELD — SYSTEM ARCHITECTURE
### Unified Cybersecurity Operations & Protection Platform
**Owned & Developed by Cyverax Solutions**

---

## 1. EXECUTIVE OVERVIEW

Cyverax Horus Shield is a next-generation unified cybersecurity platform designed to converge traditionally siloed security technologies into **ONE platform, ONE console, ONE security data model, ONE incident engine, ONE API, and ONE agent**.

The platform provides end-to-end coverage across the complete security lifecycle:
```
PREVENT ➔ DISCOVER ➔ COLLECT ➔ DETECT ➔ CORRELATE ➔ PRIORITIZE ➔ INVESTIGATE ➔ RESPOND ➔ REMEDIATE ➔ RECOVER ➔ REPORT ➔ IMPROVE
```

---

## 2. HIGH-LEVEL PLATFORM TOPOLOGY

```
+-----------------------------------------------------------------------------------+
|                                  HORUS COMMAND                                    |
|                      Unified Single-Pane-of-Glass Console                         |
+-----------------------------------------------------------------------------------+
                                          |
  +-------------------+-------------------+-------------------+-------------------+
  |                   |                   |                   |                   |
  v                   v                   v                   v                   v
HORUS INCIDENT     HORUS SOC          HORUS HUNT        HORUS AUTOMATE     HORUS EXPOSURE
Correlated Graph  Incident Queues   Historical Search  SOAR Playbooks    Risk & Attack Surface
  |                   |                   |                   |                   |
  +-------------------+-------------------+-------------------+-------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                          HORUS DATA FABRIC & XDR CORRELATION                       |
|                   Normalized Common Event Schema (ECS / Horus standard)          |
+-----------------------------------------------------------------------------------+
                                          |
  +-------------------+-------------------+-------------------+-------------------+
  |                   |                   |                   |                   |
  v                   v                   v                   v                   v
Endpoint Telemetry   Identity (ITDR)     Network (NDR)       Email Security      Cloud / K8s
(Horus Agent / EDR)  (AD/Entra/Okta)    (Firewalls / DNS)   (M365 / Google)    (AWS / Azure / GCP)
```

---

## 3. MULTI-TENANT BOUNDARY ARCHITECTURE

Multi-tenancy is enforced from the root database schema to the UI presentation layer:

```
Cyverax Root
  └── Partner / MSSP
       └── Organization
            └── Business Unit
                 └── Site / Subnet
                      └── Asset / Endpoint
```

Every database record, event stream message, and API request contains a immutable `tenant_id` and `organization_id` context.

---

## 4. CORE PLATFORM SUBSYSTEMS

1. **Horus Agent**: C/C++ & Rust lightweight endpoint daemon deployed across Windows, Linux, macOS.
2. **Ingestion & Parsing Pipeline**: High-throughput event parsing engine normalizing Syslog, Windows Event Logs, CloudTrail, and EDR streams.
3. **Correlation Engine**: Graph-based event stitching mapping multi-vector alerts into unified **Horus Incident Graphs**.
4. **Active Response Orchestrator**: Fast host isolation, process killing, file quarantining, and firewall rule dispatch.
5. **Horus Oracle**: Deterministic extractive summarization over stored records (case/incident, shift handover, daily briefing, entity risk; record-ID citations, EN/ES — see `docs/ORACLE.md`); optional Gemini for free-form chat grounded on the same facts. It does not determine root cause.
