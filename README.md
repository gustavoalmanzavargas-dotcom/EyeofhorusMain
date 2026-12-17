# Eye of Horus

Proprietary software — active development. Eyeofhorus is not open source. Development/evaluation access does not grant production-use rights. A valid Eyeofhorus license is required for authorized production, commercial, or continued licensed use. See LICENSE.

Eyeofhorus is a self-hosted cloud-console application. A fresh installation starts with an empty inventory backed by Firebase Firestore and local JSON persistence; it does not load demonstration infrastructure.

## Licensing

Eyeofhorus is privately developed proprietary software. Source availability in this repository does **not** grant permission to copy, redistribute, modify, sublicense, resell, host for third parties, or deploy the software outside expressly authorized development/evaluation use.

The current builds are for authorized development and testing. Production, commercial, enterprise, hosted-service, redistribution, and other operational use require a valid license or separate written authorization from the software owner.

## 🛡️ Core Capabilities

- **Unified Threat Telemetry & SIEM**: Real-time log ingestion, normalized event streams, and behavioral anomaly detection.
- **MITRE ATT&CK® Matrix Mapping**: Live tactical correlation and technique mapping across active security alerts.
- **AI-Powered Incident Triaging**: Autonomous incident summarization, severity scoring, and containment playbooks powered by Gemini.
- **Agent Mesh & Endpoint Monitoring**: Dynamic fleet telemetry with health status, OS tracking, and agent volume distribution.
- **Dark/Light Mode Theme Architecture**: Theme-adaptive vector iconography and high-contrast accessibility across all security dashboards.
- **Whitelabel & Multi-Tenant Branding**: Customizable organization seals, MSSP tenant profiles, and custom CSS color schemes.

---

## 🚀 Technology Stack

- **Frontend**: React 19, TypeScript, Tailwind CSS, Lucide Icons, Recharts
- **Backend & Middleware**: Node.js, Express, Vite
- **AI Intelligence**: Google GenAI SDK (`@google/genai`)
- **Cloud Database & Auth**: Firebase Firestore & Firebase Authentication

---

## 📦 Getting Started

### Development
```bash
npm install
npm run dev
```

### Production Build
```bash
npm run build
npm start
```

---

© Cyverax Security. All rights reserved.
