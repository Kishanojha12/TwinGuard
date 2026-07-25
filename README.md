# 🛡️ TwinGuard — Evil Twin Wi-Fi Detection System

<div align="center">

**Real-time, multi-layer Evil Twin (rogue access point) detection with a modern React dashboard**

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?style=for-the-badge&logo=react&logoColor=black)
![Tailwind](https://img.shields.io/badge/Tailwind_CSS-3-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)

</div>

---

## 📋 Overview 

TwinGuard is a defensive cybersecurity tool that detects **Evil Twin Wi-Fi attacks** in real time. An Evil Twin attack involves setting up a rogue access point that mimics a legitimate network to intercept user traffic.

TwinGuard implements a **multi-layer detection pipeline** combining:

1. **Network Fingerprinting** — Learns and profiles trusted networks
2. **RSSI Anomaly Detection** — EMA smoothing + Z-score analysis
3. **TLS Certificate Validation** — X.509 chain, OCSP, HPKP, CT
4. **Behavioral Profiling** — Temporal, geolocation, and velocity analysis
5. **Weighted Risk Scoring** — Unified 0-100 risk score → ALLOW / WARN / BLOCK

> ⚠️ **Disclaimer**: TwinGuard is designed strictly for **defensive and educational purposes**. It does not include any offensive capabilities.

---

## ✨ Features

- 🔍 **Real-Time Scanning** — Continuous Wi-Fi monitoring with configurable intervals
- 🧠 **Learning Mode** — Automatically builds trusted network profiles
- 📊 **Multi-Layer Scoring** — Combines fingerprint, RSSI, TLS, and behavioral analysis
- 🖥️ **Modern Dashboard** — Dark-themed React UI with glassmorphism and animations
- 📡 **WebSocket Updates** — Live scan results pushed to the dashboard
- 🔐 **JWT Authentication** — Role-based access control (admin/viewer)
- 📁 **Data Export** — JSON and CSV export of scan history and alerts
- 🔔 **Alerting** — Desktop notifications and email alerts
- 🐳 **Docker Ready** — Single-command deployment with Docker Compose
- 🧪 **Demo Mode** — Simulated scanning for testing on any OS

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────┐
│                  React Dashboard                │
│      (Recharts, Tailwind CSS, WebSocket)        │
└───────────┬─────────────────────┬───────────────┘
            │ REST API            │ WebSocket
┌───────────▼─────────────────────▼───────────────┐
│               FastAPI Backend                    │
│  ┌──────────┐ ┌───────────┐ ┌────────────────┐  │
│  │ Scanner  │→│Fingerprint│→│  Anomaly       │  │
│  │ Engine   │ │    DB     │ │  Detection     │  │
│  └──────────┘ └───────────┘ └───────┬────────┘  │
│  ┌──────────┐ ┌───────────┐         │           │
│  │   TLS    │ │Behavioral │         │           │
│  │Validator │ │ Analysis  │         │           │
│  └────┬─────┘ └─────┬─────┘         │           │
│       └─────────────┼───────────────┘           │
│                     ▼                            │
│            ┌─────────────────┐                   │
│            │  Risk Scoring   │                   │
│            │    Engine       │                   │
│            └────────┬────────┘                   │
│                     │                            │
│            ┌────────▼────────┐                   │
│            │  Alert System   │                   │
│            └─────────────────┘                   │
└──────────────────────┬──────────────────────────┘
                       │
              ┌────────▼────────┐
              │    SQLite DB    │
              └─────────────────┘
```

---

## 📂 Project Structure

```
twinguard/
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py              # FastAPI application + background scanner
│   │   ├── models.py            # Pydantic data models
│   │   ├── database.py          # SQLite schema + CRUD
│   │   ├── scanner.py           # Wi-Fi scanner (Scapy + Demo mode)
│   │   ├── fingerprint_db.py    # Trusted network profiles
│   │   ├── anomaly_detection.py # Multi-parameter anomaly engine
│   │   ├── tls_validation.py    # TLS certificate validation
│   │   ├── behavioral_analysis.py # User behavioral profiling
│   │   ├── risk_scoring.py      # Weighted risk scoring engine
│   │   ├── api/
│   │   │   ├── auth.py          # JWT authentication
│   │   │   ├── routes.py        # REST API endpoints
│   │   │   └── websocket.py     # WebSocket manager
│   │   └── utils/
│   │       ├── config.py        # YAML config loader
│   │       ├── logger.py        # Structured logging
│   │       └── notifications.py # Desktop + email alerts
│   ├── tests/                   # pytest unit tests
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── App.js               # Router + layout
│   │   ├── pages/               # Dashboard, Networks, Alerts, Settings, Login
│   │   ├── components/          # Sidebar, Header, NetworkCard, RiskGauge, etc.
│   │   ├── hooks/               # useWebSocket
│   │   ├── services/            # Axios API client
│   │   └── contexts/            # AuthContext
│   ├── package.json
│   ├── tailwind.config.js
│   ├── nginx.conf
│   └── Dockerfile
├── config.yaml                  # Master configuration
├── docker-compose.yml
├── .env.example
└── README.md
```

---

## 🚀 Quick Start

### Option 1: Docker Compose (Recommended)

```bash
# Clone the repository
git clone https://github.com/Kishanojha12/twinguard.git
cd twinguard

# Start everything
docker-compose up --build

# Access the dashboard
# Frontend: http://localhost:3000
# Backend API: http://localhost:8000
# Swagger Docs: http://localhost:8000/docs
```

### Option 2: Manual Setup

#### Backend

```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate   # Windows

# Install dependencies
pip install -r requirements.txt

# Run the backend
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

#### Frontend

```bash
cd frontend

# Install dependencies
npm install

# Start development server
npm start

# Open http://localhost:3000
```

---

## 🔑 Default Credentials

| Username | Password | Role |
|----------|----------|------|
| `admin` | `twinguard_admin` | Admin |

> ⚠️ **Change default credentials in production** via `config.yaml` or environment variables.

---

## 📡 API Documentation

The full API documentation is available at **http://localhost:8000/docs** (Swagger UI).

### Key Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/auth/login` | Authenticate and get JWT token |
| `GET` | `/api/networks` | List detected networks with risk scores |
| `GET` | `/api/networks/{bssid}` | Network detail |
| `GET` | `/api/trusted` | List trusted profiles |
| `POST` | `/api/trusted` | Add trusted profile |
| `DELETE`| `/api/trusted/{ssid}` | Remove trusted profile |
| `GET` | `/api/alerts` | List alerts |
| `POST` | `/api/alerts/{id}/dismiss` | Dismiss alert |
| `GET` | `/api/history` | Scan history |
| `GET` | `/api/stats` | Dashboard statistics |
| `GET` | `/api/export/{format}` | Export data (json/csv) |
| `POST` | `/api/config` | Update runtime config |
| `GET` | `/api/tls/validate` | Validate TLS certificate |
| `WS` | `/ws` | WebSocket live updates |

---

## ⚙️ Configuration

### config.yaml

All thresholds and settings are configurable in `config.yaml`:

```yaml
scanner:
  scan_interval: 5        # Seconds between scans
  demo_mode: true          # Use simulated data

anomaly:
  bssid_mismatch_score: 50
  rssi:
    ema_alpha: 0.2
    z_score_low: 1.5
    z_score_high: 3.0

risk_scoring:
  weights:
    fingerprint: 0.35
    rssi: 0.25
    certificate: 0.25
    behavioral: 0.15
  thresholds:
    allow_max: 29
    warn_max: 69
```

### Environment Variables

Override config values with `TWINGUARD_` prefixed variables:

```bash
export TWINGUARD_DEMO_MODE=true
export TWINGUARD_SCAN_INTERVAL=10
export TWINGUARD_JWT_SECRET=your_strong_secret_here
```

---

## 🧪 Testing

```bash
cd backend

# Run all tests
python -m pytest tests/ -v

# Run specific test file
python -m pytest tests/test_anomaly_detection.py -v

# Run with coverage
python -m pytest tests/ --cov=app --cov-report=term-missing
```

---

## 📻 Enabling Monitor Mode (Linux)

To use real Wi-Fi scanning (instead of demo mode), you need a compatible wireless adapter in monitor mode:

```bash
# Check your wireless interface
iwconfig

# Enable monitor mode
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up

# Verify monitor mode
iwconfig wlan0
# Should show "Mode:Monitor"

# Alternative: using airmon-ng (requires aircrack-ng)
sudo airmon-ng start wlan0
# This creates wlan0mon

# Update config.yaml
# scanner:
#   interface: "wlan0mon"
#   demo_mode: false
```

---

## 🖥️ Dashboard Screenshots

### Dashboard Overview
The main dashboard shows:
- **Stat cards** — Total networks, safe, suspicious, blocked
- **Threat gauge** — Circular risk indicator (0-100)
- **Distribution pie chart** — Safe vs Warning vs Blocked
- **Live risk timeline** — Real-time score tracking
- **Network cards** — Individual network status with risk bars

### Networks Table
- Searchable and filterable by risk level
- Expandable rows with detailed score breakdown
- Trust/untrust actions per network

### Alerts Feed
- Severity-colored alert cards (WARN/BLOCK)
- Relative timestamps
- Dismiss/acknowledge actions
- Live push notifications via WebSocket

### Login
- Glassmorphism design with gradient orbs
- JWT authentication with role display

---

## 🔬 Risk Scoring Algorithm

```
Score = 0.35 × F + 0.25 × R + 0.25 × C + 0.15 × B
```

| Component | Weight | Indicators |
|-----------|--------|------------|
| **F** (Fingerprint) | 0.35 | BSSID mismatch (+50), encryption downgrade (+40), channel mismatch (+15) |
| **R** (RSSI) | 0.25 | EMA Z-score: low (+20), high (+40), persistent (+15) |
| **C** (Certificate) | 0.25 | Chain (+40), hostname (+30), OCSP (+30), HPKP (+20), expiry (+20) |
| **B** (Behavioral) | 0.15 | Temporal (+15), geolocation (+25), velocity (+30) |

### Classification

| Range | Action | Description |
|-------|--------|-------------|
| 0–29 | ✅ ALLOW | Network appears legitimate |
| 30–69 | ⚠️ WARN | Suspicious indicators detected |
| 70–100 | 🚨 BLOCK | Strong Evil Twin indicators |

---

## 🔮 Future Enhancements

- [ ] Machine learning-based anomaly detection (isolation forest, autoencoders)
- [ ] GPS integration for automatic geolocation tracking
- [ ] Mobile app (React Native) for on-the-go monitoring
- [ ] PCAP file import for offline analysis
- [ ] Integration with SIEM systems (Splunk, Elastic)
- [ ] Multi-sensor support (distributed scanning)
- [ ] Automatic network disconnection on BLOCK
- [ ] Historical trend analysis and reporting
- [ ] Plugin system for custom detection modules
- [ ] Kubernetes deployment support

---

## 🛡️ Security & Ethics

TwinGuard is a **defensive-only** tool designed for:
- Network administrators monitoring their infrastructure
- Security researchers studying Evil Twin attacks
- Educational environments teaching wireless security

**It does NOT:**
- Create rogue access points
- Perform deauthentication attacks
- Intercept or decrypt traffic
- Include any offensive capabilities

**Always obtain proper authorization before monitoring networks.**

---

## 📄 License

This project is licensed under the MIT License. See `LICENSE` for details.

---

<div align="center">
  <strong>Built with 🛡️ for a safer wireless world</strong>
</div>
