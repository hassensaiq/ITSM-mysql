# NetTrack — Network Asset, Hardware Inventory, VLAN IPAM & IT Ticketing System

A lightweight, self-hosted **Network Asset, Hardware Inventory, VLAN IPAM, Client Self-Service Ticket Portal & IT Ticketing System** built with **Python 3.12+ (FastAPI)**, **SQLite**, **Tailwind CSS**, **Lucide Icons**, **HTMX**, and **Alpine.js**, bound to **`0.0.0.0:8008`** so LAN workstations can submit tickets over HTTP.

## Core Modules

1. **Glassmorphic Dark IT Ops Dashboard (`/dashboard` & `/`)**
   - Deep midnight `#0B1120` theme with translucent glassmorphic cards, **Inter** & **JetBrains Mono** fonts, and persistent Dark/Light mode toggle.
   - KPI summary cards with radial Online/Offline ring, Monitored VLANs, IP Address Utilization progress bar, and Active Tickets.
   - Interactive **Visual VLAN IP Grid** with subnet selector and **"Full Admin Spec Extraction"** toggle.
   - Top bar **Global Instant Search (`Ctrl+K`)** and **`Copy Client Portal Link`** button.

2. **Client Self-Service Web Ticket Portal (`/submit-ticket`)**
   - Clean, standalone browser page at `http://<SERVER-IP>:8008/submit-ticket` (zero admin navigation exposed).
   - Auto-detects client workstation IP (`X-Forwarded-For` / `request.client.host`), matches it against managed Devices & VLANs, and displays a detected PC IP & Hostname badge.
   - Collects **Your Name**, **Department** (with custom option), **Issue Category**, **Urgency**, and **Problem Description**, generates a unique `TCK-XXXX` reference ID, and routes the ticket directly to the Admin Inbox with linked PC hardware specs.
   - Download a ready-to-deploy Windows **`IT_Support_Portal.url`** desktop shortcut from Admin **Settings** (`/settings`).

3. **Admin Received Tickets Inbox (`/tickets`)**
   - Live 15-second HTMX auto-refresh queue (`GET /tickets/queue`), 5 filter tabs (**All**, **New / Open**, **In Progress**, **Critical / High Priority**, **Resolved**), inline Status selector, and clickable Device/IP links.
   - Slide-over **Ticket Detail & Action Panel** with full description, attached hardware specs snapshot, technician activity log, and one-click fix actions (**RDP into Affected PC**, **Ping Device**, **Re-Scan Specs**, and **Export Tickets to Excel**).

4. **VLAN IPAM, Deep Spec Extraction, Direct Connect & Excel Export**
   - Async `asyncio` subnet scanner (ICMP ping, ARP/OUI vendor lookup, TCP port checks `22, 80, 443, 445, 3389, 5985`) with live progress polling.
   - Fernet-encrypted **Credentials Vault** (`/vault`) for per-VLAN defaults and per-device accounts.
   - Deep hardware spec collection via **WinRM (`pywinrm`)** on Windows and **SSH (`paramiko`)** on Linux/network gear, with unauthenticated fallback.
   - One-click **RDP** (`.rdp` file download + native Windows `cmdkey` / `mstsc.exe` helper), **SSH**, **Web UI**, and **`.xlsx` Excel Exports** across Dashboard, Inventory, VLANs, and Tickets.

---

## Project Structure

```text
d:\tracking system\
├── app/
│   ├── __init__.py
│   ├── database.py             # SQLite + SQLAlchemy engine & auto-migration
│   ├── excel_export.py         # Styled .xlsx exporters for assets & tickets (openpyxl)
│   ├── inventory_collector.py  # WinRM, SSH & unauthenticated spec extractor + remote shell
│   ├── main.py                 # FastAPI routes, /submit-ticket portal, drawers, RDP launcher
│   ├── models.py               # VLAN, IPAddress, Device, Ticket, AppSetting ORM models
│   ├── scanner.py              # Async CIDR calculator, ICMP/TCP scanner, ARP & OUI lookup
│   ├── security.py             # Fernet encryption for stored admin credentials
│   ├── seed.py                 # Sample data seeder (2 VLANs, 6 devices, 4 received tickets)
│   └── templates/              # Glassmorphic Tailwind + HTMX + Alpine.js UI + client portal
├── tests/
│   └── test_app.py             # Automated pytest API & workflow smoke tests
├── data/                       # SQLite DB & .fernet.key (created automatically)
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

---

## Option 1: Run Natively on Windows (PowerShell) — Recommended

**Quick Start (Double-Click):** On any Windows PC with Python 3.12+ installed, simply double-click **`start_nettrack.bat`** (or run `.\start_nettrack.ps1`). It automatically creates `.venv`, installs dependencies on first launch, prints your work PC's LAN Client Portal URL, and starts NetTrack on `0.0.0.0:8008`. To start with an empty database (no sample data), run `.\start_nettrack.ps1 -EmptyDb`.

Or run the commands manually:

```powershell
# 1. Navigate to the project folder
cd "d:\tracking system"

# 2. Create and activate a virtual environment (Python 3.12+)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) Seed sample data manually (auto-seeds on first startup if empty)
python -m app.seed

# 5. (Optional, Run as Administrator) Allow LAN client PCs through Windows Firewall on TCP 8008
New-NetFirewallRule -DisplayName "NetTrack IT Portal 8008" -Direction Inbound -LocalPort 8008 -Protocol TCP -Action Allow -ErrorAction SilentlyContinue

# 6. Start the FastAPI server bound to all interfaces on port 8008
uvicorn app.main:app --host 0.0.0.0 --port 8008 --reload
```

- **Admin Console:** `http://localhost:8008/dashboard`
- **Client Self-Service Portal (LAN PCs):** `http://<YOUR-PC-IP>:8008/submit-ticket`

---

## Enable WinRM Spec Extraction on Target Windows PCs

Run this PowerShell one-liner **as Administrator** on target Windows 10/11/Server machines so `pywinrm` can extract full hardware specs over HTTP port `5985`:

```powershell
Enable-PSRemoting -Force; Set-Item WSMan:\localhost\Service\Auth\Basic -Value $true; Set-Item WSMan:\localhost\Service\AllowUnencrypted -Value $true; New-NetFirewallRule -DisplayName "WinRM HTTP 5985" -Direction Inbound -LocalPort 5985 -Protocol TCP -Action Allow -ErrorAction SilentlyContinue
```

> **Note:** On domain networks using NTLM/Kerberos, `Enable-PSRemoting -Force` alone is typically sufficient. On workgroup scanning hosts, run `Set-Item WSMan:\localhost\Client\TrustedHosts -Value "*" -Force` once as Administrator.

---

## Option 2: Run with Docker Compose (PowerShell)

```powershell
cd "d:\tracking system"
docker compose up -d --build
```

Open `http://localhost:8008/dashboard` (admin) or `http://localhost:8008/submit-ticket` (client portal). Stop with `docker compose down`.

---

## Run Automated Smoke Tests

```powershell
.\.venv\Scripts\pytest.exe -v
```
