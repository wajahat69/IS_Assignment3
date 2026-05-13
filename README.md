# Network Security Scanner & Firewall Visualizer

A3 Project — FastAPI backend + vanilla HTML/CSS/JS frontend.

---

## Project Structure

```
net-scanner/
├── backend/
│   ├── main.py            ← FastAPI app
│   └── requirements.txt
└── frontend/
    └── index.html         ← Full frontend (open directly in browser)
```

---

## Prerequisites

### 1. Install Nmap on your system

**Ubuntu / Debian / WSL:**
```bash
sudo apt update && sudo apt install -y nmap
```

**macOS:**
```bash
brew install nmap
```

**Windows (native):**  
Download from https://nmap.org/download.html and add to PATH.

### 2. Python 3.11+

---

## Backend Setup

```bash
cd backend

# Create virtual environment
python -m venv venv

# Activate it
source venv/bin/activate        # Linux / macOS / WSL
venv\Scripts\activate           # Windows

# Install dependencies
pip install -r requirements.txt
```

---

## Running the Backend

### Option A — Standard (Full Connect scans only, no root needed)
```bash
cd backend
source venv/bin/activate
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

### Option B — With root (enables TCP SYN + UDP scans)
```bash
cd backend
sudo venv/bin/uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

The API will be live at: http://localhost:8000  
Swagger docs at:          http://localhost:8000/docs

---

## Running the Frontend

Just open the HTML file in your browser:

```bash
# macOS
open frontend/index.html

# Linux / WSL
xdg-open frontend/index.html

# Windows
start frontend/index.html
```

Or drag `frontend/index.html` into any browser window.

---

## Testing the Scanner

### Safe targets (no permission needed):
| Target              | Notes                                      |
|---------------------|--------------------------------------------|
| `scanme.nmap.org`   | Official Nmap test host — always safe      |
| `localhost`         | Your own machine                           |
| `127.0.0.1`         | Your own machine                           |
| Your LAN gateway    | e.g. `192.168.1.1` — only if you own it   |

### Recommended first scan:
- Target: `scanme.nmap.org`
- Port range: `1-1024`
- Scan type: `Full Connect (-sT)`

### Port range formats:
```
22,80,443          # specific ports
1-1024             # range
22,80,443,8000-9000  # mixed
```

---

## Firewall Rule Testing

### Example rule chain to test priority logic:

| Priority | Action | Src             | Dst   | Port | Protocol |
|----------|--------|-----------------|-------|------|----------|
| 1        | Deny   | 192.168.1.50    | any   | 22   | TCP      |
| 2        | Allow  | 192.168.1.0/24  | any   | any  | any      |
| 3        | Deny   | any             | any   | 23   | TCP      |

Then test these packets:

| Src            | Dst        | Port | Protocol | Expected |
|----------------|------------|------|----------|----------|
| 192.168.1.50   | 10.0.0.1   | 22   | TCP      | DENY  (rule #1) |
| 192.168.1.100  | 10.0.0.1   | 80   | TCP      | ALLOW (rule #2) |
| 8.8.8.8        | 10.0.0.1   | 23   | TCP      | DENY  (rule #3) |
| 8.8.8.8        | 10.0.0.1   | 443  | TCP      | ALLOW (default) |

---

## API Endpoints

| Method | Path             | Description                    |
|--------|------------------|--------------------------------|
| GET    | `/health`        | Health check                   |
| POST   | `/scan`          | Run Nmap port scan             |
| POST   | `/firewall/test` | Evaluate packet against rules  |
| GET    | `/docs`          | Interactive Swagger UI         |

### POST /scan body:
```json
{
  "target": "scanme.nmap.org",
  "port_range": "1-1024",
  "scan_type": "full-connect"
}
```

### POST /firewall/test body:
```json
{
  "rules": [
    { "priority": 1, "action": "deny", "src": "any", "dst": "any", "port": "23", "proto": "TCP" }
  ],
  "src_ip": "10.0.0.5",
  "dst_ip": "10.0.0.1",
  "port": "23",
  "proto": "TCP"
}
```

---

## Troubleshooting

**"API OFFLINE" shown in header**  
→ Backend is not running. Start it with `uvicorn main:app --reload`.

**Scan returns empty results**  
→ The host is down, all ports are filtered, or the port range has no matches.
→ Try `scanme.nmap.org` with range `1-1024`.

**"Nmap not found" error**  
→ Install Nmap (`sudo apt install nmap` or `brew install nmap`).

**TCP SYN / UDP scan fails with permission error**  
→ Run uvicorn with `sudo` (see Option B above).

**CORS error in browser console**  
→ The backend already allows all origins. If you see this, ensure the backend is running on port 8000.

---

## Legal Notice

Only scan hosts you own or have explicit written permission to test.
Unauthorized port scanning may be illegal in your jurisdiction.
`scanme.nmap.org` is explicitly provided by the Nmap project for safe testing.
