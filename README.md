# Automated OSINT Reconnaissance & Vulnerability Mapping Platform

A professional, modular, and automated open-source intelligence (OSINT) and vulnerability reconnaissance platform. This tool automates the process of subdomain enumeration, service fingerprinting, screenshot taking, directory fuzzing, domain takeover detection, and vulnerability correlation (via CVEs and Nuclei templates), generating beautiful, executive-ready PDF reports.

The platform is split into a modern **Next.js Frontend Dashboard** and a high-performance **Python FastAPI Backend** that handles asynchronous scan execution.

---

## 🛠️ Architecture & Technology Stack

```mermaid
graph TD
    A[Next.js Frontend Dashboard] -->|HTTP / WebSockets| B[FastAPI Backend Server]
    B --> C[(SQLite Database)]
    B --> D[Passive Recon Module]
    B --> E[Active Scan Module]
    B --> F[Vulnerability correlation]
    B --> G[Reporting Engine]

    D --> D1[Subdomain Enum]
    D --> D2[Wayback Machine Leaks]

    E --> E1[Nmap Port Scan]
    E --> E2[Tech Fingerprinting]
    E --> E3[Playwright Screenshots]
    E --> E4[Subdomain Fuzzing]
    E --> E5[Takeover Checker]

    F --> F1[CVE Lookup]
    F --> F2[Nuclei Scanner]

    G --> G1[Matplotlib Charting]
    G --> G2[WeasyPrint PDF Generator]
```

### **Backend (Python)**
*   **FastAPI / Uvicorn**: High-performance asynchronous API framework.
*   **Playwright**: Automated headless Chromium for capturing target application screenshots.
*   **Nmap**: Active network exploration and service detection.
*   **Nuclei**: Fast, template-based vulnerability scanner (ProjectDiscovery).
*   **Weasyprint / Jinja2**: HTML-to-PDF compilation for rich executive reports.
*   **SQLite**: Lightweight database for tracking historical scans and report metadata.

### **Frontend (TypeScript / Next.js)**
*   **Next.js (App Router)**: Modern React framework for building server-rendered and static web interfaces.
*   **Tailwind CSS**: Utility-first CSS framework for clean, responsive dashboard components.

---

## ✨ Features

- 🔍 **Passive Reconnaissance**: Rapid subdomain harvesting and extracting historical endpoint leaks via Wayback Machine.
- ⚡ **Asynchronous Active Scanning**: Parallelized Nmap port scanning and HTTP header fingerprinting.
- 📸 **Visual Recon**: Automatic screenshots of active subdomains using headless Playwright.
- 🛡️ **Subdomain Takeover & Fuzzing**: Identification of dangling DNS CNAME records and multi-threaded subdomain path fuzzing.
- 🎯 **Vulnerability Intelligence**: Correlation of discovered services and technologies with the National Vulnerability Database (NVD) CVEs, along with optional custom Nuclei template scans.
- 📊 **Executive Reporting**: Automated compilation of scan results into interactive graphs and highly professional PDF reports.

---

## 🚀 Getting Started

You can run the application easily using **Docker Compose** or via a **Manual Setup** for development.

### Option A: Running with Docker Compose (Recommended)

This is the fastest way to spin up the entire stack, including system dependencies like Nmap, Chrome dependencies for Playwright, and Nuclei.

1.  **Clone the Repository**
    ```bash
    git clone https://github.com/yourusername/automated_osint.git
    cd automated_osint
    ```

2.  **Configure Environment Variables**
    Copy the environment template and set up your target configurations and API keys:
    ```bash
    cp .env.example .env
    ```
    *(Open `.env` and fill in API keys like Shodan if available).*

3.  **Launch the Stack**
    ```bash
    docker compose up --build -d
    ```

4.  **Access the Dashboard**
    *   **Frontend Dashboard**: [http://localhost:3000](http://localhost:3000)
    *   **FastAPI API Swagger Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)

---

### Option B: Manual Setup (Local Development)

If you wish to run the frontend and backend separately on your host system:

#### **1. Backend Setup**
Make sure you have `Python 3.10+` and `nmap` installed on your machine.

```bash
cd backend

# Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Install Playwright browser binaries and dependencies
playwright install chromium
playwright install-deps chromium

# Create the environment configuration
cp .env.example .env

# Run FastAPI Server
uvicorn web.app:app --host 127.0.0.1 --port 8000 --reload
```

#### **2. Frontend Setup**
Make sure you have `Node.js 18+` installed.

```bash
cd frontend

# Install package dependencies
npm install

# Run the Next.js development server
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) to view the client.

---

## ⚙️ Configuration & Environment Variables

Create and configure your `.env` files based on the `.env.example` templates in the root and project subdirectories.

### Global / Docker Environment (`.env`)
| Variable | Description | Default |
| :--- | :--- | :--- |
| `NEXT_PUBLIC_API_URL` | The endpoint URL of the FastAPI backend API | `http://localhost:8000` |
| `SHODAN_API_KEY` | Optional. Key for active shodan query integration | `None` |

### Backend Specific (`backend/.env`)
| Variable | Description | Default |
| :--- | :--- | :--- |
| `TARGET_DOMAIN` | Target domain for scans run via CLI command | `example.com` |
| `SUBDOMAIN_WORDLIST` | Wordlist file used for brute force modules | `wordlists/subdomains-top1000.txt` |
| `RATE_LIMIT` | Maximum concurrency limit for active queries | `10` |
| `OUTPUT_DIR` | Relative directory where PDFs and screenshots are saved | `output` |
| `SHODAN_API_KEY` | API key for Shodan scan modules | `None` |
| `NVD_API_KEY` | API key for NVD database querying (prevents rate limits) | `None` |
| `VULNERS_API_KEY` | API key for Vulners db CVE lookups | `None` |

---

## 📁 Project Structure

```text
automated_osint/
├── backend/
│   ├── config/              # Server configuration and environment loading
│   ├── models/
│   │   ├── passive/         # Passive recon modules (Subdomain, Wayback leaks)
│   │   ├── active/          # Active scanning (Portscan, Tech fingerprint, Playwright screenshots)
│   │   └── vuln/            # Vulnerability matching (CVE database lookup, Nuclei)
│   ├── report/              # HTML/Jinja template compiling and PDF generation logic
│   ├── storage/             # SQLite connection wrapper and database schema
│   ├── web/                 # FastAPI routes, middleware, and entrypoint app.py
│   ├── wordlists/           # Pre-configured payloads and lists for brute-forcing
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── app/                 # Next.js page components, layout, and client logic
│   ├── components/          # Reusable dashboard design elements
│   ├── public/              # Static assets (fonts, icons, illustrations)
│   ├── Dockerfile
│   └── package.json
├── docker-compose.yml       # Docker orchestrator configuration for both systems
├── .gitignore               # Multi-environment Git ignoring rules
└── README.md                # System documentation
```

---

## ⚖️ Legal & Ethical Disclaimer

> [!WARNING]
> This software is intended strictly for **authorized penetration testing, security auditing, and educational research**. Initiating network scans, subdomain fuzzing, or vulnerability probes against systems without prior written consent from the owner is illegal and violates computer misuse regulations.
>
> The developers of this platform assume **no liability** and are not responsible for any misuse, damage, or legal consequences caused by this tool. Play safe and scan responsibly!
