# OPTIMUS: Attack Path Analysis Platform

![OPTIMUS Dashboard](dashboard.png)

**OPTIMUS** is an interactive, cross-domain Attack Path Analysis platform designed to ingest security vulnerability scan data from multiple sources and map them onto a unified property graph database (Neo4j or In-Memory fallback). By correlating security findings across separate layers—network, web APIs, application logic, code vulnerabilities, and infrastructure identity—OPTIMUS allows security teams to identify, visualize, and simulate the remediation of critical exploit chains that lead from an external entry point to high-value internal assets.

---

## 🔍 The Problem Statement

Security and DevSecOps teams today are overwhelmed by **alarm fatigue**:
* **Siloed Tooling:** Network vulnerability scanners (Nessus/Nmap), web scanners (Burp Suite), static analyzers (Semgrep), and Active Directory pathfinders (BloodHound) output flat reports that don't talk to each other.
* **Spreadsheet Hell:** Teams spend hours sorting spreadsheets with thousands of "Critical" or "High" severity bugs, guessing which ones present the greatest real-world risk.
* **Missing Context:** A vulnerability with a high CVSS score might be completely unreachable, while a CVSS 6.0 vulnerability might be the critical bridge connecting an exposed port to an AWS IAM admin role.

---

## 💡 What OPTIMUS Does Better

* **Cross-Domain Correlation:** Automatically builds connections (`HOSTED_ON`, `RUNS_ON`, `LINKED_TO`) between different tool outputs by matching asset identifiers (like shared IP addresses, domains, and hostnames) across layers.
* **Chokepoint Prioritization:** Instead of sorting flat lists by CVSS score, OPTIMUS ranks priority by graph centrality. Fixing the bottleneck nodes in the graph cuts off the maximum number of potential attack paths simultaneously.
* **"What-If" Remediation Sandbox:** Allows security teams to interactively simulate patching a vulnerability or blocking a network edge in the UI and instantly check if the target asset has been successfully secured.

---

## 🚀 Key Features

* **Multi-Scanner Ingestion:** Out-of-the-box parsers for Nmap (XML), Nessus (vulnerability outputs), Burp Suite (XML web issues), Semgrep (SARIF), and BloodHound (JSON Active Directory).
* **NVD Enrichment:** Automatically enriches CVE numbers in real-time with description, publishing date, CWE details, and CVSS v3 ratings.
* **MITRE ATT&CK Mapping:** Labels nodes and pathways with relevant MITRE ATT&CK tactic IDs (Initial Access, Privilege Escalation, Credential Access, etc.) for standardized posture alignment.
* **SARIF Compliance Export:** Exports graph-prioritized findings back into SARIF format for integration into DevSecOps build pipelines or IDEs.

---

## 🛠️ Architecture & Tech Stack

* **Backend:** FastAPI (Python), Uvicorn server, `httpx` for NVD CVE enrichment, and `neo4j` driver.
* **Frontend:** React, Vite, TypeScript, Lucide Icons, and `@xyflow/react` (React Flow) for interactive graph rendering.
* **Database:** Neo4j Community Edition (Graph Database) with a built-in In-Memory Fallback Graph Engine when Neo4j is not running.

---

## 🏃 Getting Started

### 1. Database Setup (Optional)
If you have Docker installed, you can spin up the Neo4j instance:
```bash
docker-compose up -d
```
* The Neo4j Browser UI will be available at: http://localhost:7474 (credentials: `neo4j` / `password123`)
* *Note: If Docker/Neo4j is not running, the application will automatically fallback to run in safe In-Memory Graph mode.*

### 2. Backend Setup
1. Navigate to the root directory and install dependencies:
   ```bash
   pip install -r backend/requirements.txt
   ```
2. Run the FastAPI development server:
   ```bash
   python -m backend.main
   ```
   The backend API will start at: http://localhost:8000.

### 3. Frontend Setup
1. Navigate to the `frontend` directory:
   ```bash
   cd frontend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run the development server:
   * **Standard command:**
     ```bash
     npm run dev
     ```
   * **Windows Path Workaround (Ampersand `&` in directory path):**
     If your workspace folder path contains special characters like `&` (e.g. `Att&ckTrace`), the standard `.bin` wrappers may fail. Use `node` to invoke Vite directly:
     ```bash
     node node_modules/vite/bin/vite.js
     ```
   The frontend will be available at: http://localhost:5173/