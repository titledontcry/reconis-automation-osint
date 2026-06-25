import sqlite3
import json
import os
import datetime

DB_PATH = "output/recon.db"


def init_db():
    os.makedirs("output", exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        # Check if we need migration (old schema lacks pdf_path)
        cursor = conn.execute("PRAGMA table_info(scans)")
        cols = [row[1] for row in cursor.fetchall()]
        if cols and "pdf_path" not in cols:
            conn.execute("DROP TABLE scans")

        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            domain TEXT,
            timestamp TEXT,
            subdomains TEXT,
            hosts TEXT,
            vulns TEXT,
            pdf_path TEXT,
            subdomain_count INTEGER DEFAULT 0,
            host_count INTEGER DEFAULT 0,
            vuln_count INTEGER DEFAULT 0
        )""")
        conn.commit()


def save_scan(scan_id: str, domain: str, subdomains, hosts, vulns, pdf_path: str = None):
    total_vulns = sum(len(v) for v in vulns.values())
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """INSERT OR REPLACE INTO scans
               (id, domain, timestamp, subdomains, hosts, vulns, pdf_path,
                subdomain_count, host_count, vuln_count)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                scan_id,
                domain,
                datetime.datetime.now().isoformat(),
                json.dumps([s.__dict__ for s in subdomains]),
                json.dumps([{
                    "ip": h.ip,
                    "hostname": h.hostname,
                    "tech_stack": h.tech_stack,
                    "os_guess": h.os_guess,
                    "ports": [p.__dict__ for p in h.ports],
                } for h in hosts]),
                json.dumps({ip: [v.__dict__ for v in vlist] for ip, vlist in vulns.items()}),
                pdf_path,
                len(subdomains),
                len(hosts),
                total_vulns,
            ),
        )
        conn.commit()


def get_scans() -> list[dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """SELECT id, domain, timestamp, subdomain_count, host_count, vuln_count
               FROM scans ORDER BY timestamp DESC LIMIT 20"""
        ).fetchall()
        return [dict(r) for r in rows]


def get_scan(scan_id: str) -> dict | None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row:
            return None
        r = dict(row)
        return {
            "domain": r["domain"],
            "subdomains": json.loads(r["subdomains"] or "[]"),
            "hosts": json.loads(r["hosts"] or "[]"),
            "host_vulns": json.loads(r["vulns"] or "{}"),
            "pdf": r["pdf_path"],
        }


def delete_scan(scan_id: str) -> bool:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT pdf_path FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row:
            return False

        # Clean up PDF file
        pdf_path = row["pdf_path"]
        if pdf_path and os.path.exists(pdf_path):
            try:
                os.remove(pdf_path)
            except OSError:
                pass

            # Clean up matching HTML report (same name, .html extension)
            html_path = pdf_path.rsplit(".", 1)[0] + ".html"
            if os.path.exists(html_path):
                try:
                    os.remove(html_path)
                except OSError:
                    pass

            # Clean up matching chart image (same timestamp pattern)
            chart_dir = os.path.dirname(pdf_path)
            pdf_name = os.path.basename(pdf_path)
            # Extract timestamp from report_domain_YYYYMMDD_HHMMSS.pdf
            parts = pdf_name.rsplit("_", 2)
            if len(parts) >= 3:
                timestamp_part = parts[-2] + "_" + parts[-1].replace(".pdf", "")
                chart_name = f"chart_{timestamp_part}.png"
                chart_path = os.path.join(chart_dir, chart_name)
                if os.path.exists(chart_path):
                    try:
                        os.remove(chart_path)
                    except OSError:
                        pass

        conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
        conn.commit()
        return True