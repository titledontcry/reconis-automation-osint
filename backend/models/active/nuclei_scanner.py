import asyncio
import os
import tempfile
import json
from typing import List, Dict
from models.finding import Subdomain, Vulnerability
from utils import logger
import urllib.parse

async def run_nuclei(subdomains: List[Subdomain]) -> Dict[str, List[Vulnerability]]:
    logger.info("Executing Nuclei scanning engine...")
    nuclei_vulns = {}
    
    # We will pass both resolved IPs and URLs as targets
    targets = set()
    for s in subdomains:
        targets.add(s.name)
        if s.ip:
            targets.add(s.ip)
            
    targets = list(targets)
    if not targets:
        return nuclei_vulns

    try:
        check_cmd = await asyncio.create_subprocess_exec(
            "nuclei", "-version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        await check_cmd.communicate()
        if check_cmd.returncode != 0:
            logger.warning("Nuclei is not installed or not in PATH. Skipping Nuclei scan.")
            return nuclei_vulns
    except FileNotFoundError:
        logger.warning("Nuclei is not installed or not in PATH. Skipping Nuclei scan.")
        return nuclei_vulns

    fd, temp_path = tempfile.mkstemp(prefix="nuclei_targets_")
    with os.fdopen(fd, "w") as f:
        for t in targets:
            f.write(t + "\n")

    try:
        cmd = [
            "nuclei", "-l", temp_path,
            "-t", "cves,misconfiguration,exposed-panels",
            "-j", "-silent"
        ]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await proc.communicate()

        if stdout:
            for line in stdout.decode().splitlines():
                if not line.strip():
                    continue
                try:
                    data = json.loads(line)
                    template_id = data.get("template-id", "NUCLEI-VULN")
                    severity_raw = data.get("info", {}).get("severity", "medium").lower()
                    
                    if severity_raw == "critical": severity = "Critical"
                    elif severity_raw == "high": severity = "High"
                    elif severity_raw == "medium": severity = "Medium"
                    elif severity_raw == "low": severity = "Low"
                    else: severity = "Info"

                    score = 0.0
                    cvss_metrics = data.get("info", {}).get("classification", {}).get("cvss-metrics", "")
                    if "CVSS" in cvss_metrics:
                        try:
                            score = float(data.get("info", {}).get("classification", {}).get("cvss-score", 5.0))
                        except (ValueError, TypeError):
                            score = 5.0
                    else:
                        if severity == "Critical": score = 9.5
                        elif severity == "High": score = 7.5
                        elif severity == "Medium": score = 5.0
                        elif severity == "Low": score = 3.0

                    # Resolve matched network target back to an IP
                    matched_at = data.get("matched-at", "")
                    parsed = urllib.parse.urlparse(matched_at)
                    host = parsed.hostname if parsed.hostname else matched_at
                    host = host.split(":")[0]  # strip port
                    
                    vuln = Vulnerability(
                        cve_id=template_id,
                        description=f"{data.get('info', {}).get('name', template_id)} found at {matched_at}",
                        cvss_score=score,
                        severity=severity,
                        affected_tech="Nuclei Match",
                        is_exploitable=False
                    )
                    
                    if host not in nuclei_vulns:
                        nuclei_vulns[host] = []
                    nuclei_vulns[host].append(vuln)

                except json.JSONDecodeError:
                    pass
    except Exception as e:
        logger.error(f"Nuclei error: {e}")
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)

    total = sum(len(v) for v in nuclei_vulns.values())
    logger.success(f"Nuclei completed. Found {total} vulnerabilities.")
    return nuclei_vulns
