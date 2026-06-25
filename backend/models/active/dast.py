import httpx
import asyncio
import re
from typing import List, Dict
from models.finding import Subdomain, Vulnerability
from utils import logger

MISCONFIGS = [
    {
        "path": "/.env",
        "pattern": r"(?i)(DB_PASSWORD|DB_HOST|APP_KEY)=",
        "title": "Exposed .env file",
        "severity": "High",
        "cve": "MISCONF-ENV"
    },
    {
        "path": "/phpinfo.php",
        "pattern": r"(?i)<title>phpinfo\(\)</title>",
        "title": "Exposed phpinfo() info leak",
        "severity": "Medium",
        "cve": "MISCONF-PHPINFO"
    },
    {
        "path": "/.git/config",
        "pattern": r"(?i)\[core\]",
        "title": "Exposed Git Repository",
        "severity": "High",
        "cve": "MISCONF-GIT"
    },
    {
        "path": "/api/swagger.json",
        "pattern": r"(?i)\"swagger\"|\"openapi\"",
        "title": "Exposed Swagger/OpenAPI Spec",
        "severity": "Medium",
        "cve": "MISCONF-SWAGGER"
    }
]

SSTI_PROBES = [
    "?id={{7*7}}",
    "?q=${7*7}"
]

async def run_dast(subdomains: List[Subdomain]) -> Dict[str, List[Vulnerability]]:
    logger.info("Running Active DAST Scanning (Misconfigs & Benign Probes)...")
    dast_vulns = {}
    
    async def scan_target(subdomain: Subdomain):
        vulns = []
        base_urls = [f"http://{subdomain.name}", f"https://{subdomain.name}"]
        
        async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
            active_url = None
            try:
                 res = await client.get(base_urls[1], follow_redirects=False)
                 if res.status_code < 400 or res.is_redirect:
                     active_url = base_urls[1]
            except:
                 pass
                 
            if not active_url:
                 try:
                     res = await client.get(base_urls[0], follow_redirects=False)
                     if res.status_code < 400 or res.is_redirect:
                         active_url = base_urls[0]
                 except:
                     pass

            if not active_url:
                active_url = base_urls[0]

            # 1. Misconfig Testing
            for misconf in MISCONFIGS:
                try:
                    target_url = active_url + misconf["path"]
                    resp = await client.get(target_url, follow_redirects=False)
                    if resp.status_code in (200,):
                        if re.search(misconf["pattern"], resp.text):
                            logger.success(f"DAST: Found {misconf['title']} on {target_url}")
                            vulns.append(Vulnerability(
                                cve_id=misconf["cve"],
                                description=f"{misconf['title']} found at {target_url}",
                                cvss_score=7.5 if misconf["severity"] == "High" else 5.0,
                                severity=misconf["severity"],
                                affected_tech="Web Application"
                            ))
                except:
                    pass

            # 2. SSTI Probing
            for probe in SSTI_PROBES:
                try:
                    target_url = active_url + "/" + probe
                    resp = await client.get(target_url, follow_redirects=True)
                    if "49" in resp.text and ("{{" not in resp.text) and ("${" not in resp.text):
                        orig_resp = await client.get(active_url + "/", follow_redirects=True)
                        if "49" not in orig_resp.text:
                            logger.success(f"DAST: Potential SSTI on {target_url}")
                            vulns.append(Vulnerability(
                                cve_id="DAST-SSTI",
                                description=f"Potential Server-Side Template Injection found at {active_url}/ using payload {probe}",
                                cvss_score=9.0,
                                severity="Critical",
                                affected_tech="Web Application"
                            ))
                            break
                except:
                    pass

            # 3. Basic SQLi & XSS Probing (Generic & TestPHP limits)
            VULN_PROBES = [
                {"path": "/search.php?test=<script>alert(1)</script>", "type": "XSS", "cve": "DAST-XSS", "trigger": "<script>alert(1)</script>"},
                {"path": "/listproducts.php?cat=1'", "type": "SQLi", "cve": "DAST-SQLI", "trigger": "mysql_fetch_array()"}
            ]
            for probe in VULN_PROBES:
                try:
                    target_url = active_url + probe["path"]
                    resp = await client.get(target_url, follow_redirects=True)
                    if probe["trigger"].lower() in resp.text.lower():
                        logger.success(f"DAST: Potential {probe['type']} on {target_url}")
                        vulns.append(Vulnerability(
                            cve_id=probe["cve"],
                            description=f"Potential {probe['type']} found at {active_url}{probe['path'].split('?')[0]}",
                            cvss_score=8.5 if probe["type"] == "SQLi" else 6.1,
                            severity="High" if probe["type"] == "SQLi" else "Medium",
                            affected_tech="Web Application",
                            is_exploitable=True
                        ))
                except:
                    pass

        if vulns:
            key = subdomain.ip if subdomain.ip else subdomain.name
            if key not in dast_vulns:
                dast_vulns[key] = []
            dast_vulns[key].extend(vulns)

    sem = asyncio.Semaphore(10)
    async def bounded_scan(sub):
        async with sem:
            await scan_target(sub)

    await asyncio.gather(*(bounded_scan(s) for s in subdomains[:50]))
    
    total = sum(len(v) for v in dast_vulns.values())
    logger.info(f"DAST completed. Found {total} vulnerabilities.")
    return dast_vulns
