import httpx
import asyncio
from typing import Dict, Any
from models.finding import Vulnerability, Host
from utils import logger
from config.settings import NVD_API_KEY
import os

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VULNERS_BASE = "https://vulners.com/api/v3/search/lucene/"
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY")

TECH_TO_KEYWORD = {
    "WordPress":     "wordpress",
    "Apache":        "apache http server",
    "Nginx":         "nginx",
    "PHP":           "php",
    "Laravel":       "laravel",
    "Django":        "django",
    "Next.js":       "next.js",
    "Drupal":        "drupal",
    "IIS":           "microsoft iis",
    "ASP.NET":       "asp.net",
    "Ruby on Rails": "ruby on rails",
}

# mapping Vendor to Product for exact CPE match if possible
TECH_TO_CPE_VENDOR = {
    "Nginx": ("nginx", "nginx"),
    "Apache": ("apache", "http_server"),
    "PHP": ("php", "php"),
    "WordPress": ("wordpress", "wordpress"),
}

def score_to_severity(score: float) -> str:
    if score >= 9.0: return "Critical"
    if score >= 7.0: return "High"
    if score >= 4.0: return "Medium"
    return "Low"

async def check_vulners_exploit(cve_id: str) -> dict:
    if not VULNERS_API_KEY:
        return {"exploitable": False, "url": ""}
    
    headers = {"X-Vulners-Api-Key": VULNERS_API_KEY}
    params = {
        "query": f'cvelist:"{cve_id}" AND bulletinFamily:"exploit"',
        "size": 1
    }
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(VULNERS_BASE, params=params, headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                docs = data.get("data", {}).get("search", [])
                if docs:
                    return {"exploitable": True, "url": docs[0].get("vhref", "")}
    except Exception as e:
        logger.warning(f"Vulners error for {cve_id}: {e}")
    return {"exploitable": False, "url": ""}

async def lookup_cves(tech_dict: Dict[str, Any], results_per_page: int = 5) -> list[Vulnerability]:
    tech_name = tech_dict.get("name", "")
    version = tech_dict.get("version", "")
    nmap_cpe = tech_dict.get("cpe", "")

    params = {"resultsPerPage": results_per_page}
    
    # 1. Try CPE Match if version is known
    cpe_match_used = False
    if nmap_cpe and nmap_cpe.startswith("cpe:"):
        params["virtualMatchString"] = nmap_cpe
        cpe_match_used = True
    elif version and tech_name in TECH_TO_CPE_VENDOR:
        vendor, product = TECH_TO_CPE_VENDOR[tech_name]
        cpe_str = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
        params["virtualMatchString"] = cpe_str
        cpe_match_used = True
    
    # 2. Fallback to keyword search if no CPE or version available
    if not cpe_match_used:
        keyword = TECH_TO_KEYWORD.get(tech_name, tech_name.lower())
        params["keywordSearch"] = keyword
        # Only fetch high+ if we are doing generic searches to reduce noise
        params["cvssV3Severity"] = "HIGH"

    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    vulns = []
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(NVD_BASE, params=params, headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                for item in data.get("vulnerabilities", []):
                    cve = item.get("cve", {})
                    cve_id = cve.get("id", "")
                    
                    # Extract english description
                    desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
                    
                    # Extract score
                    score = 0.0
                    metrics = cve.get("metrics", {})
                    cvss_data = metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30", [])
                    if cvss_data:
                        score = cvss_data[0].get("cvssData", {}).get("baseScore", 0.0)

                    # Determine tech affected display
                    affected = f"{tech_name} {version}".strip()
                    
                    vuln = Vulnerability(
                        cve_id=cve_id,
                        description=desc[:200],
                        cvss_score=score,
                        severity=score_to_severity(score),
                        affected_tech=affected,
                    )
                    vulns.append(vuln)
    except Exception as e:
        logger.error(f"NVD lookup error for {tech_name}: {e}")

    # 3. Check for exploits via Vulners
    if vulns and VULNERS_API_KEY:
        exploit_tasks = [check_vulners_exploit(v.cve_id) for v in vulns]
        exploit_results = await asyncio.gather(*exploit_tasks)
        for i, res in enumerate(exploit_results):
            vulns[i].is_exploitable = res["exploitable"]
            vulns[i].exploit_url = res["url"]

    return vulns

async def correlate_vulns(hosts: list[Host]) -> dict[str, list[Vulnerability]]:
    """return dict: ip → list of vulnerabilities"""
    result = {}
    for host in hosts:
        if not host.tech_stack:
            continue
        all_vulns = []
        # tech_stack is now a list of dicts: {"name": ..., "version": ..., "cpe": ...}
        tasks = [lookup_cves(tech) for tech in host.tech_stack]
        per_tech = await asyncio.gather(*tasks)
        for vulns in per_tech:
            all_vulns.extend(vulns)

        all_vulns.sort(key=lambda v: (-v.cvss_score, not v.is_exploitable))
        # Remove duplicates from same CVE
        unique_vulns = {v.cve_id: v for v in all_vulns}.values()
        
        result[host.ip] = list(unique_vulns)
        await asyncio.sleep(0.6)  # NVD rate limit: 5 req/30s ถ้าไม่มี key

    return result
