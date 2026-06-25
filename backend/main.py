import asyncio
import uuid
import click
import os
from config.settings import OUTPUT_DIR, SUBDOMAIN_WORDLIST
from models.passive.subdomain import run_passive
from models.active.port_scanner import scan_all_hosts
from models.active.tech_fingerprint import fingerprint_all
from models.vuln.cve_lookup import correlate_vulns
from models.active.screenshot import capture_screenshots
from models.active.fuzzer import fuzz_all_subdomains
from models.active.nuclei_scanner import run_nuclei
from models.passive.wayback import fetch_wayback_leaks
from models.vuln.takeover import check_takeovers
from report.generator import generate_report
from storage.db import init_db, save_scan
from utils import logger

@click.command()
@click.option("--domain", "-d", required=True, help="Target domain เช่น example.com")
@click.option("--no-bruteforce", is_flag=True, default=False, help="ข้าม subdomain brute force")
@click.option("--no-portscan", is_flag=True, default=False, help="ข้าม port scan")
@click.option("--enable-nuclei", is_flag=True, default=False, help="เปิดใช้งาน Nuclei Scanner (เชิงลึก)")
def main(domain, no_bruteforce, no_portscan, enable_nuclei):
    """Automated Recon Tool — ใช้กับ domain ที่ได้รับอนุญาตเท่านั้น"""
    asyncio.run(run(domain, no_bruteforce, no_portscan, enable_nuclei))

async def run(domain, skip_brute, skip_portscan, enable_nuclei):
    scan_id = str(uuid.uuid4())
    init_db()
    logger.info(f"เริ่ม recon: {domain}")

    # Phase 1: Passive
    wordlist = None if skip_brute else SUBDOMAIN_WORDLIST
    subdomains = await run_passive(domain, wordlist)
    await fetch_wayback_leaks(domain, subdomains)
    
    # Phase 1.5: Red Team Discovery (Screenshots & Fuzzing & Takeovers)
    subdomains, _, _ = await asyncio.gather(
        capture_screenshots(subdomains),
        fuzz_all_subdomains(subdomains),
        check_takeovers(subdomains)
    )

    # Phase 2: Active
    ips = list({s.ip for s in subdomains if s.ip})
    hosts = []
    if not skip_portscan and ips:
        hosts = await scan_all_hosts(ips)
        hosts = await fingerprint_all(hosts)

    # Phase 3: Vuln correlation
    host_vulns = await correlate_vulns(hosts)

    if enable_nuclei:
        nuclei_vulns = await run_nuclei(subdomains)
        for ip_or_name, vulns in nuclei_vulns.items():
            if ip_or_name not in host_vulns:
                host_vulns[ip_or_name] = []
            existing_cves = {v.cve_id for v in host_vulns[ip_or_name]}
            for v in vulns:
                if v.cve_id not in existing_cves:
                    host_vulns[ip_or_name].append(v)
                    existing_cves.add(v.cve_id)

    # Phase 4: Report
    pdf = generate_report(domain, subdomains, hosts, host_vulns)

    # Save to DB
    save_scan(scan_id, domain, subdomains, hosts, host_vulns, pdf)

    logger.success(f"เสร็จสิ้น! Report: {pdf}")

if __name__ == "__main__":
    main()