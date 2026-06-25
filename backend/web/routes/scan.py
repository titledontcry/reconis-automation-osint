import asyncio
import uuid
import json
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from pydantic import BaseModel
from utils import logger
from storage.db import init_db, save_scan, get_scans, get_scan, delete_scan
from config.settings import SUBDOMAIN_WORDLIST
from models.passive.subdomain import run_passive
from models.active.port_scanner import scan_all_hosts
from models.active.tech_fingerprint import fingerprint_all
from models.vuln.cve_lookup import correlate_vulns
from models.active.screenshot import capture_screenshots
from models.active.fuzzer import fuzz_all_subdomains
from models.active.dast import run_dast
from models.active.nuclei_scanner import run_nuclei
from models.passive.wayback import fetch_wayback_leaks
from models.vuln.takeover import check_takeovers
from report.generator import generate_report

router = APIRouter()

# In-memory: scan_id → results (ขณะ running และหลัง done)
_scan_results: dict[str, dict] = {}
_scan_status: dict[str, str] = {}  # "running" | "done" | "error"


class ScanRequest(BaseModel):
    domain: str
    no_bruteforce: bool = True
    no_portscan: bool = False
    enable_nuclei: bool = False


@router.post("/api/scan")
async def start_scan(req: ScanRequest):
    scan_id = str(uuid.uuid4())
    logger.register_queue(scan_id)
    _scan_status[scan_id] = "running"
    asyncio.create_task(
        _run_scan(scan_id, req.domain, req.no_bruteforce, req.no_portscan, req.enable_nuclei)
    )
    return {"scan_id": scan_id}


async def _run_scan(scan_id: str, domain: str, skip_brute: bool, skip_portscan: bool, enable_nuclei: bool):
    logger.set_scan_context(scan_id)
    try:
        wordlist = None if skip_brute else SUBDOMAIN_WORDLIST
        subdomains = await run_passive(domain, wordlist)
        await fetch_wayback_leaks(domain, subdomains)

        # Phase 1.5: Red Team Discovery (Screenshots & Fuzzing & Takeovers & DAST)
        subdomains, _, _, dast_vulns = await asyncio.gather(
            capture_screenshots(subdomains),
            fuzz_all_subdomains(subdomains),
            check_takeovers(subdomains),
            run_dast(subdomains)
        )

        ips = list({s.ip for s in subdomains if s.ip})
        hosts = []
        if not skip_portscan and ips:
            hosts = await scan_all_hosts(ips)
            hosts = await fingerprint_all(hosts)

        # Phase 2.5: Active Vulnerability Probing (Nuclei)
        nuclei_vulns = await run_nuclei(subdomains) if enable_nuclei else {}

        host_vulns = await correlate_vulns(hosts)

        # Merge vulnerabilities from all sources (CVE, DAST, Nuclei)
        for src_vulns in [dast_vulns, nuclei_vulns]:
            for ip_or_name, vulns in src_vulns.items():
                if ip_or_name not in host_vulns:
                    host_vulns[ip_or_name] = []
                # Simple dedup by cve_id to prevent duplicate display
                existing_cves = {v.cve_id for v in host_vulns[ip_or_name]}
                for v in vulns:
                    if v.cve_id not in existing_cves:
                        host_vulns[ip_or_name].append(v)
                        existing_cves.add(v.cve_id)

        pdf = generate_report(domain, subdomains, hosts, host_vulns)
        save_scan(scan_id, domain, subdomains, hosts, host_vulns, pdf)

        result = {
            "domain": domain,
            "subdomains": [s.__dict__ for s in subdomains],
            "hosts": [
                {
                    "ip": h.ip,
                    "hostname": h.hostname,
                    "tech_stack": h.tech_stack,
                    "os_guess": h.os_guess,
                    "ports": [p.__dict__ for p in h.ports],
                }
                for h in hosts
            ],
            "host_vulns": {
                ip: [v.__dict__ for v in vlist] for ip, vlist in host_vulns.items()
            },
            "pdf": pdf,
        }
        _scan_results[scan_id] = result
        _scan_status[scan_id] = "done"

        q = logger._queues.get(scan_id)
        if q:
            await q.put({"type": "done", "pdf": pdf})
    except Exception as e:
        _scan_status[scan_id] = "error"
        logger.error(f"Scan failed: {e}")
        q = logger._queues.get(scan_id)
        if q:
            await q.put({"type": "error", "msg": str(e)})


@router.websocket("/ws/{scan_id}")
async def scan_websocket(websocket: WebSocket, scan_id: str):
    await websocket.accept()
    q = logger._queues.get(scan_id)

    # ถ้า scan เสร็จแล้ว (ไม่มี queue) ส่ง done ทันที
    if not q:
        if scan_id in _scan_results:
            await websocket.send_json(
                {"type": "done", "pdf": _scan_results[scan_id].get("pdf")}
            )
        else:
            await websocket.send_json(
                {"type": "error", "msg": f"ไม่พบการสแกน ID: {scan_id}"}
            )
        await websocket.close()
        return

    try:
        while True:
            try:
                msg = await asyncio.wait_for(q.get(), timeout=30)
                await websocket.send_json(msg)
                if msg.get("type") in ("done", "error"):
                    break
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "ping"})
    except WebSocketDisconnect:
        pass
    finally:
        logger.unregister_queue(scan_id)


@router.get("/api/scans")
async def list_scans():
    try:
        return get_scans()
    except Exception:
        return []


@router.get("/api/scan/{scan_id}")
async def get_scan_result(scan_id: str):
    if scan_id in _scan_results:
        return _scan_results[scan_id]
    result = get_scan(scan_id)
    if result:
        return result
    return {"error": "Scan not found"}


@router.delete("/api/scan/{scan_id}")
async def remove_scan(scan_id: str):
    # Remove from in-memory
    _scan_results.pop(scan_id, None)
    _scan_status.pop(scan_id, None)
    # Remove from DB + files
    deleted = delete_scan(scan_id)
    if deleted:
        return {"ok": True}
    return {"error": "Scan not found"}


@router.get("/api/scan/{scan_id}/report")
async def download_report(scan_id: str):
    result = _scan_results.get(scan_id) or (
        get_scan(scan_id) if scan_id else None
    )
    if result and result.get("pdf"):
        return FileResponse(
            result["pdf"],
            media_type="application/pdf",
            filename=f"report_{result.get('domain', scan_id)}.pdf",
        )
    return {"error": "Report not found"}
