import asyncio
import nmap
from models.finding import Host, Port
from utils import logger
from config.settings import RATE_LIMIT

def scan_host(ip: str, top_ports: int = 1000) -> Host:
    """
    ใช้ python-nmap (wrapper ของ nmap)
    ต้องติดตั้ง nmap บนเครื่องก่อน: apt install nmap / brew install nmap
    """
    nm = nmap.PortScanner(nmap_search_path=('nmap', '/usr/bin/nmap', '/usr/local/bin/nmap', '/sw/bin/nmap', '/opt/local/bin/nmap', '/opt/homebrew/bin/nmap'))
    logger.info(f"scanning {ip} (top {top_ports} ports)...")

    try:
        nm.scan(
            hosts=ip,
            arguments=f"--top-ports {top_ports} -sV -T4 --open"
            # -sV = version detection, -T4 = aggressive timing, --open = แสดงเฉพาะ open
        )
    except Exception as e:
        logger.error(f"nmap error on {ip}: {e}")
        return Host(ip=ip)

    host = Host(ip=ip)

    if ip not in nm.all_hosts():
        return host

    for proto in nm[ip].all_protocols():
        for port_num in nm[ip][proto].keys():
            port_info = nm[ip][proto][port_num]
            if port_info["state"] == "open":
                product = port_info.get("product", "")
                version = port_info.get("version", "")
                cpe = port_info.get("cpe", "")
                
                # Check if cpe is a single string or list, just use first if available
                # But nmap python returns string usually.
                
                host.ports.append(Port(
                    number=port_num,
                    protocol=proto,
                    state="open",
                    service=port_info.get("name", ""),
                    banner=f"{product} {version}".strip(),
                    version=version
                ))
                
                if product:
                    # Append base tech info from nmap
                    host.tech_stack.append({
                        "name": product,
                        "version": version,
                        "cpe": cpe if isinstance(cpe, str) else (cpe[0] if cpe else "")
                    })

    # พยายาม guess OS
    if "osmatch" in nm[ip] and nm[ip]["osmatch"]:
        host.os_guess = nm[ip]["osmatch"][0].get("name", "")

    logger.success(f"{ip}: {len(host.ports)} open ports")
    return host

async def scan_all_hosts(ips: list[str]) -> list[Host]:
    """scan ทุก IP แบบ concurrent แต่จำกัด concurrency"""
    semaphore = asyncio.Semaphore(5)  # max 5 hosts พร้อมกัน

    async def scan_with_limit(ip):
        async with semaphore:
            return await asyncio.to_thread(scan_host, ip)

    hosts = await asyncio.gather(*[scan_with_limit(ip) for ip in ips])
    return [h for h in hosts if h.ports]  # คืนเฉพาะ host ที่มี open port