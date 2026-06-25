import asyncio
import aiohttp
import dns.resolver
from models.finding import Subdomain
from utils.rate_limiter import RateLimiter
from utils import logger

limiter = RateLimiter(rate=10)

async def fetch_crtsh(session: aiohttp.ClientSession, domain: str) -> list[Subdomain]:
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    results = []
    try:
        await limiter.acquire()
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                seen = set()
                for entry in data:
                    name = entry.get("name_value", "").strip()
                    for sub in name.split("\n"):
                        sub = sub.strip().lstrip("*.")
                        if sub.endswith(domain) and sub not in seen:
                            seen.add(sub)
                            results.append(Subdomain(name=sub, source="crt.sh"))
                logger.success(f"crt.sh: พบ {len(results)} subdomains")
    except Exception as e:
        logger.error(f"crt.sh error: {e}")
    return results

async def fetch_certspotter(session: aiohttp.ClientSession, domain: str) -> list[Subdomain]:
    """CertSpotter API — ค้นหา subdomains จากใบรับรอง SSL"""
    url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
    results = []
    try:
        await limiter.acquire()
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                seen = set()
                for entry in data:
                    for sub in entry.get("dns_names", []):
                        sub = sub.strip().lstrip("*.")
                        if sub.endswith(domain) and sub not in seen:
                            seen.add(sub)
                            results.append(Subdomain(name=sub, source="certspotter"))
                logger.success(f"CertSpotter: พบ {len(results)} subdomains")
            elif resp.status == 429:
                logger.warning("CertSpotter: Rate limit exceeded")
            else:
                logger.warning(f"CertSpotter error: status {resp.status}")
    except Exception as e:
        logger.error(f"CertSpotter error: {e}")
    return results

async def resolve_ip(subdomain: Subdomain) -> Subdomain:
    """DNS resolve เพื่อเติม IP ให้ subdomains ที่ยังไม่มี"""
    if subdomain.ip:
        return subdomain
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        answers = resolver.resolve(subdomain.name, "A")
        subdomain.ip = str(answers[0])
    except Exception:
        pass
    return subdomain

async def bruteforce_subdomains(domain: str, wordlist_path: str) -> list[Subdomain]:
    """Brute force จาก wordlist — ทำ DNS lookup แบบ async concurrent"""
    results = []
    try:
        with open(wordlist_path) as f:
            words = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        logger.warning(f"wordlist ไม่พบ: {wordlist_path}")
        return results

    async def check(word):
        fqdn = f"{word}.{domain}"
        try:
            await limiter.acquire()
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2
            answers = resolver.resolve(fqdn, "A")
            ip = str(answers[0])
            logger.success(f"found: {fqdn} → {ip}")
            return Subdomain(name=fqdn, ip=ip, source="bruteforce")
        except Exception:
            return None

    tasks = [check(w) for w in words]
    batch_size = 50  # ทำ 50 concurrent ต่อรอบ
    for i in range(0, len(tasks), batch_size):
        batch = tasks[i:i+batch_size]
        found = await asyncio.gather(*batch)
        results.extend([s for s in found if s])

    logger.success(f"bruteforce: พบ {len(results)} subdomains")
    return results

async def run_passive(domain: str, wordlist_path: str = None) -> list[Subdomain]:
    all_subs = []
    async with aiohttp.ClientSession() as session:
        crtsh_task = fetch_crtsh(session, domain)
        cert_task = fetch_certspotter(session, domain)
        results = await asyncio.gather(crtsh_task, cert_task)
        for r in results:
            all_subs.extend(r)

    # Brute force ถ้ามี wordlist
    if wordlist_path:
        brute = await bruteforce_subdomains(domain, wordlist_path)
        all_subs.extend(brute)

    # Deduplicate by name and always include the target domain itself
    seen = {}
    seen[domain] = Subdomain(name=domain, source="target")

    for s in all_subs:
        if s.name not in seen:
            seen[s.name] = s

    # Resolve IPs ที่ยังขาด
    unique = list(seen.values())
    resolved = await asyncio.gather(*[resolve_ip(s) for s in unique])

    logger.info(f"รวม subdomains unique: {len(resolved)}")
    return resolved