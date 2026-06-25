import aiohttp
from typing import List
from models.finding import Subdomain
from utils import logger
from utils.rate_limiter import RateLimiter

limiter = RateLimiter(rate=5)

SENSITIVE_EXTS = {".env", ".sql", ".bak", ".db", ".config", ".yml", ".git", ".php", ".xls", ".csv", ".zip", ".tar.gz", "wp-config.php"}

async def fetch_wayback_leaks(domain: str, subdomains: List[Subdomain]):
    logger.info("ตามรอยข้อมูลลับในอดีต (Wayback Machine)...")
    
    url = f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=5000"
    
    leaked_assets = set()
    
    try:
        await limiter.acquire()
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=15) as resp:
                if resp.status == 200:
                    data = await resp.json(content_type=None)
                    # Skip header row
                    for row in data[1:]:
                        if not row: continue
                        original_url = row[0]
                        
                        # Basic path checking
                        path = original_url.split("?")[0].lower()
                        for s_ext in SENSITIVE_EXTS:
                            if path.endswith(s_ext):
                                leaked_assets.add(original_url)
                                break
                                
                    if leaked_assets:
                        logger.warning(f"🚨 Wayback Machine: พบข้อมูลสุ่มเสี่ยง {len(leaked_assets)} ไฟล์เก่าน่าสนใจ")
    except Exception as e:
        logger.error(f"Wayback error: {e}")

    # Map discovered links to the respective subdomains
    for sub in subdomains:
        for link in leaked_assets:
            if f"://{sub.name}/" in link.lower() or f"://{sub.name}" == link.lower()[-len(sub.name)-3:]:
                if link not in sub.leaked_assets:
                    sub.leaked_assets.append(link)
