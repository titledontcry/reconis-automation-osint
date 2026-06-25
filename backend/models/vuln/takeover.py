import asyncio
import dns.resolver
import aiohttp
from models.finding import Subdomain
from utils import logger
from utils.rate_limiter import RateLimiter

TAKEOVER_SIGNATURES = {
    "s3.amazonaws.com": "NoSuchBucket",
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "azureedge.net": "The specified resource does not exist",
    "mystrikingly.com": "Page not found",
    "bitbucket.io": "Repository not found",
    "unbouncepages.com": "The requested URL was not found on this server",
    "myshopify.com": "Sorry, this shop is currently unavailable",
    "pantheonsite.io": "The edge-router was unable to route the HTTP request",
}

limiter = RateLimiter(rate=20)

async def check_takeovers(subdomains: list[Subdomain]) -> list[Subdomain]:
    logger.info("ตรวจสอบ CNAME และ Subdomain Takeover...")
    
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as session:
        async def check_sub(sub: Subdomain):
            try:
                # 1. Resolve CNAME
                resolver = dns.resolver.Resolver()
                resolver.timeout = 2
                answers = resolver.resolve(sub.name, "CNAME")
                cname = str(answers[0]).rstrip('.')
                sub.cname = cname
                
                # 2. Check provider
                matched_provider = None
                for provider in TAKEOVER_SIGNATURES:
                    if provider in cname.lower():
                        matched_provider = provider
                        break
                        
                if matched_provider:
                    # 3. HTTP Request for signature matching
                    url = f"http://{sub.name}"
                    await limiter.acquire()
                    async with session.get(url, timeout=7) as resp:
                        text = await resp.text()
                        if TAKEOVER_SIGNATURES[matched_provider] in text:
                            sub.takeover_risk = True
                            logger.success(f"🚨 TAKEOVER RISK: {sub.name} -> {cname}")
            except Exception:
                pass
                
        # Limit concurrency to avoid DNS floods
        sem = asyncio.Semaphore(15)
        async def bounded(sub):
            async with sem:
                await check_sub(sub)
                
        await asyncio.gather(*(bounded(s) for s in subdomains))
        
    return subdomains
