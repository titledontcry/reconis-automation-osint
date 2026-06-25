import httpx
import asyncio
from models.finding import Subdomain
from utils import logger

FUZZ_PATHS = [
    "/backup.zip", "/config.json", "/admin/",
    "/.DS_Store", "/wp-login.php", "/server-status", "/test.php"
]

async def fuzz_all_subdomains(subdomains: list[Subdomain]) -> list[Subdomain]:
    logger.info("Fuzzing sensitive asset paths...")
    
    # Disable verify for local self-signed certs
    async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
        async def fuzz_host(subdomain: Subdomain):
            results = []
            base_url = f"http://{subdomain.name}"
            try:
                res = await client.get(base_url, follow_redirects=False)
                if res.status_code >= 400 and not res.is_redirect:
                    base_url = f"https://{subdomain.name}"
            except:
                base_url = f"https://{subdomain.name}"

            async def scan_path(path):
                url = f"{base_url}{path}"
                try:
                    resp = await client.get(url, follow_redirects=False)
                    # Exclude wildcard 200s (HTML pages) for non-html paths
                    if resp.status_code in (200, 401, 403):
                        content_type = resp.headers.get("content-type", "").lower()
                        if "html" not in content_type or path.endswith("/"):
                            results.append(path)
                except:
                    pass

            await asyncio.gather(*(scan_path(p) for p in FUZZ_PATHS))
            subdomain.fuzz_results = results

        sem = asyncio.Semaphore(10)
        async def bounded_fuzz(sub: Subdomain):
            async with sem:
                await fuzz_host(sub)

        # Fuzz up to 50 subdomains to stay fast
        limit = min(len(subdomains), 50)
        await asyncio.gather(*(bounded_fuzz(s) for s in subdomains[:limit]))

    return subdomains
