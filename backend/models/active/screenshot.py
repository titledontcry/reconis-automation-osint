import os
import asyncio
from playwright.async_api import async_playwright
from config.settings import OUTPUT_DIR
from models.finding import Subdomain
from utils import logger

SCREENSHOT_DIR = os.path.join(OUTPUT_DIR, "screenshots")
os.makedirs(SCREENSHOT_DIR, exist_ok=True)

async def capture_screenshots(subdomains: list[Subdomain]) -> list[Subdomain]:
    logger.info("Taking screenshots of discovered subdomains (Playwright)...")
    
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True, args=['--no-sandbox'])
        context = await browser.new_context(viewport={'width': 1280, 'height': 800}, ignore_https_errors=True)
        
        async def fetch_screenshot(subdomain: Subdomain):
            page = await context.new_page()
            url = f"http://{subdomain.name}"
            out_name = f"{subdomain.name}.jpeg"
            out_path = os.path.join(SCREENSHOT_DIR, out_name)
            
            try:
                await page.goto(url, timeout=10000, wait_until="load")
                await asyncio.sleep(1) # wait for animations
                await page.screenshot(path=out_path, type="jpeg", quality=60)
                subdomain.screenshot_path = out_name
            except Exception:
                # Fallback to https
                try:
                    url = f"https://{subdomain.name}"
                    await page.goto(url, timeout=10000, wait_until="load")
                    await asyncio.sleep(1)
                    await page.screenshot(path=out_path, type="jpeg", quality=60)
                    subdomain.screenshot_path = out_name
                except Exception:
                    subdomain.screenshot_path = None
            finally:
                await page.close()

        sem = asyncio.Semaphore(5)
        async def bounded_fetch(sub: Subdomain):
            async with sem:
                await fetch_screenshot(sub)

        # We take screenshots of up to 50 subdomains to prevent taking forever.
        limit = min(len(subdomains), 50)
        await asyncio.gather(*(bounded_fetch(s) for s in subdomains[:limit]))
        await browser.close()
    
    return subdomains
