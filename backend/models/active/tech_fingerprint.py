import httpx
import re
from models.finding import Host
from utils import logger

# Signature mapping: header/body pattern → tech name
TECH_SIGNATURES = {
    "X-Powered-By: PHP":         "PHP",
    "X-Powered-By: ASP.NET":     "ASP.NET",
    "Server: nginx":              "Nginx",
    "Server: Apache":             "Apache",
    "Server: IIS":                "IIS",
    "X-Generator: WordPress":     "WordPress",
    "wp-content":                 "WordPress",
    "Drupal.settings":            "Drupal",
    "X-Shopify-Stage":            "Shopify",
    "__next_f":                   "Next.js",
    "X-Powered-By: Next.js":      "Next.js",
    "laravel_session":            "Laravel",
    "csrftoken":                  "Django",
    "X-Runtime: Ruby":            "Ruby on Rails",
    "X-AspNet-Version":           "ASP.NET",
}

async def fingerprint_host(host: Host) -> Host:
    """ดู HTTP response headers + body เพื่อ identify tech stack"""
    web_ports = [p for p in host.ports if p.number in (80, 443, 8080, 8443, 8000)]
    if not web_ports:
        return host

    for port in web_ports:
        scheme = "https" if port.number in (443, 8443) else "http"
        url = f"{scheme}://{host.ip}:{port.number}"
        try:
            async with httpx.AsyncClient(verify=False, timeout=10, follow_redirects=True) as client:
                resp = await client.get(url)
                headers_str = str(resp.headers)
                body_sample = resp.text[:5000]
                combined = headers_str + body_sample

                # Refined Regex approach for headers
                headers_dict = dict(resp.headers)
                
                # Check Server header (e.g. nginx/1.18.0)
                server = headers_dict.get("server", "")
                if server:
                    port.banner = server
                    for sw in ["nginx", "Apache", "IIS", "lighttpd"]:
                        if sw.lower() in server.lower():
                            version = ""
                            match = re.search(rf"{sw}/([\d\.]+)", server, re.IGNORECASE)
                            if match:
                                version = match.group(1)
                            
                            # Add dict format
                            if not any(t["name"] == sw for t in host.tech_stack):
                                host.tech_stack.append({"name": sw, "version": version, "cpe": ""})

                # Check X-Powered-By (e.g. PHP/7.4.3)
                x_powered_by = headers_dict.get("x-powered-by", "")
                if x_powered_by:
                    for sw in ["PHP", "ASP.NET", "Next.js"]:
                        if sw.lower() in x_powered_by.lower():
                            version = ""
                            match = re.search(r"([\d\.]+)", x_powered_by)
                            if match:
                                version = match.group(1)
                            if not any(t["name"] == sw for t in host.tech_stack):
                                host.tech_stack.append({"name": sw, "version": version, "cpe": ""})

                for pattern, tech in TECH_SIGNATURES.items():
                    if pattern.lower() in combined.lower():
                        # check if already exists
                        if not any(t["name"] == tech for t in host.tech_stack):
                            host.tech_stack.append({"name": tech, "version": "", "cpe": ""})

                logger.success(f"{url}: {host.tech_stack}")
        except Exception as e:
            logger.warning(f"fingerprint {url}: {e}")

    return host

async def fingerprint_all(hosts: list[Host]) -> list[Host]:
    import asyncio
    return await asyncio.gather(*[fingerprint_host(h) for h in hosts])