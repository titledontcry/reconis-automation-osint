from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime

@dataclass
class Subdomain:
    name: str
    ip: Optional[str] = None
    source: str = ""          # crt.sh / dns_bruteforce / certspotter
    discovered_at: str = field(default_factory=lambda: datetime.now().isoformat())
    screenshot_path: Optional[str] = None
    fuzz_results: list[str] = field(default_factory=list)
    cname: Optional[str] = None
    takeover_risk: bool = False
    leaked_assets: list[str] = field(default_factory=list)

@dataclass
class Port:
    number: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    banner: str = ""
    version: str = ""

@dataclass
class Host:
    ip: str
    hostname: str = ""
    ports: list[Port] = field(default_factory=list)
    # Changed to list of dicts: {"name": "Nginx", "version": "1.18.0", "cpe": ""}
    tech_stack: list[dict] = field(default_factory=list)
    os_guess: str = ""

@dataclass
class Vulnerability:
    cve_id: str
    description: str
    cvss_score: float
    severity: str             # Critical / High / Medium / Low
    affected_tech: str
    is_exploitable: bool = False
    exploit_url: str = ""

@dataclass
class Finding:
    host: Host
    subdomains: list[Subdomain] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)