from models.finding import Vulnerability

def prioritize(vulns: list[Vulnerability]) -> dict:
    """แบ่ง findings เป็น Critical / High / Medium / Low"""
    buckets = {"Critical": [], "High": [], "Medium": [], "Low": []}
    for v in vulns:
        buckets[v.severity].append(v)
    return buckets

def risk_summary(host_vulns: dict[str, list]) -> str:
    """สรุปภาพรวม risk ของทั้ง scan"""
    total = sum(len(v) for v in host_vulns.values())
    critical = sum(
        len([x for x in v if x.severity == "Critical"])
        for v in host_vulns.values()
    )
    high = sum(
        len([x for x in v if x.severity == "High"])
        for v in host_vulns.values()
    )
    return f"Total findings: {total} | Critical: {critical} | High: {high}"