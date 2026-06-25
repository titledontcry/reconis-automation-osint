import os
from datetime import datetime
from jinja2 import Environment, FileSystemLoader
from weasyprint import HTML
from report.charts import generate_severity_chart
from models.vuln.scorer import risk_summary
from utils import logger

def generate_report(
    domain: str,
    subdomains: list,
    hosts: list,
    host_vulns: dict,
    output_dir: str = "output"
) -> str:
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # สร้าง chart
    chart_path = os.path.join(output_dir, f"chart_{timestamp}.png")
    generate_severity_chart(host_vulns, chart_path)

    # render HTML จาก template
    env = Environment(loader=FileSystemLoader("report/templates"))
    template = env.get_template("report.html")
    html_content = template.render(
        domain=domain,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        subdomains=subdomains,
        hosts=hosts,
        host_vulns=host_vulns,
        summary=risk_summary(host_vulns),
        chart_path=os.path.abspath(chart_path),
    )

    # บันทึก HTML
    html_path = os.path.join(output_dir, f"report_{domain}_{timestamp}.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    # แปลงเป็น PDF
    pdf_path = os.path.join(output_dir, f"report_{domain}_{timestamp}.pdf")
    HTML(string=html_content, base_url=output_dir).write_pdf(pdf_path)

    logger.success(f"Report saved: {pdf_path}")
    return pdf_path