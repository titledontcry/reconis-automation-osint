import matplotlib.pyplot as plt
import matplotlib
matplotlib.use("Agg")  # ไม่ต้อง display GUI
import os

def generate_severity_chart(host_vulns: dict, output_path: str) -> str:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for vulns in host_vulns.values():
        for v in vulns:
            counts[v.severity] += 1

    labels = [k for k, v in counts.items() if v > 0]
    values = [counts[k] for k in labels]
    colors = {"Critical": "#e53935", "High": "#fb8c00", "Medium": "#fdd835", "Low": "#43a047"}
    bar_colors = [colors[l] for l in labels]

    fig, ax = plt.subplots(figsize=(6, 3))
    ax.bar(labels, values, color=bar_colors, width=0.5)
    ax.set_title("Findings by Severity", fontsize=12)
    ax.set_ylabel("Count")
    for i, v in enumerate(values):
        ax.text(i, v + 0.1, str(v), ha="center", fontsize=10)

    plt.tight_layout()
    plt.savefig(output_path, dpi=120)
    plt.close()
    return output_path