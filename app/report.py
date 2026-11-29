import textwrap
import threading
from datetime import datetime

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages

from app import db, model_info

PAGE = (8.27, 11.69)
_lock = threading.Lock()


def build_report(buffer):
    """Write a 2-page PDF security report into `buffer`.

    Returns False (and writes nothing) when there are no detections yet.
    """
    summary = db.summary()
    total = summary["Normal"] + summary["Attack"]
    if total == 0:
        return False

    types = db.attack_types()
    risks = db.risk_counts()
    alerts = db.recent_alerts(limit=10)

    with _lock, PdfPages(buffer) as pdf:
        fig = plt.figure(figsize=PAGE)
        fig.text(0.5, 0.95, "CyberGuard Security Report", ha="center", fontsize=20, weight="bold")
        fig.text(
            0.5, 0.925, "Generated " + datetime.now().strftime("%Y-%m-%d %H:%M"),
            ha="center", fontsize=10,
        )
        fig.text(0.08, 0.88, f"Total flows analysed: {total}", fontsize=12)
        fig.text(0.08, 0.855, f"Normal: {summary['Normal']}    Suspicious: {summary['Attack']}", fontsize=12)
        fig.text(
            0.08, 0.83,
            f"High-risk alerts: {risks.get('High', 0)}    Medium-risk alerts: {risks.get('Medium', 0)}",
            fontsize=12,
        )

        pie_ax = fig.add_axes([0.08, 0.56, 0.3, 0.2])
        pie_ax.pie(
            [summary["Normal"], summary["Attack"]],
            labels=["Normal", "Suspicious"],
            colors=["#3fb950", "#f85149"],
            autopct="%1.1f%%",
        )
        pie_ax.set_title("Normal vs suspicious")

        bar_ax = fig.add_axes([0.32, 0.31, 0.6, 0.2])
        names = [t["label"] for t in types][::-1]
        counts = [t["count"] for t in types][::-1]
        bar_ax.barh(names, counts, color="#f85149")
        bar_ax.set_title("Flagged flows by attack type (simulated truth)", fontsize=10)
        bar_ax.tick_params(labelsize=7)

        table_ax = fig.add_axes([0.05, 0.05, 0.9, 0.2])
        table_ax.axis("off")
        table_ax.set_title("Latest alerts", fontsize=10)
        rows = [
            [
                a["created_at"].replace("T", " ")[:19],
                a["risk"] or "n/a",
                a["status"],
                f"{a['attack_probability']:.2f}",
                a["true_label"] or "unknown",
            ]
            for a in alerts
        ]
        if rows:
            tbl = table_ax.table(
                cellText=rows,
                colLabels=["Time (UTC)", "Risk", "Status", "Probability", "Simulated truth"],
                loc="upper center",
            )
            tbl.auto_set_font_size(False)
            tbl.set_fontsize(7)
        pdf.savefig(fig)
        plt.close(fig)

        fig2 = plt.figure(figsize=PAGE)
        fig2.text(0.5, 0.95, "Model comparison", ha="center", fontsize=16, weight="bold")
        fig2.text(0.5, 0.925, f"Test set: {model_info.TEST_SET}", ha="center", fontsize=10)
        model_ax = fig2.add_axes([0.05, 0.72, 0.9, 0.18])
        model_ax.axis("off")
        model_rows = [
            [m["name"], m["accuracy"], m["precision"], m["recall"], m["f1"], m["fp"], m["fn"]]
            for m in model_info.MODEL_METRICS
        ]
        model_tbl = model_ax.table(
            cellText=model_rows,
            colLabels=["Model", "Accuracy", "Precision", "Recall", "F1", "FP", "FN"],
            colWidths=[0.28, 0.12, 0.12, 0.12, 0.12, 0.12, 0.12],
            loc="center",
        )
        model_tbl.auto_set_font_size(False)
        model_tbl.set_fontsize(9)
        model_tbl.scale(1, 1.6)

        fig2.text(0.07, 0.64, "Risk levels (how often an alert was a real attack)", fontsize=12, weight="bold")
        tier_text = "\n\n".join(
            textwrap.fill(
                f"- {t['level']}: {t['rule']}. {t['attacks']} of {t['flows']} flows were real attacks ({t['precision']}).",
                95,
            )
            for t in model_info.RISK_TIERS
        )
        fig2.text(0.07, 0.62, tier_text, fontsize=9, va="top")

        fig2.text(0.07, 0.50, "Limitations", fontsize=12, weight="bold")
        notes = "\n\n".join(textwrap.fill("- " + n, 95) for n in model_info.LIMITATIONS)
        fig2.text(0.07, 0.48, notes, fontsize=9, va="top")
        pdf.savefig(fig2)
        plt.close(fig2)

    return True
