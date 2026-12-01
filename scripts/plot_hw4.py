"""Plot the recorded HTTP load test without rerunning it."""

import json
from pathlib import Path
from statistics import median

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def main():
    root = Path("reports/hw4")
    data = json.loads((root / "load.json").read_text())
    concurrency = sorted({r["concurrency"] for r in data["rows"]})
    fig, axes = plt.subplots(1, 2, figsize=(10, 4))
    for key, label in [("p50_ms", "p50"), ("p95_ms", "p95"), ("p99_ms", "p99")]:
        axes[0].plot(
            concurrency,
            [median(r[key] for r in data["rows"] if r["concurrency"] == c) for c in concurrency],
            marker="o",
            label=label,
        )
    axes[0].set(
        xlabel="Concurrent clients", ylabel="Latency, ms", title="Archive /predict, one finding"
    )
    axes[0].legend()
    axes[1].plot(
        concurrency,
        [median(r["rps"] for r in data["rows"] if r["concurrency"] == c) for c in concurrency],
        marker="o",
    )
    axes[1].set(xlabel="Concurrent clients", ylabel="Requests/s", title="Median of three runs")
    axes[1].set_ylim(bottom=0)
    for axis in axes:
        axis.set_xticks(concurrency)
        axis.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(root / "load.png", dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    main()
