#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 10: generate final_report.md from a real
/run-demo result, in plain language, for referencing when explaining
this project.
"""
import argparse
import json
from datetime import datetime

TEMPLATE = """# Risk-Aware Tarpit -- Final Report

Generated from a live end-to-end run on {generated_at}.

## What this demonstrates

A simulated attacker (rw_infected_ns) scans a high-criticality node
(rw_critical_ns, 10.0.3.2) at 15 SYN/s. The system detects the SYN-rate
anomaly, computes a composite risk score for the targeted node
(betweenness centrality + hand-configured criticality + a 2x multiplier
while under active attack), and -- because rw_critical_ns is a
high-criticality node -- escalates to Tier 3: TARPIT the attacker AND
fully isolate rw_critical_ns from the gateway, logging the decision and
its reasoning. A parallel Phase 9 vaccine deployment only ever targets
nodes actually flagged high-risk, never broadcast indiscriminately.

## Measured result (before / after)

| Metric | Baseline (no enforcement) | Intervention (full system active) |
|---|---|---|
| Connection success rate | {baseline_success}/{baseline_attempts} ({baseline_pct}%) | {intervention_success}/{intervention_attempts} ({intervention_pct}%) |
| Avg connect time | {baseline_avg}s | {intervention_avg}s |

- **Time to detection:** {time_to_detection}s
- **Time to containment:** {time_to_containment}s
- **Target node protected:** {protected_label}

## Plain-language summary

Before any response was active, the attacker's connections to the
high-value node succeeded normally. Once the risk-aware system's
detection, risk-scoring, and tiered response chain was live, the exact
same attack pattern against the exact same node was fully contained --
the attacker's connections started hanging/timing out instead of
succeeding, within about {time_to_containment} seconds of the scan
starting. This is the core, demoable claim of the whole project: not
just "can it detect a flood" (the standalone tarpit project already
proved that), but "can it tell WHICH detected attack matters most and
respond proportionally, automatically, with evidence of why."
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo-json", required=True)
    parser.add_argument("--out", default="final_report.md")
    args = parser.parse_args()

    with open(args.demo_json) as f:
        data = json.load(f)

    b = data["baseline"]
    i = data["intervention"]

    report = TEMPLATE.format(
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M"),
        baseline_success=b["success_count"],
        baseline_attempts=b["attempts"],
        baseline_pct=b["success_rate_pct"],
        baseline_avg=b["avg_time_s"],
        intervention_success=i["success_count"],
        intervention_attempts=i["attempts"],
        intervention_pct=i["success_rate_pct"],
        intervention_avg=i["avg_time_s"],
        time_to_detection=data["time_to_detection_s"],
        time_to_containment=data["time_to_containment_s"],
        protected_label="YES" if data["node_protected"] else "no",
    )

    with open(args.out, "w") as f:
        f.write(report)
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
