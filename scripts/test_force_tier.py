#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 7 test helper.

Applies or cleans up a single tier decision directly against a forced
risk score, bypassing SynMonitor entirely -- lets Phase 7's Test A force
exact low/medium/high risk scores without needing to engineer real
traffic that happens to produce those exact numbers.
"""
import argparse

from response_engine import ResponseEngine


def parse_args():
    parser = argparse.ArgumentParser(description="Force a single tier decision for testing.")
    parser.add_argument("--action", choices=["apply", "cleanup"], required=True)
    parser.add_argument("--ip", required=True, help="Source (attacker) IP")
    parser.add_argument("--target-ip", default="0.0.0.0", help="Target IP (default: 0.0.0.0)")
    parser.add_argument("--risk-score", type=float, default=0.0)
    parser.add_argument("--port", type=int, default=445)
    parser.add_argument("--actions-log", default="response_actions_test.csv")
    parser.add_argument("--tier2-threshold", type=float, default=0.3)
    parser.add_argument("--tier3-threshold", type=float, default=0.8)
    return parser.parse_args()


def main():
    args = parse_args()
    engine = ResponseEngine(
        port=args.port,
        log_file=args.actions_log,
        dry_run=False,
        tier2_threshold=args.tier2_threshold,
        tier3_threshold=args.tier3_threshold,
    )
    if args.action == "apply":
        tier = engine.decide_tier(args.risk_score)
        print(f"forced risk={args.risk_score} -> tier={tier}")
        engine.apply(args.ip, args.target_ip, args.risk_score, tier)
    else:
        # Each invocation of this script is a fresh process -- engine.state
        # is empty here regardless of what an earlier "apply" invocation
        # did, so recompute the same tier from the given risk score and
        # remove those specific rules directly rather than relying on
        # in-memory state that never persisted across processes.
        tier = engine.decide_tier(args.risk_score)
        engine.force_remove(args.ip, args.target_ip, tier, args.risk_score)
    engine.close()


if __name__ == "__main__":
    main()
