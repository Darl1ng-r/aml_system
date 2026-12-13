#!/usr/bin/env python3
"""
Local AML Sentinel Demo Traffic Simulator
=========================================
Sends 7 realistic financial transactions through `POST /api/v1/transactions` against
a running local server (`http://127.0.0.1:8000`) so compliance analysts immediately
see live alerts, structuring clusters, sanctions holds, CTR filings, and graph links.

Usage:
  ADMIN_BOOTSTRAP_PASSWORD="ChangeMe_LocalAdmin2026!" python scripts/demo_traffic.py
"""

from __future__ import annotations

import argparse
import os
import sys
import uuid
from datetime import UTC, datetime

import httpx

DEMO_SCENARIOS = [
    {
        "label": "1. Clean Retail Transfer",
        "sender_account": "DE12003400567890111100",
        "receiver_account": "US99887766554433221100",
        "amount": 250.00,
        "currency": "USD",
        "country": "US",
        "channel": "WIRE",
        "merchant": "Retail Invoice",
    },
    {
        "label": "2. Large Transaction ($45,000)",
        "sender_account": "CH9300762011623852957",
        "receiver_account": "GB44332211009988776655",
        "amount": 45000.00,
        "currency": "USD",
        "country": "CH",
        "channel": "WIRE",
        "merchant": "Bullion Settlement",
    },
    {
        "label": "3a. Structuring Leg 1 ($3,600)",
        "sender_account": "US99887766554433221100",
        "receiver_account": "GB44332211009988776655",
        "amount": 3600.00,
        "currency": "USD",
        "country": "US",
        "channel": "ACH",
        "merchant": "Split Transfer A",
    },
    {
        "label": "3b. Structuring Leg 2 ($3,500)",
        "sender_account": "US99887766554433221100",
        "receiver_account": "GB44332211009988776655",
        "amount": 3500.00,
        "currency": "USD",
        "country": "US",
        "channel": "ACH",
        "merchant": "Split Transfer B",
    },
    {
        "label": "3c. Structuring Leg 3 ($3,400 -> triggers 24h >$10k)",
        "sender_account": "US99887766554433221100",
        "receiver_account": "GB44332211009988776655",
        "amount": 3400.00,
        "currency": "USD",
        "country": "US",
        "channel": "ACH",
        "merchant": "Split Transfer C",
    },
    {
        "label": "4. Sanctions / High-Risk Corridor Hold",
        "sender_account": "AE070331234567890123456",
        "receiver_account": "RU11223344556677889900",
        "amount": 18500.00,
        "currency": "EUR",
        "country": "RU",
        "channel": "SWIFT",
        "merchant": "Offshore Trade",
    },
    {
        "label": "5. BSA CTR Cash Deposit ($14,500)",
        "sender_account": "DE12003400567890111100",
        "receiver_account": "CH9300762011623852957",
        "amount": 14500.00,
        "currency": "USD",
        "country": "US",
        "channel": "CASH",
        "merchant": "Branch Cash Deposit",
    },
]


def run_demo_traffic(base_url: str, username: str, password: str) -> None:
    base = base_url.rstrip("/")
    with httpx.Client(timeout=15.0) as client:
        login_res = client.post(
            f"{base}/api/v1/auth/login",
            data={"username": username, "password": password},
        )
        if login_res.status_code != 200:
            print(f"Login failed ({login_res.status_code}): {login_res.text}", file=sys.stderr)
            raise SystemExit(1)
        token = login_res.json().get("access_token")
        if not token:
            print("Login did not return access_token (is MFA enabled on this account?).", file=sys.stderr)
            raise SystemExit(1)

        print(f"Authenticated as '{username}'. Sending {len(DEMO_SCENARIOS)} realistic AML scenarios to {base}...\n")
        print(f"{'Scenario':<52} | {'Status':<6} | {'Decision':<8} | {'Score':<6} | Rules")
        print("-" * 115)

        for sc in DEMO_SCENARIOS:
            payload = {
                "sender_account": sc["sender_account"],
                "receiver_account": sc["receiver_account"],
                "amount": sc["amount"],
                "currency": sc["currency"],
                "country": sc["country"],
                "channel": sc["channel"],
                "merchant": sc["merchant"],
                "timestamp": datetime.now(UTC).isoformat(),
            }
            headers = {
                "Authorization": f"Bearer {token}",
                "Idempotency-Key": f"demo-{uuid.uuid4()}",
                "X-CSRF-Protection": "1",
            }
            resp = client.post(f"{base}/api/v1/transactions", json=payload, headers=headers)
            if resp.status_code in (200, 201):
                body = resp.json()
                decision = str(body.get("decision") or body.get("status") or "OK")
                score = body.get("dynamic_risk_score", body.get("risk_score", 0.0))
                rules = ", ".join(body.get("triggered_rules") or []) or "-"
                print(f"{sc['label']:<52} | {resp.status_code:<6} | {decision:<8} | {float(score):<6.2f} | {rules}")
            else:
                print(f"{sc['label']:<52} | {resp.status_code:<6} | ERROR    | -      | {resp.text[:80]}")

        print(f"\nDone! Open {base}/dashboard, {base}/alerts/triage, and {base}/network to inspect live results.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Send realistic demo AML transactions to local AML Sentinel")
    parser.add_argument("--base-url", default=os.getenv("AML_BASE_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--username", default=os.getenv("AML_DEMO_USER", "admin"))
    parser.add_argument("--password-env", default="ADMIN_BOOTSTRAP_PASSWORD")
    args = parser.parse_args()

    password = (os.getenv(args.password_env) or "").strip()
    if not password:
        print(f"Set {args.password_env} before running scripts/demo_traffic.py.", file=sys.stderr)
        raise SystemExit(1)

    run_demo_traffic(args.base_url, args.username, password)


if __name__ == "__main__":
    main()
