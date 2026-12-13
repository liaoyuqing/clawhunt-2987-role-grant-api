"""Five-minute expiry sweeper.

Run as a one-shot job (cron / scheduler tick):

    python -m app.tasks.expiry_scan --once

or as a long-lived worker that ticks every IAM_EXPIRY_SCAN_INTERVAL_SECONDS
(default 300 = every 5 minutes):

    python -m app.tasks.expiry_scan --loop

Each run prints one JSON line so the log stays machine-readable.
"""

from __future__ import annotations

import argparse
import json
import logging
import time
from datetime import datetime, timezone

from app.config import load_settings
from app.db import session_scope
from app.services.role_grants import revoke_expired_grants

logger = logging.getLogger("iam.expiry_scan")


def run_once() -> dict[str, object]:
    started = datetime.now(timezone.utc)
    with session_scope() as session:
        revoked = revoke_expired_grants(session, now=started)
        grant_ids = [str(grant.id) for grant in revoked]
    return {
        "event": "expiry_scan",
        "scanned_at": started.isoformat(),
        "revoked": len(grant_ids),
        "grant_ids": grant_ids,
        "interval_seconds": load_settings().expiry_scan_interval_seconds,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Revoke expired role grants")
    parser.add_argument("--once", action="store_true", help="run a single sweep and exit")
    parser.add_argument("--loop", action="store_true", help="keep sweeping on the configured interval")
    parser.add_argument("--interval", type=int, default=None, help="override the sweep interval in seconds")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if not args.once and not args.loop:
        args.once = True

    if args.once:
        print(json.dumps(run_once(), sort_keys=True), flush=True)
        return 0

    interval = args.interval or load_settings().expiry_scan_interval_seconds
    logger.info("expiry sweeper started, interval=%ss", interval)
    while True:
        print(json.dumps(run_once(), sort_keys=True), flush=True)
        time.sleep(interval)


if __name__ == "__main__":
    raise SystemExit(main())
