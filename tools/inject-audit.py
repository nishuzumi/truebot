#!/usr/bin/env python3
"""Query sa-inject's audit log (one JSON object per line; header values are never in it).

  inject-audit.py [--log PATH] [--box NAME] [--since 2026-11-13T04:00] [--until 2026-11-13T05:00] [--host HOST] [--json]

Times are UTC, compared as text against the record's "at" (ISO 8601, ends in Z); a prefix such as 2026-11-13T04 works.
Reads the rotated file (<log>.1) too. Pass --log to query a different path.
"""
import argparse, json, os, sys

LOG = os.path.join(os.environ.get('TRUEBOT_DATA_DIR', '/var/lib/truebot'), 'state', 'gateway-egress', 'inject-audit.jsonl')

parser = argparse.ArgumentParser()
parser.add_argument('--box')
parser.add_argument('--since')
parser.add_argument('--until')
parser.add_argument('--host')
parser.add_argument('--json', action='store_true', help='print the matching records as JSON lines')
parser.add_argument('--log', default=LOG)
args = parser.parse_args()

for path in (args.log + '.1', args.log):
    if not os.path.exists(path):
        continue
    with open(path) as handle:
        for line in handle:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            at = record.get('at', '')
            if args.box and record.get('box') != args.box:
                continue
            if args.host and record.get('host') != args.host:
                continue
            if args.since and at < args.since:
                continue
            if args.until and at[:len(args.until)] > args.until:
                continue
            if args.json:
                print(json.dumps(record, ensure_ascii=False))
            else:
                print(f"{at} {record.get('box')} {record.get('method')} {record.get('host')}{record.get('target')} "
                      f"req={record.get('reqBytes')}B sha256={record.get('reqSha256', '')[:16]} -> {record.get('status')} "
                      f"secret={record.get('secret')}{'' if record.get('sent') else ' NOT SENT: ' + str(record.get('error'))}")
sys.stdout.flush()
