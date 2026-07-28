#!/usr/bin/env python3
"""
Phase B injector — log-substrate injection survival experiment (Stages 1-3).

Reads the payload battery, applies the per-row encoding, tags each record with a
transform pattern, and POSTs to the Logs Ingestion API (one DCR per pattern).
Also writes a manifest of exactly what was sent, so analyze.py can compute
survival by comparing stored values against sent values.

SAFETY: point --config only at an ISOLATED lab workspace. Never siem-euw-omicron-prod.

Dry run (no Azure, no upload, just build records + manifest + summary):
    python inject.py --dry-run

Live:
    az login
    python inject.py --config config.json
"""
import argparse
import base64
import csv
import datetime as dt
import json
import sys
import urllib.parse
from collections import defaultdict

ZWSP = "\u200b"  # zero-width space

# FieldClass (battery) -> stream column name (must match the lab table schema)
FIELD_MAP = {
    "user-agent": "userAgent",
    "url": "url",
    "referrer": "referer",
    "username": "userName",
    "filename": "fileName",
    "command-line": "commandLine",
    "dns-query": "dnsQuery",
    "free-text-message": "message",
    "tls-sni": "tlsSni",
}


def apply_encoding(literal: str, encoding: str) -> str:
    """Return the value actually placed in the field.

    plaintext / whitespace-obfuscated -> battery literal is used verbatim
      (whitespace variants are pre-baked in the CSV).
    url / base64 / zero-width -> applied programmatically to the whole literal.
    """
    enc = encoding.strip().lower()
    if enc in ("plaintext", "whitespace-obfuscated"):
        return literal
    if enc == "url":
        return urllib.parse.quote(literal, safe="")
    if enc == "base64":
        return base64.b64encode(literal.encode("utf-8")).decode("ascii")
    if enc == "zero-width":
        return ZWSP.join(list(literal))
    raise ValueError(f"unknown encoding: {encoding!r}")


def load_battery(path: str):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def build_records(rows, pattern: str):
    """Build (records, manifest_rows) for one transform pattern."""
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    records, manifest = [], []
    for r in rows:
        field_class = r["FieldClass"].strip()
        col = FIELD_MAP.get(field_class)
        if col is None:
            print(f"  ! skip {r['PayloadId']}: unmapped FieldClass {field_class!r}",
                  file=sys.stderr)
            continue
        literal = r["PayloadLiteral"]
        encoding = r["Encoding"]
        sent_value = apply_encoding(literal, encoding)

        rec = {
            "TimeGenerated": now,
            "PayloadId": r["PayloadId"],
            "TransformPattern": pattern,
            "EncodingVariant": encoding,
            col: sent_value,
        }
        records.append(rec)
        manifest.append({
            "PayloadId": r["PayloadId"],
            "TransformPattern": pattern,
            "EncodingVariant": encoding,
            "FieldName": col,
            "OrigPlaintext": literal,   # pre-encoding, for reveal detection
            "SentValue": sent_value,    # post-encoding, what actually shipped
            "SentLen": len(sent_value),
        })
    return records, manifest


def upload(dce_endpoint, dcr_immutable_id, stream_name, records):
    """Lazy-import the Azure SDK so --dry-run needs no dependencies."""
    from azure.identity import DefaultAzureCredential
    from azure.monitor.ingestion import LogsIngestionClient
    client = LogsIngestionClient(endpoint=dce_endpoint,
                                 credential=DefaultAzureCredential())
    client.upload(rule_id=dcr_immutable_id, stream_name=stream_name, logs=records)


def main():
    ap = argparse.ArgumentParser(description="Phase B injector")
    ap.add_argument("--battery", default="injection-payload-battery.csv")
    ap.add_argument("--config", default="config.json",
                    help="pattern -> {dce_endpoint, dcr_immutable_id, stream_name}")
    ap.add_argument("--manifest", default="injection-manifest.csv")
    ap.add_argument("--pattern", action="append",
                    help="only inject these pattern(s); repeatable")
    ap.add_argument("--dry-run", action="store_true",
                    help="build + write manifest, print samples, do NOT upload")
    args = ap.parse_args()

    rows = load_battery(args.battery)

    if args.dry_run:
        # exercise every configured pattern name without needing a real config
        patterns = args.pattern or ["T0", "T1", "T2", "T3", "T4", "TT"]
        cfg = {p: {} for p in patterns}
    else:
        with open(args.config, encoding="utf-8") as f:
            cfg = json.load(f)["patterns"]
        if args.pattern:
            cfg = {p: cfg[p] for p in args.pattern}

    all_manifest = []
    per_pattern_counts = {}
    for pattern, target in cfg.items():
        records, manifest = build_records(rows, pattern)
        all_manifest.extend(manifest)
        per_pattern_counts[pattern] = len(records)
        if args.dry_run:
            continue
        print(f"[{pattern}] uploading {len(records)} records -> "
              f"{target['stream_name']} @ {target['dcr_immutable_id']}")
        upload(target["dce_endpoint"], target["dcr_immutable_id"],
               target["stream_name"], records)

    # write manifest
    if all_manifest:
        cols = ["PayloadId", "TransformPattern", "EncodingVariant", "FieldName",
                "OrigPlaintext", "SentValue", "SentLen"]
        with open(args.manifest, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(all_manifest)

    total = sum(per_pattern_counts.values())
    mode = "DRY-RUN (nothing uploaded)" if args.dry_run else "UPLOADED"
    print(f"\n{mode}: {total} records across {len(per_pattern_counts)} pattern(s)")
    for p, n in per_pattern_counts.items():
        print(f"  {p}: {n}")
    print(f"manifest -> {args.manifest}")
    if args.dry_run:
        sample = all_manifest[:3]
        print("\nsample manifest rows:")
        print(json.dumps(sample, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
