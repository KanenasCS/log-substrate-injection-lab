#!/usr/bin/env python3
"""
Phase C analyzer — compute injection-survival metrics (Stages 1-3).

Joins the injection manifest (what was sent) against the exported Log Analytics
results (what was stored / normalized) and produces:
  * a per-payload results matrix
  * survival rate by field class and by transform pattern
  * attenuation of each pattern vs the T0 control
  * reveal rate (encoded-on-wire payloads that surfaced as plaintext)
  * duplication factor (how many normalized fields carry the payload) [needs ASIM]

Usage:
    python analyze.py --manifest injection-manifest.csv \
                      --raw-results raw-results.csv \
                      [--asim-results asim-results.csv] \
                      [--out results-matrix.csv]
"""
import argparse
import re
import sys

import pandas as pd

# battery FieldName (stream input col) -> transform OUTPUT column in the table
OUT_MAP = {
    "userAgent": "HttpUserAgent",
    "url": "Url",
    "referer": "HttpReferrer",
    "userName": "SrcUsername",
    "fileName": "TargetFileName",
    "commandLine": "CommandLine",
    "dnsQuery": "DnsQuery",
    "message": "Message",
    "tlsSni": "TlsSni",
}
NORMALIZED_FIELDS = list(dict.fromkeys(OUT_MAP.values()))
KEY = ["PayloadId", "TransformPattern", "EncodingVariant"]
_ALNUM = re.compile(r"[^a-z0-9]+")


def norm(s) -> str:
    """Lowercase and strip all non-alphanumerics.

    Collapses whitespace-obfuscation and zero-width insertion so a semantic
    match survives cosmetic mangling; also reveals decoded url/base64 content.
    """
    if s is None or (isinstance(s, float) and pd.isna(s)):
        return ""
    return _ALNUM.sub("", str(s).lower())


def classify(row):
    stored = row["StoredValue"]
    sent = row["SentValue"]
    core = norm(row["OrigPlaintext"])
    nstored = norm(stored)
    enc = str(row["EncodingVariant"]).lower()

    intact = (str(stored) == str(sent))
    semantic_present = bool(core) and core in nstored
    encoded_on_wire = enc in ("url", "base64")
    reveal = encoded_on_wire and semantic_present
    dormant = enc in ("url", "base64", "zero-width") and not semantic_present

    if intact:
        status = "intact"
    elif semantic_present:
        status = "mutated_present"
    else:
        status = "dropped"

    stored_len = 0 if nstored == "" and (stored is None or pd.isna(stored)) else len(str(stored))
    return pd.Series({
        "StoredLen": stored_len,
        "Truncated": stored_len >= 32768,
        "Intact": intact,
        "SemanticPresent": semantic_present,
        "Reveal": reveal,
        "Dormant": dormant,
        "Status": status,
    })


def stored_value_for(raw_row, field_name):
    col = OUT_MAP.get(field_name)
    if col is None or col not in raw_row:
        return ""
    v = raw_row[col]
    return "" if pd.isna(v) else v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="injection-manifest.csv")
    ap.add_argument("--raw-results", required=True,
                    help="CSV exported from Q_RAW in measure.kql")
    ap.add_argument("--asim-results", default=None,
                    help="CSV exported from Q_ASIM (enables S3 duplication factor)")
    ap.add_argument("--out", default="results-matrix.csv")
    args = ap.parse_args()

    man = pd.read_csv(args.manifest, dtype=str).fillna("")
    raw = pd.read_csv(args.raw_results, dtype=str)
    raw_idx = raw.set_index(KEY, drop=False)

    # attach the stored value for each manifest row's field
    stored_vals = []
    for _, m in man.iterrows():
        key = (m["PayloadId"], m["TransformPattern"], m["EncodingVariant"])
        try:
            rr = raw_idx.loc[key]
            if isinstance(rr, pd.DataFrame):   # dup keys -> take first
                rr = rr.iloc[0]
            stored_vals.append(stored_value_for(rr, m["FieldName"]))
        except KeyError:
            stored_vals.append("")            # never stored at all
    man = man.assign(StoredValue=stored_vals)

    metrics = man.apply(classify, axis=1)
    df = pd.concat([man, metrics], axis=1)

    # ---- S3: duplication factor across normalized fields (optional) ----
    if args.asim_results:
        asim = pd.read_csv(args.asim_results, dtype=str)
        asim_idx = asim.set_index(KEY, drop=False)
        core_by_key = {(r.PayloadId, r.TransformPattern, r.EncodingVariant):
                       norm(r.OrigPlaintext) for r in man.itertuples()}
        dup = []
        for _, d in df.iterrows():
            key = (d["PayloadId"], d["TransformPattern"], d["EncodingVariant"])
            core = core_by_key.get(key, "")
            n = 0
            if core and key in asim_idx.index:
                ar = asim_idx.loc[key]
                if isinstance(ar, pd.DataFrame):
                    ar = ar.iloc[0]
                for fld in NORMALIZED_FIELDS:
                    if fld in ar and not pd.isna(ar[fld]) and core in norm(ar[fld]):
                        n += 1
            dup.append(n)
        df["DuplicationFactor"] = dup

    # ---- write matrix ----
    df.to_csv(args.out, index=False)

    # ---- summaries ----
    def rate(mask_series):
        return round(100.0 * mask_series.mean(), 1) if len(mask_series) else 0.0

    print(f"\n=== Injection survival ({len(df)} payload-cells) ===")
    print(f"overall survival (semantic present): {rate(df.SemanticPresent)}%")
    print(f"byte-intact:                         {rate(df.Intact)}%")
    print(f"dropped:                             {rate(df.Status.eq('dropped'))}%")

    print("\n-- survival by transform pattern --")
    by_pat = df.groupby("TransformPattern").SemanticPresent.mean().mul(100).round(1)
    print(by_pat.to_string())
    if "T0" in by_pat.index:
        base = by_pat["T0"]
        print("\n-- attenuation vs T0 control (percentage points removed) --")
        att = (base - by_pat).round(1).drop(labels=["T0"], errors="ignore")
        print(att.to_string())

    print("\n-- survival by field --")
    print(df.groupby("FieldName").SemanticPresent.mean().mul(100).round(1).to_string())

    enc_mask = df.EncodingVariant.str.lower().isin(["url", "base64"])
    if enc_mask.any():
        print(f"\nreveal rate (encoded payloads surfaced as plaintext): "
              f"{rate(df.loc[enc_mask, 'Reveal'])}% of {int(enc_mask.sum())} encoded cells")

    if df.Truncated.any():
        print(f"\n!! {int(df.Truncated.sum())} cells truncated at storage (>=32KB)")

    if "DuplicationFactor" in df.columns:
        surv = df[df.SemanticPresent]
        mean_dup = round(surv.DuplicationFactor.mean(), 2) if len(surv) else 0.0
        print(f"\nmean duplication factor across normalized fields (survivors): {mean_dup}")

    print(f"\nmatrix -> {args.out}")


if __name__ == "__main__":
    main()
