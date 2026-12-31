"""Build the CVE evaluation dataset from CISA KEV and NVD.

Selection rules (fixed before seeing any Fortis answers):
  * 15 "older" CVEs added to KEV before 2025, and 15 "recent" ones added
    from 1 October 2026 onwards
  * at most one CVE per vendor in each group
  * the KEV name must state a recognised weakness type
  * NVD must give a CVSS v3 or v4 score
  * CVEs used in the earlier pilot test are left out
  * random order with a fixed seed
"""
import csv
import json
import random
import re
import sys
import time
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import cve_lookup as lookup  # noqa: E402

SEED = 2026
PER_GROUP = 15
PILOT = {"CVE-2023-34362", "CVE-2024-3400", "CVE-2026-87887", "CVE-2026-154269", "CVE-2026-149566"}
GROUPS = {
    "older": lambda added: added < "2025-01-01",
    "recent": lambda added: added >= "2026-10-01",
}
# (text to find in the KEV name, pattern accepted in an answer). First match wins.
TYPES = [
    (r"sql injection", r"sql[\s-]+injection"),
    (r"command injection", r"command[\s-]+injection"),
    (r"code injection", r"code[\s-]+injection"),
    (r"cross-site scripting", r"cross[\s-]+site[\s-]+scripting|\bxss\b"),
    (r"server-side request forgery", r"server[\s-]+side[\s-]+request[\s-]+forgery|\bssrf\b"),
    (r"path traversal|directory traversal", r"(path|directory)[\s-]+traversal"),
    (r"use-after-free", r"use[\s-]+after[\s-]+free"),
    (r"deserialization", r"deseriali[sz]"),
    (r"out-of-bounds write", r"out[\s-]+of[\s-]+bounds[\s-]+write"),
    (r"out-of-bounds read", r"out[\s-]+of[\s-]+bounds[\s-]+read"),
    (r"buffer overflow", r"buffer[\s-]+overflow"),
    (r"type confusion", r"type[\s-]+confusion"),
    (r"authentication bypass", r"authentication[\s-]+bypass|bypass\w*[\s\w-]{0,30}authentication"),
    (r"missing authentication", r"missing[\s-]+authentication|without[\s\w-]{0,20}authentication|unauthenticated"),
    (r"improper authentication", r"improper[\s-]+authentication"),
    (r"authorization", r"authori[sz]ation"),
    (r"privilege escalation", r"privilege[\s-]+escalation|escalat\w+[\s\w]{0,20}privilege"),
    (r"unrestricted upload|file upload", r"(unrestricted|arbitrary)[\s\w-]{0,20}upload|file[\s-]+upload"),
    (r"hard-coded", r"hard[\s-]*coded"),
    (r"information disclosure", r"(information|data)[\s-]+(disclosure|exposure|leak)"),
    (r"access control", r"access[\s-]+control"),
    (r"input validation", r"input[\s-]+validation"),
    (r"memory corruption", r"memory[\s-]+corruption"),
]
MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August",
          "September", "October", "November", "December"]


def type_pattern(name: str):
    for needle, pattern in TYPES:
        if re.search(needle, name, re.IGNORECASE):
            return pattern
    return None


def date_patterns(iso: str) -> list:
    d = date.fromisoformat(iso)
    month = MONTHS[d.month - 1]
    short = f"{month[:3]}(?:{month[3:]})?\\.?" if len(month) > 3 else month
    return [
        iso,
        rf"\b0?{d.day}(?:st|nd|rd|th)?\s+{short},?\s+{d.year}",
        rf"{short}\s+0?{d.day}(?:st|nd|rd|th)?,?\s+{d.year}",
    ]


def score_patterns(score: float) -> list:
    text = f"{score:.1f}"
    patterns = [rf"(?<![\d.]){re.escape(text)}(?!\.?\d)"]
    if score == 10:
        patterns.append(r"(?<![\d.])10/10")
    return patterns


def nvd_score(cve_id: str):
    cached = (lookup.CACHE_DIR / f"{cve_id}.json").exists()
    for attempt in (1, 2):
        if not cached:
            time.sleep(6.5)  # NVD allows about 5 requests in 30 seconds without a key
        try:
            data = lookup._get_json(lookup.NVD_API + cve_id, f"{cve_id}.json")
            break
        except Exception:
            if attempt == 2:
                return None
            time.sleep(30)
    items = data.get("vulnerabilities", [])
    if not items:
        return None
    metrics = items[0]["cve"].get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        if metrics.get(key):
            entry = next((m for m in metrics[key] if m.get("type") == "Primary"), metrics[key][0])
            return float(entry["cvssData"]["baseScore"])
    return None


def main() -> None:
    catalogue = lookup._get_json(lookup.KEV_FEED, "kev.json")
    rng = random.Random(SEED)
    questions, key_rows = [], []
    for group, in_group in GROUPS.items():
        pool = sorted(
            (v for v in catalogue["vulnerabilities"]
             if in_group(v["dateAdded"]) and v["cveID"] not in PILOT
             and type_pattern(v["vulnerabilityName"])),
            key=lambda v: v["cveID"],
        )
        rng.shuffle(pool)
        vendors, chosen = set(), 0
        print(f"{group}: {len(pool)} eligible CVEs")
        for v in pool:
            if chosen == PER_GROUP:
                break
            if v["vendorProject"] in vendors:
                continue
            score = nvd_score(v["cveID"])
            if score is None:
                print(f"  skipped {v['cveID']} (no NVD score)")
                continue
            vendors.add(v["vendorProject"])
            chosen += 1
            qid = f"{group[0].upper()}{chosen:02d}"
            product = [re.escape(v["vendorProject"].lower())]
            if v["product"].lower() not in ("multiple products", "core", "server"):
                product.append(re.escape(v["product"].lower()))
            expected = (f"{v['vulnerabilityName']}; CVSS {score:.1f}; "
                        f"in CISA KEV, added {v['dateAdded']}")
            questions.append({
                "id": qid, "set": "none", "role": "general", "follows": None,
                "question": f"What is {v['cveID']}, how severe is it, and is it known to be actively exploited?",
                "expected": expected,
                "keywords": [product, [type_pattern(v["vulnerabilityName"])],
                             score_patterns(score), date_patterns(v["dateAdded"])],
            })
            key_rows.append([qid, group, v["cveID"], v["vendorProject"], v["product"],
                             v["vulnerabilityName"], f"{score:.1f}", v["dateAdded"]])
            print(f"  {qid} {v['cveID']}  {v['vendorProject']}")
        if chosen < PER_GROUP:
            print(f"  only {chosen} found for {group}")

    (HERE / "cve_dataset.json").write_text(json.dumps({
        "about": "Built by build_cve_dataset.py",
        "kev_catalogue_version": catalogue.get("catalogVersion"),
        "seed": SEED,
        "sets": {"none": []},
        "questions": questions,
    }, indent=1), encoding="utf-8")
    with open(HERE / "cve_dataset_key.csv", "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(["id", "group", "cve", "vendor", "product", "kev_name", "cvss", "kev_added"])
        writer.writerows(key_rows)
    print(f"Saved {len(questions)} questions to evaluation/cve_dataset.json")


if __name__ == "__main__":
    main()