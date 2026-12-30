"""Fortis report validation suite. Start Fortis first, then run from the repo root:
    python evaluation/report_harness.py --label baseline
"""
import argparse, csv, html, io, json, re, time, urllib.request, zipfile
from datetime import datetime
from pathlib import Path
 
# Shared helpers from the chat harness
from run_eval import BASE, ROOT, ask, git_commit, new_engagement, request, score, upload
 
# --- Configuration ---
EVAL_DIR = ROOT / "evaluation"
TEST_DATA_FILE = EVAL_DIR / "test_scenarios.json"
ANSWER_KEY_FILE = EVAL_DIR / "validation_key.json"
 
 
def docx_text(data: bytes) -> str:
    """A DOCX is a zip file; pull the plain text out of its main XML part."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        xml = z.read("word/document.xml").decode("utf-8")
    xml = xml.replace("</w:p>", "\n")
    return html.unescape(re.sub(r"<[^>]+>", "", xml))
 
 
def run_test_case(scenario: dict, expected: dict) -> dict:
    """Upload the scenario files, generate a report and check it against the key."""
    print(f"\n--- Running Test Case: {scenario['name']}")
    result = {"id": scenario["id"], "name": scenario["name"], "passed": False,
              "risk_rating": "", "expected_rating": "/".join(expected["overall_risk_rating"]),
              "findings_reported": "", "expected_found": "", "missed": "",
              "latency_s": "", "report_file": "", "error": ""}
    engagement_id = None
    try:
        # 1. Prepare: a fresh engagement holding only this scenario's files
        engagement_id = new_engagement("report-" + scenario["id"])
        for name in scenario["files"]:
            upload(engagement_id, ROOT / name)
 
        # 2. Execute: ask for a report the same way a user would in chat
        start = time.perf_counter()
        reply = ask(engagement_id, "generate a docx report", "general", [])
        result["latency_s"] = round(time.perf_counter() - start, 2)
 
        # 3. Parse: summary from the reply, detail from the report itself
        link = re.search(r"/report/download/[^\s)\"'>]+", reply)
        if not link:
            raise RuntimeError("No download link in reply: " + reply[:200])
        rating = re.search(r"risk rating\W+(Critical|High|Medium|Low|Informational)", reply, re.I)
        count = re.search(r"Findings\W+(\d+)", reply, re.I)
        result["risk_rating"] = rating.group(1).title() if rating else ""
        result["findings_reported"] = count.group(1) if count else ""
        result["report_file"] = link.group(0).split("/")[-1]
        with urllib.request.urlopen(BASE + link.group(0), timeout=120) as resp:
            report = docx_text(resp.read())
 
        # 4. Validate
        missed = score(report, expected["findings"])
        total = len(expected["findings"])
        result["expected_found"] = f"{total - len(missed)}/{total}"
        result["missed"] = "; ".join(missed)
        rating_ok = result["risk_rating"] in expected["overall_risk_rating"]
        if not rating_ok:
            print(f"FAIL: risk rating. Expected {result['expected_rating']}, got {result['risk_rating'] or 'none'}")
        if missed:
            print(f"FAIL: report never mentions: {result['missed']}")
        result["passed"] = rating_ok and not missed
        print("✅ Test Passed" if result["passed"] else "❌ Test Failed")
    except Exception as e:
        result["error"] = str(e)
        print(f"🛑 Error: {e}")
    finally:
        if engagement_id:
            try:
                request("DELETE", f"/engagements/{engagement_id}")
            except Exception:
                pass
    return result
 
 
def run_validation_suite():
    """Load test data, run every case and save the results."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True, help="e.g. baseline")
    args = parser.parse_args()
 
    print("--- Starting Fortis Report Validation Suite ---")
    cases = json.loads(TEST_DATA_FILE.read_text(encoding="utf-8"))
    answer_key = json.loads(ANSWER_KEY_FILE.read_text(encoding="utf-8"))
    commit = git_commit()
    results = [{"label": args.label, "commit": commit, **run_test_case(c, answer_key[c["id"]])}
               for c in cases]
 
    out_dir = EVAL_DIR / "results"
    out_dir.mkdir(exist_ok=True)
    out = out_dir / f"report_{args.label}_{datetime.now():%Y%m%d_%H%M}.csv"
    with out.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(results[0]))
        writer.writeheader()
        writer.writerows(results)
    print(f"\n{sum(r['passed'] for r in results)}/{len(results)} passed. Saved {out}")
 
 
if __name__ == "__main__":
    run_validation_suite()
 