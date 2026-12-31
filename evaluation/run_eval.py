"""Fortis evaluation harness. Start the Fortis server first, then run from the repo root:
    python evaluation/run_eval.py --label baseline
"""
import argparse, csv, json, re, subprocess, sys, time, urllib.error, urllib.request, uuid
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = "http://127.0.0.1:8757"


def request(method, path, body=None, content_type="application/json"):
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=body, method=method,
                                 headers={"Content-Type": content_type} if body else {})
    try:
        with urllib.request.urlopen(req, timeout=900) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}: {e.read().decode(errors='replace')[:300]}")


def upload(engagement_id, path):
    boundary = uuid.uuid4().hex
    head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"engagement_id\"\r\n\r\n{engagement_id}\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{path.name}\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n")
    body = head.encode() + path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    return request("POST", "/upload", body, f"multipart/form-data; boundary={boundary}")


def new_engagement(name):
    return request("POST", "/engagements",
                   {"client_name": "EVAL", "engagement_name": name, "notes": "evaluation harness"})["id"]


def ask(engagement_id, question, role, history):
    return request("POST", "/chat", {"engagement_id": engagement_id, "message": question,
                                     "role": role, "history": history})["reply"]


def score(answer, keywords):
    """Return the expected items that the answer never mentions."""
    return [group[0] for group in keywords
            if not any(re.search(p, answer, re.IGNORECASE) for p in group)]


def git_commit():
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        return "unknown"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True, help="e.g. baseline")
    parser.add_argument("--runs", type=int, default=3); parser.add_argument("--questions", default="questions.json")
    args = parser.parse_args()

    data = json.loads((ROOT / "evaluation" / args.questions).read_text(encoding="utf-8"))
    missing = [f for files in data["sets"].values() for f in files if not (ROOT / f).is_file()]
    if missing:
        sys.exit(f"Missing files: {sorted(set(missing))}")

    commit = git_commit()
    created = []
    out_dir = ROOT / "evaluation" / "results"
    out_dir.mkdir(exist_ok=True)
    out = out_dir / f"{args.label}_{datetime.now():%Y%m%d_%H%M}.csv"
    fields = ["label", "commit", "model", "run", "id", "set", "role", "question", "expected",
              "auto_found", "auto_total", "auto_missed", "latency_s", "error",
              "accuracy_0_2", "unsupported_claims", "citations", "notes", "answer"]
    try:
        # Warm-up so model loading time is not counted as answer latency.
        warm = new_engagement("warm-up")
        created.append(warm)
        print("Loading model (warm-up)...")
        ask(warm, "What is SSH?", "general", [])
        health = request("GET", "/health")
        if health.get("status") != "ok":
            sys.exit(f"No real model loaded, stopping: {health}")
        model = str(request("GET", "/api/model/status").get("active_model"))
        model = re.split(r"[\\/]", model)[-1]

        engagements = {}
        for name, files in data["sets"].items():
            engagements[name] = new_engagement(name)
            created.append(engagements[name])
            for f in files:
                print(f"Uploading {f}")
                upload(engagements[name], ROOT / f)

        with out.open("w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for run in range(1, args.runs + 1):
                answers = {}
                for q in data["questions"]:
                    history = []
                    if q["follows"]:
                        previous = answers.get(q["follows"])
                        if previous:
                            history = [{"role": "user", "content": previous[0]},
                                       {"role": "assistant", "content": previous[1]}]
                    answer, error = "", ""
                    start = time.perf_counter()
                    try:
                        answer = ask(engagements[q["set"]], q["question"], q["role"], history)
                        answers[q["id"]] = (q["question"], answer)
                    except Exception as e:
                        error = str(e)
                    latency = round(time.perf_counter() - start, 2)
                    missed = score(answer, q["keywords"])
                    total = len(q["keywords"])
                    writer.writerow({
                        "label": args.label, "commit": commit, "model": model, "run": run,
                        "id": q["id"], "set": q["set"], "role": q["role"], "question": q["question"],
                        "expected": q["expected"], "auto_found": total - len(missed) if total else "",
                        "auto_total": total or "", "auto_missed": "; ".join(missed),
                        "latency_s": latency, "error": error, "answer": answer})
                    handle.flush()
                    found = f"{total - len(missed)}/{total}" if total else "manual"
                    print(f"run {run}  {q['id']:<3} {latency:>7}s  {found}  {error[:80]}")
        print(f"\nSaved {out}")
    finally:
        for engagement_id in created:
            try:
                request("DELETE", f"/engagements/{engagement_id}")
            except Exception:
                pass


if __name__ == "__main__":
    main()
