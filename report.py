import json
import os

def ensure_output_dir():
    if not os.path.exists("output"):
        os.makedirs("output")

def save_json_report(report, identifier):
    ensure_output_dir()
    filename = f"output/{identifier}_report.json"
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    return filename

def generate_summary(report):
    print("\n=== OSINT Summary ===")
    if report.get("profiles"):
        for k, v in report["profiles"].items():
            exists = v.get('exists')
            status = 'Found' if exists else 'Not found'
            print(f"{k}: {status}")
    if report.get("gravatar"):
        print(f"Gravatar exists: {report['gravatar'].get('exists')}")
    if report.get("crtsh"):
        crt = report['crtsh']
        if crt.get('ok'):
            print(f"crt.sh records: {len(crt.get('data',[]))}")
        else:
            print("crt.sh: no results or error")
    print("====================\n")
