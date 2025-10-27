import argparse
import os
import sys
from dotenv import load_dotenv

# Ensure project root is importable when running from scripts/
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from osint import virustotal

load_dotenv()

def main():
    parser = argparse.ArgumentParser(description="VirusTotal URL check runner")
    parser.add_argument("--apikey", required=False, help="VirusTotal API key (optional, falls back to VT_API_KEY env)")
    parser.add_argument("--url", required=True, help="URL to check")
    parser.add_argument("--timeout", type=int, default=60, help="Polling timeout in seconds")
    parser.add_argument("--yes", "-y", action="store_true", help="Auto-confirm consent (non-interactive)")
    args = parser.parse_args()

    apikey = args.apikey or os.environ.get('VT_API_KEY')
    if not apikey:
        print("VirusTotal API key not provided. Set VT_API_KEY in environment or pass --apikey.")
        return

    if not args.yes:
        consent = input("Proceed? (y/n): ").strip().lower()
        if consent not in ('y', 'yes'):
            print("Consent not provided. Exiting.")
            return

    url = args.url
    print(f"[*] Submitting URL for analysis: {url}")
    result = virustotal.check_malicious_url(url, apikey, timeout=args.timeout)

    if result.get("status") == "completed":
        stats = result.get("stats", {})
        positives = stats.get("malicious", 0) + stats.get("suspicious", 0)
        print(f"Malicious status for {url}: positives={positives}, stats={stats}")
    else:
        print(f"Malicious status for {url}: {result.get('status')}, info={result.get('error')}")


if __name__ == '__main__':
    main()
