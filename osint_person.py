import argparse
import os
import sys

# Ensure project root is on sys.path so `from osint import ...` works when
# running this script from the scripts/ directory (e.g. `python scripts/osint_person.py`).
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from osint import social_check, email_check, report, recon

def main():
    parser = argparse.ArgumentParser(description="OSINT Person Tool")
    parser.add_argument("--name", help="Full Name", default=None)
    parser.add_argument("--username", help="Likely username", default=None)
    parser.add_argument("--email", help="Email", default=None)
    parser.add_argument("--yes", "-y", action="store_true", help="Auto-confirm consent (non-interactive)")
    args = parser.parse_args()

    print("⚠️ You must use this tool only for lawful and ethical purposes.")
    if not args.yes:
        consent = input("Proceed? (y/n): ").strip().lower()
        if consent not in ('y', 'yes'):
            print("Consent not provided. Exiting.")
            return

    identifier = args.username or (args.email.split('@')[0] if args.email else (args.name.replace(' ','_') if args.name else 'person'))
    result = {"query": {"name": args.name, "username": args.username, "email": args.email}}

    try:
        # Social profiles
        if args.username:
            print("[*] Checking social profiles...")
            result["profiles"] = social_check.check_username(args.username)

        # Email checks
        if args.email:
            print("[*] Checking Gravatar...")
            result["gravatar"] = email_check.gravatar_check(args.email)
            print("[*] Checking crt.sh...")
            result["crtsh"] = email_check.crtsh_check(args.email)

        # Recon (domain/whois etc.)
        print("[*] Running recon...")
        result['recon'] = recon.gather_person(args.name, args.username, args.email)

    except KeyboardInterrupt:
        print("\n[!] Interrupted by user. Saving partial results...")
    except Exception as e:
        # Catch any unexpected exception, attach to report and continue to save
        print(f"[!] Unexpected error during checks: {e}")
        result.setdefault("errors", []).append(str(e))

    # Save report (even if partial)
    out_file = report.save_json_report(result, identifier)
    print(f"[+] Report saved to {out_file}")

    # Print summary
    report.generate_summary(result)

if __name__=="__main__":
    main()
