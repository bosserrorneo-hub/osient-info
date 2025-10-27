# OSINT Person Tool

Collect public information about a person safely and ethically.

## Usage
```bash
# Activate virtualenv first
python -m venv venv
# Windows
ls
# macOS/Linux
source venv/bin/activate

pip install -r requirements.txt

# Run
python scripts/osint_person.py --name "John Doe" --username "johndoe" --email "john@example.com"

Notes:
- For non-interactive runs (CI or piping), use the `--yes` or `-y` flag to auto-confirm the usage consent and skip the interactive prompt.
- Output JSON reports are saved into the `output/` directory as `<identifier>_report.json`.
```


## Features
- Social profile discovery (GitHub, Twitter, Instagram, LinkedIn, Reddit, etc.)
- Gravatar check
- Certificate transparency (crt.sh) lookup
- JSON report output to `output/`
- Summary printed in terminal
