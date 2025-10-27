import os
import sys
import json
from flask import Flask, render_template, request, redirect, url_for, send_from_directory, flash

# Ensure project root is importable
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from dotenv import load_dotenv
load_dotenv()

from osint import social_check, email_check, report, virustotal, recon

app = Flask(__name__)
app.secret_key = os.environ.get('OSINT_SECRET', 'dev-secret')

@app.route('/')
def index():
    return render_template('index.html')

def run_checks(name, username, email, vt_api, vt_url):
    result = {"query": {"name": name, "username": username, "email": email}}
    # run available checks synchronously
    if username:
        result['profiles'] = social_check.check_username(username)
    if email:
        result['gravatar'] = email_check.gravatar_check(email)
        result['crtsh'] = email_check.crtsh_check(email)
    # Recon
    result['recon'] = recon.gather_person(name, username, email)
    if vt_api and vt_url:
        result['virustotal'] = virustotal.check_malicious_url(vt_url, vt_api)
    return result

@app.route('/run', methods=['POST'])
def run():
    name = request.form.get('name') or None
    username = request.form.get('username') or None
    email = request.form.get('email') or None
    vt_api = request.form.get('vt_api') or os.environ.get('VT_API_KEY')
    vt_url = request.form.get('vt_url') or None

    if not any([username, email, name, (vt_api and vt_url)]):
        flash('Provide at least a username, email, name or VirusTotal API+URL', 'warning')
        return redirect(url_for('index'))

    report_obj = run_checks(name, username, email, vt_api, vt_url)

    # save report and provide download link
    identifier = username or (email.split('@')[0] if email else (name.replace(' ','_') if name else 'person'))
    out_file = report.save_json_report(report_obj, identifier)
    filename = os.path.basename(out_file)

    return render_template('result.html', result=report_obj, filename=filename)

@app.route('/download/<path:filename>')
def download(filename):
    outdir = os.path.abspath('output')
    return send_from_directory(outdir, filename, as_attachment=True)

@app.route('/api/scan', methods=['POST'])
def api_scan():
    data = request.get_json(force=True)
    name = data.get('name')
    username = data.get('username')
    email = data.get('email')
    vt_api = data.get('vt_api')
    vt_url = data.get('vt_url')
    result = run_checks(name, username, email, vt_api, vt_url)
    return (json.dumps(result), 200, {'Content-Type': 'application/json'})

if __name__ == '__main__':
    # Run in debug for development convenience
    app.run(host='127.0.0.1', port=5000, debug=True)
