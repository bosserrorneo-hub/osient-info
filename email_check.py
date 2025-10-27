import requests
import hashlib
from urllib.parse import quote_plus

HEADERS = {"User-Agent": "HackDefender-OSINT/1.0"}

def gravatar_check(email):
    h = hashlib.md5(email.strip().lower().encode('utf-8')).hexdigest()
    url = f"https://www.gravatar.com/{h}.json"
    try:
        r = requests.get(url, headers=HEADERS, timeout=8)
        if r.status_code == 200:
            return {"exists": True, "profile_url": f"https://www.gravatar.com/avatar/{h}"}
        else:
            return {"exists": False, "status_code": r.status_code}
    except Exception as e:
        return {"exists": False, "error": str(e)}

def crtsh_check(email_or_domain):
    try:
        q = quote_plus(email_or_domain)
        url = f"https://crt.sh/?q={q}&output=json"
        r = requests.get(url, headers=HEADERS, timeout=8)
        if r.status_code == 200:
            try:
                return {"ok": True, "data": r.json()}
            except:
                return {"ok": False, "raw": r.text[:2000]}
        return {"ok": False, "status_code": r.status_code}
    except Exception as e:
        return {"ok": False, "error": str(e)}
