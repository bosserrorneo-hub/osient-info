import requests
from bs4 import BeautifulSoup

HEADERS = {"User-Agent": "HackDefender-OSINT/1.0 (+https://github.com/NeoHacker)"}

PLATFORM_URLS = {
    "github": "https://github.com/{u}",
    "twitter": "https://twitter.com/{u}",
    "instagram": "https://www.instagram.com/{u}",
    "facebook": "https://www.facebook.com/{u}",
    "linkedin": "https://www.linkedin.com/in/{u}",
    "reddit": "https://www.reddit.com/user/{u}",
    "medium": "https://medium.com/@{u}"
}

def check_username(username):
    results = {}
    for platform, url in PLATFORM_URLS.items():
        full_url = url.format(u=username)
        try:
            r = requests.head(full_url, headers=HEADERS, timeout=8, allow_redirects=True)
            if r.status_code in [200, 301, 302]:
                results[platform] = {"exists": True, "url": full_url}
            else:
                results[platform] = {"exists": False, "url": full_url, "status_code": r.status_code}
        except Exception as e:
            results[platform] = {"exists": False, "error": str(e), "url": full_url}
    return results
