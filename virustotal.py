import requests
import time

VT_POST_URL = "https://www.virustotal.com/api/v3/urls"
VT_ANALYSES_URL = "https://www.virustotal.com/api/v3/analyses/{}"

def check_malicious_url(url, apikey, poll_interval=3, timeout=60):
    """Submit a URL to VirusTotal and poll for analysis results.

    Returns a dict with keys:
      - status: 'completed' | 'timeout' | 'error'
      - stats: (when completed) the stats object from VT (malicious/suspicious/harmless/undetected)
      - raw: full analysis JSON when available
      - error: error message when status == 'error'

    Note: Caller must keep the API key secret. This function will not print it.
    """
    headers = {"x-apikey": apikey}
    try:
        # Submit URL for analysis
        r = requests.post(VT_POST_URL, headers=headers, data={"url": url}, timeout=15)
        r.raise_for_status()
        data = r.json()
        analysis_id = data.get("data", {}).get("id")
        if not analysis_id:
            return {"status": "error", "error": "no analysis id returned", "raw": data}

        # Poll for completion
        elapsed = 0
        while elapsed < timeout:
            ra = requests.get(VT_ANALYSES_URL.format(analysis_id), headers=headers, timeout=15)
            ra.raise_for_status()
            rd = ra.json()
            attrs = rd.get("data", {}).get("attributes", {})
            status = attrs.get("status")
            if status == "completed":
                stats = attrs.get("stats", {})
                return {"status": "completed", "stats": stats, "raw": rd}
            time.sleep(poll_interval)
            elapsed += poll_interval

        return {"status": "timeout", "error": f"timed out after {timeout}s"}

    except requests.exceptions.RequestException as e:
        return {"status": "error", "error": str(e)}
    except Exception as e:
        return {"status": "error", "error": str(e)}
