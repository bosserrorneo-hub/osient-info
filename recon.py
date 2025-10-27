import socket
import subprocess
import shlex
import shutil
import dns.resolver

# Optional python-whois package; if available we'll use it, otherwise fall back to system whois
try:
    import whois as whois_module
    _HAS_WHOIS_MODULE = True
except Exception:
    whois_module = None
    _HAS_WHOIS_MODULE = False


def resolve_domain(domain):
    """Resolve basic network info for a domain: IP and some DNS records."""
    info = {}
    try:
        ip = socket.gethostbyname(domain)
        info['ip'] = ip
    except Exception as e:
        info['ip_error'] = str(e)

    records = {}
    for rtype in ('A', 'MX', 'NS'):
        try:
            answers = dns.resolver.resolve(domain, rtype, raise_on_no_answer=False)
            items = []
            if answers is not None:
                for r in answers:
                    if rtype == 'MX':
                        # MX records have exchange attribute
                        try:
                            items.append(str(r.exchange).rstrip('.'))
                        except Exception:
                            items.append(str(r).rstrip('.'))
                    else:
                        items.append(str(r).rstrip('.'))
            records[rtype] = items
        except Exception:
            records[rtype] = []

    info['dns'] = records
    return info


def whois_lookup(domain):
    """Lookup WHOIS data for a domain using python-whois if available, otherwise fallback to system whois."""
    # Try python whois module first
    if _HAS_WHOIS_MODULE and whois_module is not None:
        try:
            w = whois_module.whois(domain)
            return {
                'domain_name': w.domain_name,
                'registrar': getattr(w, 'registrar', None),
                'creation_date': getattr(w, 'creation_date', None),
                'expiration_date': getattr(w, 'expiration_date', None),
                'name_servers': getattr(w, 'name_servers', None),
                'emails': getattr(w, 'emails', None),
                'status': getattr(w, 'status', None),
                'org': getattr(w, 'org', None),
            }
        except Exception as e:
            return {'error': f'whois module error: {e}'}

    # Fallback to system whois command
    if shutil.which('whois') is None:
        return {'error': 'whois module not installed and system whois command not found'}

    try:
        cmd = f"whois {shlex.quote(domain)}"
        proc = subprocess.run(shlex.split(cmd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15)
        output = proc.stdout or proc.stderr
        if not output:
            return {'error': 'no whois output'}

        data = {}
        for line in output.splitlines():
            line = line.strip()
            if not line or ':' not in line:
                continue
            key, val = [part.strip() for part in line.split(':', 1)]
            lk = key.lower()
            if 'domain name' in lk and 'domain_name' not in data:
                data['domain_name'] = val
            elif 'registrar' in lk and 'registrar' not in data:
                data['registrar'] = val
            elif 'creation date' in lk and 'creation_date' not in data:
                data['creation_date'] = val
            elif ('expiry' in lk or 'expiration' in lk or 'expires' in lk) and 'expiration_date' not in data:
                data['expiration_date'] = val
            elif 'name server' in lk:
                data.setdefault('name_servers', []).append(val)
            elif 'email' in lk and 'abuse' not in lk:
                data.setdefault('emails', []).append(val)
            elif 'org' in lk or 'organisation' in lk or 'organization' in lk:
                data.setdefault('org', []).append(val)
            elif 'status' in lk:
                data.setdefault('status', []).append(val)

        return data if data else {'raw': output}
    except Exception as e:
        return {'error': str(e)}


def gather_person(name=None, username=None, email=None):
    """Gather recon info related to the person: domain from email, DNS, whois."""
    res = {}
    if email:
        try:
            domain = email.split('@', 1)[1]
            res['email_domain'] = domain
            res['domain_resolution'] = resolve_domain(domain)
            res['domain_whois'] = whois_lookup(domain)
        except Exception as e:
            res.setdefault('errors', []).append(str(e))

    # Additional lightweight recon could be added here (e.g., searching common subdomains)
    return res

