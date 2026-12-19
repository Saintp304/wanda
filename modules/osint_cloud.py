# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_cloud.py — NEW FILE. Cloud provider detection.
import urllib.request
import urllib.error
import json
import socket
import re
from core.colors import C, module, info, found, warn, err, success, divider
from core.http import get_client

MODULE_INFO = {
    "name": "osint_cloud",
    "category": "recon",
    "description": "Cloud provider detect — AWS/GCP/Azure from IP + headers + hostname",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"RHOST": None}
REQUIRED = ["RHOST"]

# Cloud providers + their IP ranges CIDRs (subset, not full)
# For complete lookup use: https://ip-ranges.amazonaws.com/ip-ranges.json
CLOUD_HOSTNAMES = {
    "amazonaws": "AWS",
    "aws": "AWS",
    "compute.amazonaws": "AWS",
    "cloudfront": "AWS CloudFront",
    "elasticbeanstalk": "AWS ElasticBeanstalk",
    "googleusercontent": "GCP",
    "googleapis": "Google",
    "appspot": "GCP App Engine",
    "azurewebsites": "Azure",
    "cloudapp.net": "Azure",
    "azureedge": "Azure CDN",
    "digitalocean": "DigitalOcean",
    "linode": "Linode",
    "vultr": "Vultr",
    "hetzner": "Hetzner",
    "ovh": "OVH",
    "scaleway": "Scaleway",
    "heroku": "Heroku",
    "herokuapp": "Heroku",
    "netlify": "Netlify",
    "vercel": "Vercel",
    "now.sh": "Vercel (legacy)",
    "pages.dev": "Cloudflare Pages",
    "cloudflare": "Cloudflare",
    "fly.dev": "Fly.io",
    "render.com": "Render",
    "railway.app": "Railway",
}


def _ipinfo_org(ip):
    """Get org/ASN info via ipinfo."""
    try:
        req = urllib.request.Request(f"https://ipinfo.io/{ip}/json",
                                      headers={"User-Agent": "Wanda/0.2"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode("utf-8", "ignore"))
            return data
    except Exception:
        return None


def run(options, findings=None):
    host = options["RHOST"].strip()
    if not host.startswith("http"):
        target_url = "http://" + host
    else:
        target_url = host
    client = get_client(findings.workspace if findings else "default")
    module("CLOUD PROVIDER DETECTION")
    info(f"Target: {host}")

    provider = None
    evidence = []

    # 1. hostname check
    import urllib.parse
    hostname = urllib.parse.urlparse(target_url).hostname or host
    for pattern, name in CLOUD_HOSTNAMES.items():
        if pattern in hostname.lower():
            provider = name
            evidence.append(f"hostname contains '{pattern}'")
            break

    # 2. IP ASN check
    try:
        ip = socket.gethostbyname(hostname)
        info(f"IP: {ip}")
        ipinfo = _ipinfo_org(ip)
        if ipinfo:
            org = ipinfo.get("org", "").lower()
            for word, name in [("amazon", "AWS"), ("google cloud", "GCP"),
                               ("microsoft", "Azure"), ("azure", "Azure"),
                               ("digitalocean", "DigitalOcean"),
                               ("linode", "Linode"), ("vultr", "Vultr"),
                               ("ovh", "OVH"), ("hetzner", "Hetzner"),
                               ("cloudflare", "Cloudflare")]:
                if word in org:
                    if not provider:
                        provider = name
                    evidence.append(f"ASN org: {ipinfo.get('org', '?')}")
                    break
            info(f"ASN org: {ipinfo.get('org', '?')}")
            info(f"country: {ipinfo.get('country', '?')}")
    except Exception as e:
        warn(f"cannot resolve IP: {e}")

    # 3. HTTP headers check
    divider()
    r = client.get(target_url, timeout=10)
    if r.ok:
        headers = {k.lower(): v for k, v in r.headers.items()}
        info(f"HTTP {r.status}")

        cloud_headers = {
            "x-amz-cf-id": "AWS CloudFront",
            "x-amz-request-id": "AWS S3",
            "x-amz-id-2": "AWS",
            "x-goog-generation": "GCS",
            "x-goog-meta-": "GCS",
            "x-ms-request-id": "Azure",
            "x-azure-": "Azure",
            "cf-ray": "Cloudflare",
            "cf-cache-status": "Cloudflare",
            "x-azure-ref": "Azure Front Door",
        }
        for h, name in cloud_headers.items():
            if h in headers or any(k.startswith(h) for k in headers):
                if not provider:
                    provider = name
                evidence.append(f"header: {h}")
                info(f"  {h}: {headers.get(h, headers.get(h[:10] + '...', '?'))[:60]}")

    divider()
    if provider:
        found(f"Cloud provider: {C.BOLD}{provider}{C.RESET}")
        info(f"evidence: {' | '.join(evidence)}")
        if findings:
            findings.add_vuln({
                "type": "cloud_provider",
                "url": target_url,
                "detail": f"{provider} — {' | '.join(evidence)}",
            }, severity="INFO")
    else:
        info("no cloud provider signature detected")
        info("note: could be self-hosted, unknown provider, or hidden behind CDN")

    divider()
    success("cloud detection complete")
