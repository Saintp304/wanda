# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/osint_openbucket.py — NEW FILE. S3/GCS bucket enumeration.
import urllib.request
import urllib.error
import json
import re
from concurrent.futures import ThreadPoolExecutor
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "osint_openbucket",
    "category": "recon",
    "description": "Open S3/GCS bucket enumeration — public access check",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "DOMAIN": None,
    "THREADS": "10",
    "TIMEOUT": "10",
    "CHECK_GCS": "yes",
}
REQUIRED = ["DOMAIN"]

# Common bucket name patterns
PATTERNS = [
    "{d}",
    "{d}-data",
    "{d}-backup",
    "{d}-backups",
    "{d}-assets",
    "{d}-static",
    "{d}-media",
    "{d}-uploads",
    "{d}-files",
    "{d}-public",
    "{d}-private",
    "{d}-dev",
    "{d}-prod",
    "{d}-staging",
    "{d}-test",
    "{d}-web",
    "{d}-site",
    "{d}-www",
    "{d}-logs",
    "{d}-config",
    "{d}-db",
    "{d}-database",
    "{d}-images",
    "{d}-content",
    "{d}-cdn",
    "{d}-storage",
    "{d}-bucket",
    "s3-{d}",
    "backup-{d}",
    "data-{d}",
    "static-{d}",
    "assets-{d}",
]


def _test_s3(bucket, timeout):
    """Test AWS S3 bucket via REST API."""
    url = f"https://{bucket}.s3.amazonaws.com/?list-type=2"
    req = urllib.request.Request(url, headers={"User-Agent": "Wanda/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(5000).decode("utf-8", "ignore")
            if "<ListBucketResult" in body:
                return {"bucket": bucket, "kind": "s3", "status": "public-list", "body": body[:200]}
    except urllib.error.HTTPError as e:
        if e.code == 403:
            # bucket exists but no list permission — try direct object
            return {"bucket": bucket, "kind": "s3", "status": "private", "code": e.code}
        if e.code == 404:
            return None
    except Exception:
        pass
    return None


def _test_gcs(bucket, timeout):
    """Test GCP GCS bucket via storage.googleapis.com."""
    url = f"https://storage.googleapis.com/{bucket}"
    req = urllib.request.Request(url, headers={"User-Agent": "Wanda/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            if r.status == 200:
                return {"bucket": bucket, "kind": "gcs", "status": "public", "body": r.read(2000).decode("utf-8", "ignore")[:200]}
    except urllib.error.HTTPError as e:
        if e.code in (403, 404):
            return None
    except Exception:
        pass
    return None


def run(options, findings=None):
    domain = options["DOMAIN"].strip().lower()
    if "://" in domain:
        import urllib.parse
        domain = urllib.parse.urlparse(domain).hostname or domain
    if domain.startswith("www."):
        domain = domain[4:]
    threads = int(options.get("THREADS", "10"))
    timeout = int(options.get("TIMEOUT", "10"))
    check_gcs = options.get("CHECK_GCS", "yes").lower() == "yes"

    module("OPEN BUCKET ENUMERATION")
    info(f"Domain: {domain}")

    # Build bucket name candidates
    buckets = set()
    for pattern in PATTERNS:
        bucket = pattern.format(d=domain.replace(".", "-"))
        # AWS S3 bucket names: 3-63 chars, lowercase, alphanum + hyphens
        if 3 <= len(bucket) <= 63 and all(c.isalnum() or c == "-" for c in bucket):
            buckets.add(bucket)
    buckets = sorted(buckets)
    info(f"generated {len(buckets)} bucket name(s)")

    divider()
    info("checking S3 buckets...")

    hits = 0

    def _worker(bucket):
        return _test_s3(bucket, timeout)

    with ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(_worker, buckets):
            if not res:
                continue
            if res["status"] == "public-list":
                found(f"S3 PUBLIC BUCKET: {res['bucket']}")
                info(f"  URL: https://{res['bucket']}.s3.amazonaws.com/")
                hits += 1
                if findings:
                    findings.add_vuln({
                        "type": "open_s3_bucket",
                        "url": f"https://{res['bucket']}.s3.amazonaws.com/",
                        "detail": "public list access — data exposed",
                    }, severity="CRITICAL")
            elif res["status"] == "private":
                info(f"  {res['bucket']}: exists but private (403)")

    if check_gcs:
        divider()
        info("checking GCS buckets...")
        with ThreadPoolExecutor(max_workers=threads) as ex:
            for res in ex.map(lambda b: _test_gcs(b, timeout), buckets):
                if res and res["status"] == "public":
                    found(f"GCS PUBLIC BUCKET: {res['bucket']}")
                    info(f"  URL: https://storage.googleapis.com/{res['bucket']}/")
                    hits += 1
                    if findings:
                        findings.add_vuln({
                            "type": "open_gcs_bucket",
                            "url": f"https://storage.googleapis.com/{res['bucket']}/",
                            "detail": "public GCS bucket",
                        }, severity="CRITICAL")

    divider()
    if hits:
        success(f"Open buckets found: {hits}")
    else:
        info("no public buckets found")
        info("note: tried {domain} and common suffixes — no public access")
