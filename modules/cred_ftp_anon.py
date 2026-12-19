# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/cred_ftp_anon.py — NEW FILE. Check anonymous FTP + writable dirs.
import ftplib
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "cred_ftp_anon",
    "category": "creds",
    "description": "Anonymous FTP check — lists files + writable check",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {"RHOST": None, "RPORT": "21", "TIMEOUT": "10"}
REQUIRED = ["RHOST"]


def run(options, findings=None):
    host = options["RHOST"].strip()
    port = int(options.get("RPORT", "21"))
    timeout = int(options.get("TIMEOUT", "10"))

    module("ANONYMOUS FTP CHECK")
    info(f"Target: {host}:{port}")

    try:
        ftp = ftplib.FTP()
        ftp.connect(host, port, timeout=timeout)
        ftp.login("anonymous", "anonymous@")
    except Exception as e:
        info(f"anonymous denied: {e}")
        return

    found("anonymous login OK")
    if findings:
        findings.add_cred("anonymous", "anonymous@", host, service="ftp")
        findings.add_vuln({
            "type": "ftp_anonymous",
            "url": f"ftp://{host}:{port}",
            "detail": "anonymous FTP login allowed",
        }, severity="MEDIUM")

    divider()
    info("listing /")
    try:
        files = []
        ftp.retrlines("LIST", files.append)
        for line in files[:30]:
            print(f"  {C.CYAN}{line}{C.RESET}")
        if len(files) > 30:
            info(f"... and {len(files) - 30} more")
    except Exception as e:
        warn(f"LIST failed: {e}")

    divider()
    info("write test — uploading marker file")
    try:
        import io
        ftp.storbinary("STOR wanda_test.txt", io.BytesIO(b"wanda test\n"))
        found("WRITABLE — could upload files")
        if findings:
            findings.add_vuln({
                "type": "ftp_writable",
                "url": f"ftp://{host}:{port}",
                "detail": "anonymous FTP is writable",
            }, severity="HIGH")
        try:
            ftp.delete("wanda_test.txt")
        except Exception:
            pass
    except Exception as e:
        info(f"not writable: {e}")

    try:
        ftp.quit()
    except Exception:
        pass
    divider()
    success("anonymous FTP check done")
