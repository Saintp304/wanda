# Wanda - personal hacking console

146 modules. Termux-native. Zero pip hell.

Full-pipeline: recon → web vulns → API → OSINT → infra → creds → exploit → post-exploit → report.

## Install

Termux:
pkg install -y git && git clone https://github.com/Saintp304/wanda.git && cd wanda && bash install.sh

Linux/macOS:
git clone https://github.com/Saintp304/wanda.git && cd wanda && bash install.sh

## Run

python3 wanda.py

Inside:
  wanda> guide
  wanda> menu
  wanda> workspace target1
  wanda> scope add target.com
  wanda> menu
  wanda> report all

## What it does

- Recon (26) - portscan, headers, DNS, subdomains, tech, ASN, cloud, SSL, WHOIS, certs, Shodan
- Web vulns (62) - SQLi/XSS/LFI/SSRF/XXE/CORS/CRLF/JWT/GraphQL/SSTI/cmd/NoSQL/LDAP/IDOR/upload/WAF
- API (10) - REST fuzz, OAuth, JWT, Swagger, Postman, GraphQL, gRPC, rate limit
- Creds (17) - SSH/MySQL/FTP/PG/Mongo/Redis/SMB/LDAP/RDP/HTTP, hash cracking, password spray
- Exploit (9+) - Log4Shell, Spring4Shell, ProxyLogon, Confluence, Citrix, WebDAV, Shellshock, CVE gen
- Post (8) - SSH enum, privesc, persistence, SOCKS pivot, C2 agent, webshell manager
- OSINT (15) - Shodan, favicon, GitHub dork, wayback, username, email, S3 buckets, reverse IP
- Infra (10) - Docker, K8s, Jenkins, GitLab, Grafana, Jira, ELK, RabbitMQ, Kafka, phpMyAdmin
- Net (5) - SYN/UDP/OS/banner/HTTP2
- Tooling (10+) - wordlists, shell gen, encoders, WAF bypass, agent builder

## Chains

wanda> run_chain recon target.com
wanda> run_chain web target.com
wanda> run_chain vuln target.com
wanda> run_chain api target.com
wanda> run_chain full target.com
wanda> run_chain cred target.com

## Reports

wanda> report md
wanda> report html
wanda> report json
wanda> report all

## Status

Modules: 146
Categories: 12
Python: 3.9+
Platforms: Termux, Linux, macOS
Root required: No

## Legal

Use only on targets you own or have explicit authorization to test.

## License

MIT
