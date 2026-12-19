# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/util_subdomain_wordlist.py — NEW FILE. Subdomain wordlist for recon_subdomains.
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "util_subdomain_wordlist",
    "category": "util",
    "description": "Subdomain prefix wordlist — 200+ common prefixes",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "PATHS_ONLY": "no",
    "FILTER": "",
}

# 200+ subdomain prefixes
PREFIXES = [
    # common
    "www", "www2", "www3", "www-dev", "www-staging", "www-staging2",
    "www-prod", "www-new", "www-old", "www1", "www4", "www5",
    "mail", "mail1", "mail2", "mail3", "mail4", "smtp", "smtp1",
    "pop", "pop3", "imap", "imap4", "webmail", "email", "mailer",
    "ns", "ns1", "ns2", "ns3", "ns4", "ns5", "dns", "dns1", "dns2",
    "router", "gateway", "gw", "proxy", "proxies", "cache", "cdn",
    "cdn1", "cdn2", "static", "static1", "static2", "assets",
    "media", "images", "img", "img1", "img2", "video", "videos",
    "files", "file", "upload", "uploads", "download", "downloads",
    "api", "api1", "api2", "api3", "api-v1", "api-v2", "api-v3",
    "api-dev", "api-staging", "api-prod", "api-test",
    "app", "apps", "application", "app1", "app2", "app-dev", "app-staging",
    "web", "web1", "web2", "web-dev", "web-staging", "web-prod",
    "portal", "portal-dev", "portal-staging", "portal-prod", "portals",
    "admin", "admin1", "admin2", "admin-dev", "admin-staging",
    "administrator", "panel", "cpanel", "dashboard", "manage", "manager",
    "console", "console-dev", "console-staging", "console-prod",
    "login", "signin", "sso", "auth", "auth1", "auth2", "oauth",
    "id", "idp", "identity", "accounts", "account", "idp-prod",
    "dev", "dev1", "dev2", "dev3", "development", "development1",
    "staging", "staging1", "staging2", "staging3", "stage", "stage1",
    "test", "test1", "test2", "test3", "testing", "testing1",
    "qa", "qa1", "qa2", "uat", "uat1", "uat2", "preprod", "pre-prod",
    "prod", "prod1", "prod2", "production", "production1", "live",
    "demo", "demo1", "demo2", "sandbox", "sandbox1", "playground",
    "beta", "beta1", "beta2", "alpha", "alpha1", "preview", "preview1",
    "vpn", "vpn1", "vpn2", "vpn-dev", "remote", "remote1", "rdp",
    "ssh", "ssh1", "bastion", "jump", "jumpbox", "gate",
    "internal", "internal1", "internal2", "intranet", "intra",
    "private", "private1", "corp", "corporate", "office",
    "blog", "blogs", "wordpress", "wp", "wiki", "kb", "docs",
    "doc", "documentation", "help", "support", "support1", "desk",
    "ticket", "tickets", "jira", "confluence", "wiki1", "wiki2",
    "shop", "store", "cart", "checkout", "payment", "payments", "pay",
    "billing", "invoice", "invoices", "accounting", "finance",
    "crm", "erp", "hr", "hrms", "hrm", "people", "team",
    "news", "press", "blog2", "media1", "press1", "pr",
    "status", "status1", "health", "healthcheck", "monitor", "monitoring",
    "metrics", "metrics1", "grafana", "prometheus", "alert", "alerts",
    "log", "logs", "logging", "elk", "kibana", "splunk",
    "backup", "backups", "backup1", "restore", "archive", "archives",
    "git", "git1", "git2", "gitlab", "github", "bitbucket", "svn",
    "repo", "repos", "repository", "repositories", "code", "source",
    "jenkins", "ci", "build", "builds", "drone", "travis", "circleci",
    "docker", "registry", "container", "containers", "k8s", "kubernetes",
    "prod-k8s", "dev-k8s", "rancher", "openshift",
    "mobile", "m", "wap", "app", "app2", "ios", "android", "apps",
    "api-mobile", "api-ios", "api-android",
    "cdn-mobile", "m-media", "mobile-api", "mobile-static",
    "analytics", "stats", "stats1", "report", "reports", "reporting",
    "data", "database", "db", "db1", "db2", "db-prod", "db-dev",
    "mysql", "postgres", "postgresql", "mongodb", "mongo", "redis",
    "elastic", "elasticsearch", "solr", "cassandra", "couchdb",
    "kafka", "rabbitmq", "mq", "queue", "worker", "workers",
    "cron", "scheduler", "jobs", "task", "tasks",
    "mail-server", "mail-relay", "mail-in", "mail-out", "mail-gw",
    "sendgrid", "postmark", "mandrill", "ses",
    "assets1", "assets2", "static1", "static2", "static3",
    "js", "css", "fonts", "icons", "sprites", "img", "images",
    "video", "videos", "audio", "podcast", "stream", "streaming",
    "uploads", "upload", "download", "downloads", "files", "file",
    "archive", "archives", "old", "old1", "old2", "new", "new1", "new2",
    "legacy", "legacy1", "legacy2", "v1", "v2", "v3", "v4",
    "it", "infra", "infrastructure", "ops", "devops", "sec", "security",
    "soc", "red", "blue", "purple", "pentest",
    "vpn-prod", "vpn-dev", "vpn-staging", "vpn-uat",
    "ad", "ldap", "sso-prod", "sso-dev", "sso-staging",
    "auth-prod", "auth-dev", "auth-staging", "idp-dev", "idp-staging",
    "mta", "mx", "mx1", "mx2", "mx3", "relay", "relay1",
    "forum", "forums", "community", "communities", "discuss",
    "chat", "im", "slack", "teams", "zoom",
    "video-conf", "vc", "meet", "meeting", "meetings",
    "survey", "surveys", "poll", "polls", "vote", "voting",
    "events", "event", "calendar", "cal", "schedule",
    "calendar-api", "events-api",
    "recruit", "careers", "jobs", "hiring", "hr-portal",
    "investor", "investors", "ir", "press-office",
    "legal", "compliance", "security-policy", "privacy",
    "training", "learning", "learn", "academy", "courses",
    "shop-dev", "shop-staging", "shop-prod", "shop-test",
    "api-shop", "mobile-shop", "store", "stores", "checkout-api",
    "cart-api", "payment-api", "payments-api", "billing-api",
    "partner", "partners", "partner-portal", "partner-api",
    "vendor", "vendors", "vendor-portal", "supplier", "suppliers",
    "customer", "customers", "customer-portal", "client", "clients",
    "support-dev", "support-staging", "support-prod",
    "help-dev", "help-staging", "help-prod",
    "docs-dev", "docs-staging", "docs-prod",
    "blog-dev", "blog-staging", "blog-prod",
    "cdn-staging", "cdn-dev", "cdn-prod", "cdn-test",
    "cdn1-staging", "cdn2-staging", "cdn1-prod", "cdn2-prod",
    "static-dev", "static-staging", "static-prod",
    "assets-dev", "assets-staging", "assets-prod",
    "img-dev", "img-staging", "img-prod",
    "media-dev", "media-staging", "media-prod",
    "files-dev", "files-staging", "files-prod",
    "upload-dev", "upload-staging", "upload-prod",
    "old-dev", "old-staging", "old-prod", "old-test",
    "new-dev", "new-staging", "new-prod", "new-test",
    "beta-dev", "beta-staging", "beta-prod", "beta-test",
    "alpha-dev", "alpha-staging", "alpha-prod", "alpha-test",
    "demo-dev", "demo-staging", "demo-prod", "demo-test",
    "test-dev", "test-staging", "test-prod", "test-uat",
    "uat-dev", "uat-staging", "uat-prod", "uat1-prod",
    "preprod-dev", "preprod-staging", "preprod-prod",
    "mobile-staging", "mobile-dev", "mobile-prod",
    "app-staging", "app-prod", "app-dev", "app-test",
    "web-staging", "web-prod", "web-dev", "web-test",
    "admin-staging", "admin-prod", "admin-dev", "admin-test",
    "portal-staging", "portal-prod", "portal-dev", "portal-test",
    "internal-staging", "internal-dev", "internal-prod",
    "intranet-staging", "intranet-dev", "intranet-prod",
    "corporate-staging", "corporate-dev", "corporate-prod",
    "sso-staging", "sso-prod", "sso-dev", "sso-test",
    "email-staging", "email-prod", "email-dev",
    "mail-staging", "mail-prod", "mail-dev",
    "vpn-staging", "vpn-dev", "vpn-prod", "vpn-test",
    "remote-staging", "remote-dev", "remote-prod",
    "registry-staging", "registry-dev", "registry-prod",
    "docker-staging", "docker-dev", "docker-prod",
    "rancher-staging", "rancher-dev", "rancher-prod",
    "k8s-staging", "k8s-dev", "k8s-prod",
    "aws", "gcp", "azure", "cloud", "cloud1", "cloud2",
    "aws-prod", "aws-dev", "aws-staging", "aws-uat",
    "gcp-prod", "gcp-dev", "gcp-staging", "gcp-uat",
    "azure-prod", "azure-dev", "azure-staging", "azure-uat",
]

PREFIXES = sorted(set(p.lower().strip() for p in PREFIXES if p.strip()))


def run(options, findings=None):
    paths_only = options.get("PATHS_ONLY", "no").lower() == "yes"
    filter_str = options.get("FILTER", "").strip().lower()

    module("SUBDOMAIN WORDLIST")
    info(f"total prefixes: {len(PREFIXES)}")

    items = PREFIXES
    if filter_str:
        items = [p for p in items if filter_str in p]
        info(f"filtered: {len(items)} matching '{filter_str}'")

    if paths_only:
        for p in items:
            print(p)
        return

    divider()
    for i, p in enumerate(items[:100], 1):
        print(f"  {C.CYAN}{i:3}.{C.RESET} {p}")
    if len(items) > 100:
        info(f"... +{len(items) - 100} more")

    divider()
    info("to use in recon_subdomains:")
    info("  Write to file:")
    info("    util_subdomain_wordlist PATHS_ONLY=yes > /tmp/subdomains.txt")
    info("  Then: recon_subdomains RHOST=<domain> SOURCES=crtsh,hackertarget (auto)")
    info("  Or:  manual DNS brute with the file")
    success("subdomain wordlist ready")
