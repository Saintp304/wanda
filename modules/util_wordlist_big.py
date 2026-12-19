# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/util_wordlist_big.py — NEW FILE. Built-in big wordlist for dirbust.
import re
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "util_wordlist_big",
    "category": "util",
    "description": "Expanded wordlist — 500+ paths for dirbust",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "PATHS_ONLY": "no",     # yes = just output paths (for piping)
    "FILTER": "",           # grep-style filter
}

# 500+ paths for dirbust — bundled at install
DIRS = [
    "admin", "administrator", "admin/login", "admin/panel", "admin/dashboard",
    "admin/settings", "admin/users", "admin/config", "admin/backup",
    "admin/index.php", "admin/index.html", "admin/main.php", "admin/admin.php",
    "administrator", "administrator/index.php", "administrator/login",
    "backend", "backend/login", "backend/dashboard", "backend/admin",
    "manage", "manage/login", "manager", "manager/login",
    "panel", "cpanel", "cpanel/login", "cpanel/index.php",
    "dashboard", "dashboard/login", "dashboard/admin",
    "controlpanel", "controlpanel/login", "control", "control/admin",
    "wp-admin", "wp-admin/", "wp-login.php", "wp-config.php",
    "wp-content", "wp-content/uploads", "wp-content/plugins",
    "wp-content/themes", "wp-content/debug.log", "wp-includes",
    "wp-json", "wp-json/wp/v2/users", "xmlrpc.php", "wp-cron.php",
    "wp-login.php?action=register", "readme.html", "license.txt",
    "adminer", "adminer.php", "phpmyadmin", "phpmyadmin/", "pma",
    "pma/", "myadmin", "mysql", "mysqladmin", "dbadmin",
    "login", "login/", "login.php", "login.html", "login.php?x=1",
    "signin", "signin/", "signin.php", "signup", "signup/", "register",
    "register.php", "registration", "registration/",
    "auth", "auth/", "auth/login", "auth/register", "auth/forgot",
    "account", "account/", "account/login", "account/register",
    "accounts", "accounts/login", "accounts/register",
    "user", "user/", "user/login", "user/profile", "users", "users/",
    "users/login", "users/register", "users/profile",
    "logout", "logout.php", "signout", "signout.php",
    "forgot-password", "forgot_password", "reset-password", "reset_password",
    "password/reset", "password_reset", "recover", "recovery",
    "api", "api/", "api/v1", "api/v2", "api/v3", "api/v4",
    "api/docs", "api-docs", "api/swagger", "api/swagger.json",
    "api/openapi", "api/openapi.json", "api/graphql", "api/v1/users",
    "v1", "v2", "v3", "graphql", "graphiql", "playground",
    "swagger", "swagger.json", "swagger-ui", "swagger-ui/", "swagger-ui.html",
    "openapi", "openapi.json", "openapi.yaml",
    "rest", "rest/", "rest/api", "soap", "soap/", "wsdl", "ws",
    ".well-known", ".well-known/security.txt", ".well-known/openid-configuration",
    ".well-known/change-password", ".well-known/assetlinks.json",
    ".env", ".env.bak", ".env.local", ".env.dev", ".env.prod", ".env.production",
    ".env.staging", ".env.test", ".env.old", ".env.example",
    ".git", ".git/", ".git/HEAD", ".git/config", ".git/index", ".git/logs",
    ".git/logs/HEAD", ".git/refs/heads", ".git/refs/heads/master",
    ".git/refs/heads/main", ".git/refs/tags", ".git/branches",
    ".svn", ".svn/", ".svn/entries", ".svn/wc.db", ".svn/config",
    ".hg", ".hg/hgrc", ".hg/store", ".hg/wcache",
    ".aws", ".aws/", ".aws/credentials", ".aws/config",
    ".docker", ".docker/config.json", ".dockerignore",
    ".npmrc", ".yarnrc", ".netrc", ".pgpass", ".my.cnf",
    ".htaccess", ".htpasswd", ".htpasswd.bak", ".DS_Store",
    ".svnignore", ".gitignore", ".gitattributes", ".gitmodules",
    "backup", "backup/", "backups", "backups/", "backup.zip", "backup.tar.gz",
    "backup.tar", "backup.rar", "backup.7z", "backup.sql", "backup.sql.gz",
    "backup.gz", "backup.bak", "backup.old", "backup.1", "backup.2",
    "db", "db/", "db.sql", "db.sql.gz", "db.bak", "db.dump", "db.sqlite",
    "dump", "dump/", "dump.sql", "dump.sql.gz", "database.sql", "database.sql.gz",
    "database.bak", "database.dump", "www.zip", "www.tar.gz", "www.rar",
    "site.zip", "site.tar.gz", "site.rar", "app.zip", "app.tar.gz",
    "src.zip", "src.tar.gz", "src.rar", "source.zip", "source.tar.gz",
    "web.zip", "web.tar.gz", "html.zip", "html.tar.gz",
    "old", "old/", "new", "new/", "test", "test/", "tests", "tests/",
    "testing", "testing/", "dev", "dev/", "development", "development/",
    "stage", "stage/", "staging", "staging/", "demo", "demo/",
    "sandbox", "sandbox/", "beta", "beta/", "alpha", "alpha/",
    "prod", "prod/", "production", "production/", "live", "live/",
    "qa", "qa/", "qa-testing", "uat", "uat/", "preview", "preview/",
    "tmp", "tmp/", "temp", "temp/", "cache", "cache/",
    "logs", "logs/", "log", "log/", "access.log", "error.log",
    "access.log.gz", "error.log.gz", "debug.log", "debug.log.1",
    "php_errors.log", "error_log", "errors", "errors.log",
    "uploads", "uploads/", "upload", "upload/", "files", "files/",
    "images", "images/", "img", "img/", "css", "css/", "js", "js/",
    "assets", "assets/", "static", "static/", "media", "media/",
    "resources", "resources/", "public", "public/", "content", "content/",
    "downloads", "downloads/", "download", "download/",
    "private", "private/", "secret", "secret/", "hidden", "hidden/",
    "internal", "internal/", "confidential", "confidential/",
    "config", "config/", "config.php", "config.php.bak", "config.php.old",
    "config.php~", "config.php.orig", "config.php.swp", "config.php.save",
    "config.php.bak2", "config.json", "config.yml", "config.yaml",
    "config.xml", "config.ini", "config.toml", "configuration", "settings",
    "settings.php", "settings.json", "settings.yml", "settings.xml",
    "secrets", "secrets/", "secrets.json", "secrets.yml", "secrets.yaml",
    "secrets.xml", "secrets.txt", "secrets.env",
    "robots.txt", "sitemap.xml", "sitemap.xml.gz", "sitemap_index.xml",
    "sitemap.txt", "humans.txt", "security.txt", "manifest.json",
    "manifest.webmanifest", "manifest.appcache", "crossdomain.xml",
    "clientaccesspolicy.xml", "browserconfig.xml",
    "health", "health/", "healthz", "healthcheck", "health-check",
    "ping", "pong", "status", "status/", "status.php", "status.json",
    "metrics", "metrics/", "prometheus", "prometheus/", "prometheus.yml",
    "actuator", "actuator/health", "actuator/info", "actuator/env",
    "actuator/metrics", "actuator/mappings", "actuator/beans",
    "actuator/heapdump", "actuator/threaddump", "actuator/logfile",
    "server-status", "server-info", "server-stats",
    "telescope", "horizon", "nova", "nova-api", "nova-login",
    "ignition", "ignition/health-check", "ignition/execute-solution",
    "_ignition/execute-solution", "_debugbar", "_debugbar/open",
    "livewire", "livewire/update", "livewire/message",
    "phpinfo.php", "phpinfo", "info.php", "info", "info/",
    "test.php", "test.php.bak", "test.php~", "test.html", "test.txt",
    "test.zip", "test.tar.gz", "shell.php", "shell", "webshell.php",
    "cmd.php", "cmd", "exec.php", "system.php", "eval.php",
    "phpunit", "phpunit/", "vendor/", "vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
    "composer.json", "composer.lock", "package.json", "package-lock.json",
    "yarn.lock", "Gemfile", "Gemfile.lock", "requirements.txt",
    "setup.py", "setup.cfg", "pyproject.toml", "Pipfile",
    "Makefile", "makefile", "CMakeLists.txt", "Dockerfile", "Dockerfile.dev",
    "docker-compose.yml", "docker-compose.yaml", "docker-compose.dev.yml",
    ".dockerignore", ".gitignore", ".gitlab-ci.yml", "Jenkinsfile",
    ".travis.yml", ".circleci/config.yml",
    "error", "error/", "errors", "errors/", "404", "404.html",
    "403", "403.html", "500", "500.html", "503", "503.html",
    "index", "index.php", "index.html", "index.htm", "index.shtml",
    "index.php~", "index.php.bak", "index.php.old", "index.php.swp",
    "index.php.orig", "index.php.save", "index.html.bak",
    "default", "default.php", "default.html", "home", "home/",
    "home.php", "home.html", "about", "about.html", "about.php",
    "contact", "contact.html", "contact.php", "contact-us", "contact-us.php",
    "privacy", "privacy-policy", "privacy.html", "privacy-policy.html",
    "terms", "terms-of-service", "terms.html", "terms-of-service.html",
    "help", "help/", "help.html", "faq", "faq/", "faq.html",
    "support", "support/", "support.html",
    "search", "search/", "search.php", "search.html",
    "profile", "profile/", "profile.php", "profile.html",
    "account", "account/", "account.php", "account.html",
    "user", "user/", "user.php", "user.html",
    "news", "news/", "news.php", "news.html",
    "blog", "blog/", "blog.php", "blog.html",
    "shop", "shop/", "shop.php", "shop.html",
    "cart", "cart/", "cart.php", "cart.html",
    "checkout", "checkout/", "checkout.php", "checkout.html",
    "payment", "payment/", "payments", "payments/",
    "stripe", "stripe/", "paypal", "paypal/",
    "wp-content/uploads/backup.sql", "wp-content/uploads/dump.sql",
    "wp-content/uploads/db.sql", "wp-content/uploads/backup.zip",
    "wp-content/uploads/.htaccess", "wp-content/uploads/shell.php",
    "wp-content/plugins/contact-form-7/readme.txt",
    "wp-content/plugins/elementor/readme.txt",
    "wp-content/plugins/woocommerce/readme.txt",
    "wp-content/themes/twenty-twenty/readme.txt",
    "wp-content/themes/twentytwentyone/readme.txt",
    "wp-content/themes/twentytwentytwo/readme.txt",
    "wp-content/themes/twentytwentythree/readme.txt",
    "wp-content/themes/twentytwentyfour/readme.txt",
    "wp-content/themes/twentytwentyfive/readme.txt",
    "wp-content/themes/twentytwentysix/readme.txt",
    "wp-includes/version.php", "wp-login.php?action=rp",
    "wp-login.php?action=lostpassword",
    "wp-cron.php?doing_wp_cron",
    ".well-known/acme-challenge/",
    "phpmyadmin/index.php", "phpmyadmin/setup/", "phpmyadmin/db_structure.php",
    "myadmin/index.php", "mysql/index.php", "pma/index.php",
    "cpanel/index.php", "webmail/", "roundcube/", "squirrelmail/",
    "squirrelmail/src/webmail.php",
    "owa/", "owa/auth/logon.aspx", "Exchange/", "exchweb/",
    "autodiscover/autodiscover.xml", "mapi/", "rpc/", "ews/",
    "remote/", "vpn/", "vpn/", "admin/vpn", "admin/vpn/",
    "citrix/", "citrix/", "citrix/Logon/LogonPoint/index.html",
    "RDWeb/", "RDWeb/Pages/en-US/login.aspx", "RDWeb/Pages/en-US/default.aspx",
    "remote/login", "remote/login/", "ssl/", "ssl/",
    "fortinet", "fortinet/", "fortigate", "pulse", "pulse/",
    "prisma", "prisma/", "global-protect", "global-protect/",
    "unified", "unified/", "unified/login.html",
    "sso/", "sso/login", "oauth/", "oauth2/",
    "oauth/authorize", "oauth2/authorize", "oauth/token",
    ".well-known/oauth-authorization-server",
    "cgi-bin/", "cgi-bin/", "cgi-bin/admin.cgi", "cgi-bin/test.cgi",
    "cgi-bin/status", "cgi-bin/test.sh", "cgi-bin/hello",
    "cgi-bin/printenv", "cgi-bin/php", "cgi-bin/php-cgi",
    "cgi-bin/bash", "cgi-bin/sh", "cgi-bin/perl",
    "struts/", "struts2/", "struts/action", "struts2/action",
    "login.action", "admin.action", "index.action",
    "manager/html", "manager/status", "manager/text/list",
    "host-manager/html", "examples/", "examples/servlets/",
    "docs/", "docs/changelog.html",
    "console", "console/", "admin/console", "console/login",
    "management", "management/", "manage/", "manage/index.html",
    "jmx-console/", "jmx-console/", "web-console/", "web-console/",
    "invoker/", "invoker/", "invoker/JMXInvokerServlet",
    "robots.txt", "sitemap.xml",
]

# dedupe + normalize
DIRS = sorted(set(p.strip("/") if not p.startswith("/") else p for p in DIRS))


def run(options, findings=None):
    paths_only = options.get("PATHS_ONLY", "no").lower() == "yes"
    filter_str = options.get("FILTER", "").strip().lower()

    module("BIG WORDLIST")
    info(f"total paths: {len(DIRS)}")

    items = DIRS
    if filter_str:
        items = [p for p in items if filter_str in p.lower()]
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
    info("to use in dirbust:")
    info("  quick web_dirbust <target> WORDLIST=builtin")
    info("  or write this list to a file:")
    info("    util_wordlist_big PATHS_ONLY=yes > /tmp/big.txt")
    info("    quick web_dirbust <target> WORDLIST=/tmp/big.txt")
    success("wordlist ready")
