#!/usr/bin/env python3

import argparse
import requests
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
WORDLISTS_DIR = os.path.join(SCRIPT_DIR, "..", "wordlists")


def load_extra_paths():
    """Load additional paths from SecLists db-backups and raft-medium-files."""
    extra = []
    for fname in ["db-backups.txt", "raft-medium-files.txt"]:
        fpath = os.path.join(WORDLISTS_DIR, fname)
        if os.path.exists(fpath):
            with open(fpath, errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        extra.append(line)
    return extra

# High-value sensitive files grouped by severity
SENSITIVE_FILES = {
    "critical": [
        ".env", ".env.local", ".env.production", ".env.backup",
        ".env.bak", ".env.old", ".env.save", ".env.swp",
        "config.php", "config.py", "config.rb", "config.json",
        "config.yml", "config.yaml", "configuration.php",
        "database.php", "db.php", "db_config.php",
        "wp-config.php", "wp-config.php.bak", "wp-config.php.old",
        "settings.py", "settings.php", "appsettings.json",
        "application.properties", "application.yml",
        "secrets.yml", "secrets.json", "credentials.json",
        "private.key", "private_key.pem", "id_rsa", "id_rsa.pub",
        "server.key", "server.pem", "ssl.key",
    ],
    "high": [
        ".git/HEAD", ".git/config", ".git/COMMIT_EDITMSG",
        ".gitignore", ".gitconfig",
        ".svn/entries", ".svn/wc.db",
        "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
        ".dockerenv",
        "Makefile", "Gruntfile.js", "Gulpfile.js",
        "package.json", "package-lock.json", "composer.json",
        "requirements.txt", "Gemfile", "Pipfile",
        ".htaccess", ".htpasswd",
        "web.config", "httpd.conf", "nginx.conf",
        "phpinfo.php", "info.php", "test.php", "debug.php",
        "adminer.php", "phpmyadmin/", "pma/",
    ],
    "medium": [
        "backup.zip", "backup.tar.gz", "backup.sql", "backup.db",
        "dump.sql", "database.sql", "db.sql", "data.sql",
        "site.zip", "website.zip", "www.zip", "html.zip",
        "admin/", "administrator/", "admin.php", "admin.html",
        "login.php", "signin.php",
        "robots.txt", "sitemap.xml", "crossdomain.xml",
        "security.txt", ".well-known/security.txt",
        "readme.txt", "README.md", "CHANGELOG.md", "LICENSE",
        "server-status", "server-info",
        "elmah.axd", "trace.axd",
        "swagger.json", "swagger.yaml", "api-docs",
        "graphql", "graphiql",
    ],
    "low": [
        "humans.txt", "ads.txt", "app-ads.txt",
        ".DS_Store", "Thumbs.db",
        "error.log", "access.log", "debug.log",
        "old/", "bak/", "backup/", "temp/", "tmp/",
        "test/", "dev/", "staging/",
    ],
}

SEVERITY_COLORS = {
    "critical": "\033[91m",   # red
    "high":     "\033[93m",   # yellow
    "medium":   "\033[94m",   # blue
    "low":      "\033[0m",    # white
}
RESET = "\033[0m"


def get_arguments():
    parser = argparse.ArgumentParser(description="Check for exposed sensitive files on a web server")
    parser.add_argument("-u", "--url", dest="url", required=True,
                        help="Target URL (e.g. http://example.com)")
    parser.add_argument("-t", "--threads", dest="threads", type=int, default=20,
                        help="Number of threads (default: 20)")
    parser.add_argument("-o", "--output", dest="output", default=None,
                        help="Save results to a file")
    parser.add_argument("--timeout", dest="timeout", type=float, default=10.0,
                        help="Request timeout in seconds (default: 10)")
    parser.add_argument("--severity", dest="severity", default="all",
                        help="Minimum severity to report: critical, high, medium, low, all (default: all)")
    return parser.parse_args()


def check_file(base_url, path, severity, session, timeout):
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    try:
        response = session.get(url, timeout=timeout, verify=False, allow_redirects=False)
        if response.status_code in (200, 403):
            size = len(response.content)
            snippet = ""
            if response.status_code == 200 and size > 0:
                # Grab first 100 chars of text content
                try:
                    snippet = response.text[:100].replace("\n", " ").strip()
                except Exception:
                    pass
            return {
                "url": url,
                "path": path,
                "status": response.status_code,
                "severity": severity,
                "size": size,
                "snippet": snippet,
            }
    except Exception:
        pass
    return None


def build_check_list(severity_filter):
    order = ["critical", "high", "medium", "low"]
    if severity_filter == "all":
        selected = order
    else:
        idx = order.index(severity_filter)
        selected = order[:idx + 1]

    items = []
    for sev in selected:
        for path in SENSITIVE_FILES.get(sev, []):
            items.append((path, sev))
    return items


if __name__ == "__main__":
    options = get_arguments()
    base_url = options.url.rstrip("/")

    session = requests.Session()
    session.headers["User-Agent"] = "Mozilla/5.0"

    check_list = build_check_list(options.severity)

    # Merge SecLists paths in as "medium" severity
    extra_paths = load_extra_paths()
    extra_set = set(path for path, _ in check_list)
    for path in extra_paths:
        if path not in extra_set:
            check_list.append((path, "medium"))
            extra_set.add(path)

    print(f"\n{'='*65}")
    print(f"  Sensitive File Finder")
    print(f"  Target   : {base_url}")
    print(f"  Checks   : {len(check_list)}")
    print(f"  Severity : {options.severity}")
    print(f"  Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*65}\n")

    found = []
    checked = 0
    total = len(check_list)

    with ThreadPoolExecutor(max_workers=options.threads) as executor:
        futures = {
            executor.submit(check_file, base_url, path, sev, session, options.timeout): (path, sev)
            for path, sev in check_list
        }
        for future in as_completed(futures):
            checked += 1
            print(f"\r  [*] Checking {checked}/{total}...", end="", flush=True)
            result = future.result()
            if result:
                print(f"\r{' '*40}\r", end="")
                color = SEVERITY_COLORS[result["severity"]]
                status_label = "FOUND" if result["status"] == 200 else "FORBIDDEN"
                print(f"  {color}[{result['severity'].upper()}]{RESET} [{result['status']} {status_label}] {result['url']}")
                if result["snippet"]:
                    print(f"           Preview: {result['snippet'][:80]}")
                found.append(result)

    # Sort by severity
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    found.sort(key=lambda x: order[x["severity"]])

    print(f"\n\n{'='*65}")
    print(f"  Scan complete. {len(found)} sensitive file(s) found.")
    print(f"  Finished: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*65}\n")

    if options.output and found:
        with open(options.output, "w") as f:
            f.write(f"Sensitive File Finder Results\nTarget: {base_url}\nDate: {datetime.now()}\n\n")
            for r in found:
                f.write(f"[{r['severity'].upper()}] [{r['status']}] {r['url']}\n")
                if r["snippet"]:
                    f.write(f"  Preview: {r['snippet']}\n")
        print(f"[+] Results saved to {options.output}")
