# 🕵️ Sensitive File Finder

A **Python 3** multi-threaded web scanner that checks a target web server for potentially exposed sensitive files, backups, configuration files, repositories, logs, and directories across four severity levels.

---

## ✨ What It Does

* **Multi-Threaded Path Checking:** Uses `ThreadPoolExecutor` (default: 20 threads) to check built-in sensitive paths concurrently with configurable timeouts.
* **Severity Filtering:** Filters checks by minimum severity (`critical`, `high`, `medium`, `low`, or `all`) and sorts findings by severity in the final output.
* **Optional Wordlist Expansion:** Automatically merges entries from `../wordlists/db-backups.txt` and `../wordlists/raft-medium-files.txt` as `medium`-severity checks if those files exist.
* **Status & Content Preview:** Reports HTTP `200` (`FOUND`) and `403` (`FORBIDDEN`) responses without following redirects, including response size and a short text preview for non-empty `200` responses.
* **Report Export:** Optionally writes discovered findings and previews to a text file (`-o`).

---

## 🛠️ Requirements

* **🐍 Python:** Python 3
* **📦 Dependencies:** `requests`, `urllib3` (plus Python standard library modules `argparse`, `sys`, `concurrent.futures`, and `datetime`)

```bash
pip install -r requirements.txt
```

---

## 🚀 Usage

Run a full scan, filter by minimum severity, or save results to a file:

```bash
# Full scan across all severities
python3 sensitive_file_finder.py -u http://example.com

# Check critical and high severity paths only
python3 sensitive_file_finder.py -u http://example.com --severity high

# Save results to a text file
python3 sensitive_file_finder.py -u http://example.com -o results.txt
```

| Flag | Option | Description |
| :--- | :--- | :--- |
| 🌐 `-u` | `--url` | Target base URL (for example, `http://example.com`) |
| 🧵 `-t` | `--threads` | Number of worker threads (default: `20`) |
| 🎯 `--severity` | `--severity` | Minimum severity to include: `critical`, `high`, `medium`, `low`, or `all` (default: `all`) |
| ⏱️ `--timeout` | `--timeout` | Request timeout in seconds (default: `10.0`) |
| 💾 `-o` | `--output` | Save discovered findings to a text file |

---

## 🔍 What It Looks For

| Severity | Examples |
| :--- | :--- |
| 🔴 **Critical** | `.env`, `.env.production`, `wp-config.php`, `config.json`, `database.php`, `secrets.json`, `id_rsa`, private/SSL keys |
| 🟠 **High** | `.git/HEAD`, `.git/config`, `.svn/entries`, `Dockerfile`, `docker-compose.yml`, `.htaccess`, `.htpasswd`, `phpinfo.php`, `adminer.php` |
| 🟡 **Medium** | `backup.zip`, `backup.tar.gz`, `dump.sql`, `database.sql`, `admin/`, `robots.txt`, `sitemap.xml`, `swagger.json`, `graphql` |
| 🔵 **Low** | `humans.txt`, `ads.txt`, `.DS_Store`, `Thumbs.db`, `error.log`, `access.log`, `backup/`, `temp/`, `test/`, `dev/` |

---

## 📝 Notes

* 🔒 **Authorized Testing Only:** Only scan web servers and applications that you own or have explicit permission to test.
* ⚠️ **TLS Verification Disabled:** Sends requests with `verify=False` and `allow_redirects=False`, and suppresses `urllib3` `InsecureRequestWarning` messages.
* 🧩 **Script Path Note:** The script references `os` for resolving `WORDLISTS_DIR`, so make sure `import os` is present if you run it as-is.
