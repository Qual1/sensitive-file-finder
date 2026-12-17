# Sensitive File Finder

A Python 3 tool that checks a web server for exposed sensitive files — `.env`, config files, database dumps, private keys, `.git` directories, backup archives, and more.

Checks **100+ paths** across 4 severity levels.

## Requirements

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Full scan
python3 sensitive_file_finder.py -u http://example.com

# Only critical and high severity
python3 sensitive_file_finder.py -u http://example.com --severity high

# Save results
python3 sensitive_file_finder.py -u http://example.com -o results.txt
```

| Argument | Description |
|---|---|
| `-u`, `--url` | Target URL |
| `-t`, `--threads` | Threads (default: 20) |
| `--severity` | Minimum severity: `critical`, `high`, `medium`, `low`, `all` |
| `--timeout` | Request timeout in seconds |
| `-o`, `--output` | Save results to file |

## What it looks for

| Severity | Examples |
|---|---|
| Critical | `.env`, `wp-config.php`, `config.json`, private keys, `id_rsa` |
| High | `.git/HEAD`, `Dockerfile`, `docker-compose.yml`, `phpinfo.php` |
| Medium | `backup.zip`, `dump.sql`, `admin/`, `swagger.json`, `robots.txt` |
| Low | `error.log`, `.DS_Store`, `temp/`, `test/` |
