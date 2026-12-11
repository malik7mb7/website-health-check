# Changelog

All notable changes to website-health-check are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0]

### Added

- Checks for HTTP status and response time, DNS, SSL certificate expiry, SPF, DKIM (per selector), DMARC (RFC 9989) and broken links.
- `check` command for one-off checks and `run` command for cron.
- Uptime history in SQLite, email alerts when a status changes, and a status page.
- Protection against server-side request forgery for every address the tool contacts.
- An `http` warning when a redirect ends on another host or drops HTTPS.
- Control characters (C0 and C1) and invalid UTF-8 from remote servers are removed before any output.
