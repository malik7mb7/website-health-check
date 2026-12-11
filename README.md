# website-health-check

Uptime, SSL, DNS, SPF, DKIM, DMARC and broken link checks for small sites, in PHP for shared hosting with cron.

```bash
php bin/healthcheck check example.com --dkim=default
```

```text
https://example.com/
  OK      http   HTTP 200 in 191 ms
  OK      dns    104.20.23.154, 172.66.147.243, 2606:4700:10::ac42:93f3, 2606:4700:10::6814:179a; name servers: elliott.ns.cloudflare.com, hera.ns.cloudflare.com; mail servers: none (null MX)
  OK      ssl    certificate valid until 2027-02-22 (74 days left)
  OK      spf    v=spf1 -all (0 of 10 DNS lookups)
  FAIL    dkim:default the key is revoked (empty "p" tag)
  OK      dmarc  p=reject; no "rua" address, so you receive no reports
  OK      links  1 link on 1 page checked, none broken
```

The DKIM failure is real, because example.com publishes revoked keys, and it makes the command exit with code 1.

## What it does

- **Watches your sites from cron.** It keeps uptime history in one SQLite file and sends one email when something changes.
- **Checks the mail records too.** SPF, DKIM and DMARC problems are reported next to uptime and certificate problems.
- **Shows a status page** with uptime for the last 24 hours, 7 days and 30 days.
- **Runs by copying a folder.** No Composer, no packages and no database server.

## Requirements

- PHP 8.1 or newer with the `curl`, `dom` (with `libxml`), `openssl` and `pdo_sqlite` extensions.
- The `intl` extension if you monitor Arabic or other international domain names.
- Cron, or another way to run a command on a schedule.

PHP 8.1 itself no longer receives security fixes. Use a version that is [still supported](https://www.php.net/supported-versions.php), preferably 8.3 or newer.

The tests pass in CI on Ubuntu and Windows with PHP 8.1 to 8.5. macOS is not tested.

## Quick start

```bash
git clone https://github.com/malik7mb7/website-health-check.git
cd website-health-check
php bin/healthcheck check example.com
```

`check` tests one site and stores and sends nothing. It does not read `config.php`.

## Install on shared hosting

1. Put the folder on your account, **outside `public_html`** if you can, for example `/home/youraccount/website-health-check`. Either clone the repository, or use **Code**, then **Download ZIP** on GitHub, upload the file, extract it and rename the folder.
2. Copy `config.example.php` to `config.php` and list your sites:

   ```php
   <?php

   return [
       'sites' => [
           [
               'name' => 'Example',
               'url' => 'https://example.com/',
               'dkim_selectors' => ['default'], // use the selector your mail provider shows
           ],
       ],
       'alerts' => [
           'to' => 'you@example.com',
           'from' => 'monitor@example.com',
       ],
   ];
   ```

3. Run it once and read the results:

   ```bash
   php bin/healthcheck run --verbose
   ```

4. Send a test message with `php bin/healthcheck test-email`.
5. Add the cron job.

### Cron on cPanel

In **Cron Jobs**, add a command like this one, every five minutes:

```bash
*/5 * * * * /usr/local/bin/php /home/youraccount/website-health-check/bin/healthcheck run
```

- **Use the PHP command line (CLI) binary.** `php -v` with the full path shows `(cli)` for the right one. If your host offers only `php-cgi`, run it as `php-cgi -q -d register_argc_argv=1 .../bin/healthcheck run`. Without `-q` it prints headers, and without `register_argc_argv=1` it may receive no command.
- The path differs between hosts. On many cPanel servers a specific version is at a path such as `/opt/cpanel/ea-php83/root/usr/bin/php`. Your host can tell you which to use.
- A plain `run` prints nothing when it works, even if a site is failing. Failures are reported by the alert email. Output, and therefore a message from cron, means the tool itself has something to say, such as a configuration error or an alert that could not be sent.
- A run that starts while the previous one is still working does nothing and says so.

## Usage

```bash
php bin/healthcheck <command> [options]
```

| Command | What it does |
|---|---|
| `check <url or domain>` | Checks one site now. Nothing is stored or sent. |
| `run` | Checks every site in `config.php`, stores the results and sends alerts. |
| `test-email` | Sends a test message to the alert address. |
| `--help`, `--version` | Prints help or the version, also after a command. |

| Option | For | What it does |
|---|---|---|
| `--dkim=SELECTOR` | `check` | Also checks this DKIM selector. Can be repeated. |
| `--email-domain=NAME` | `check` | Domain for the SPF, DKIM and DMARC checks. |
| `--no-email` | `check` | Skips SPF, DKIM and DMARC. |
| `--no-links` | `check` | Skips the link check. |
| `--json` | `check` | Prints JSON, with the data behind each result. |
| `--config=FILE` | `run`, `test-email` | Uses another config file. The `HEALTHCHECK_CONFIG` environment variable does the same. |
| `--force-links` | `run` | Checks links now, even if they are not due. |
| `--verbose` | `run` | Prints every result. |

Write options with a value as `--name=value`.

Exit codes:

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `check` | no check failed | a check failed | usage error |
| `run` | the run finished, **whatever the sites' status** | an alert email could not be sent, the lock file cannot be written, or an unexpected error stopped the run | usage or configuration error |
| `test-email` | the message was handed to PHP's `mail()` | it was not | usage or configuration error |

## What is checked

Each result is `OK`, `WARN`, `FAIL` or `UNKNOWN`. `UNKNOWN` means the check could not run, for example because a DNS lookup failed. It never sends an alert.

| Check | OK | WARN | FAIL |
|---|---|---|---|
| `http` | The page answers with a status below 300, after up to 5 redirects. | It answers more slowly than `slow_ms`, or a redirect ends on another host (other than with or without `www.`) or moves from `https` to `http`. | No answer, a status of 300 or higher after redirects, a host without an address, too many redirects, a blocked address, or `expect_text` is missing. |
| `dns` | The host has A or AAAA records. | One of the addresses is private or reserved. | The host has no A or AAAA record. |
| `ssl` | The certificate is trusted and matches the host. | It has fewer than `ssl_warn_days` days left. | A private or reserved address, no TLS connection, an expired certificate, or one that fails verification. |
| `spf` | One valid record, such as one ending in `~all` or `-all`. | It uses `ptr`, ends in `?all`, or has neither `all` nor `redirect`. | No record, several records, `+all` (also in an included record), an `ip4` or `ip6` range of `/0` that lets mail pass, an invalid term or address, more than 10 DNS lookups, a loop, or an `include` or `redirect` to a domain without exactly one record. |
| `dkim:selector` | An Ed25519 key, or an RSA key of 2048 bits or more. | An RSA key of 1024 to 2047 bits, testing mode (`t=y`), several keys, or an unknown key type. | No key, a revoked key, a key that cannot be read, a wrong `v` tag, an RSA key under 1024 bits, an `h` tag without `sha256`, or an `s` tag that lists neither `email` nor `*`. |
| `dmarc` | The policy is `quarantine` or `reject`. | The policy is `none`, testing mode (`t=y`), an invalid or missing policy tag on a record with a report address, or several records on the domain while a parent's record applies. | No record on the domain or its parents, several records with no parent record to fall back on, or no valid policy and no report address. |
| `links` | No broken link found. | At least one broken link. | Never. |

Details:

- **http.** If the DNS lookup fails on your server, the result is `UNKNOWN` and no down sample is stored. The expected text is searched in the first 1 MB of the page. A redirect to another host is a warning because an expired or hijacked domain often redirects to a parking page. If your site really moved, put the new URL in `config.php`.
- **dns.** The result also lists the name servers and mail servers. They are information only: a missing MX record does not change the status.
- **ssl.** Runs only for `https` URLs, on the host in your URL. If the name does not resolve, the result is `UNKNOWN`.
- **spf, dkim, dmarc.** The domain is the host without `www.`, unless you set `email_domain`. DKIM is checked only for the selectors you list.
- **dmarc.** Follows [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989), which replaced RFC 7489, including the way a subdomain inherits a parent's policy. A missing `rua` address or a leftover `pct` tag is mentioned but does not change the status.
- **links.** If the start page cannot be read, the result is `UNKNOWN`.

### The link check is deliberately small

- It reads up to `max_pages` (5) pages on the same host, starting at your URL.
- It tests up to `max_links` (50) links, images, stylesheets, icons, scripts and frames found on them, including ones on other sites.
- It waits `link_delay_ms` (300 ms) before each request, and stops starting new ones after `link_budget_seconds` (120).
- It sends `HEAD` first and confirms an error status, or no answer at all, with `GET`.
- Answers of 401, 403, 429 and 999, private addresses, and redirects to non-web addresses such as `mailto:` are counted as "not checked", not as broken.
- Under cron it runs once every 24 hours (`links_every_hours`).
- It identifies itself as `website-health-check/<version>` with a link to this repository. Set `user_agent` to change that.

**It does not read `robots.txt`.** Use it on sites that you own or manage.

## Configuration

`config.php` returns a PHP array. A misspelled option is an error, not silently ignored. `config.php` is ignored by git.

### Sites

Each entry under `sites` takes these keys:

| Key | Default | What it does |
|---|---|---|
| `url` | required | The page to check. `https://` is added if you leave out the scheme. |
| `name` | the host | Name in emails and on the status page. Must be unique. History is stored under it, so renaming a site starts its history again. |
| `email_domain` | the host without `www.` | Domain for SPF, DKIM and DMARC. |
| `dkim_selectors` | none | DKIM selectors to check. |
| `email_checks` | `true` | Set to `false` for a site that sends no mail. |
| `check_links` | `true` | Set to `false` to skip the link check. |
| `expect_text` | none | The `http` check fails if the page lacks this text. |

### Alerts

| Key under `alerts` | Default | What it does |
|---|---|---|
| `to` | empty | Where alerts go. Empty sends no email. |
| `from` | empty | Sender address. Empty uses the host's default. |
| `confirm_after` | `2` | A change is reported after this many runs in a row differ from the last reported status. |

### Status page

| Key under `status_page` | Default | What it does |
|---|---|---|
| `enabled` | `true` | `false` makes the page answer "Not found". Write `true` or `false` without quotes. |
| `title` | `Service status` | Page title. |
| `show_details` | `false` | `true` also shows record contents, IP addresses, DKIM selectors and broken URLs. Without quotes, as above. |
| `stale_after_minutes` | `30` | Shows a warning when the last run is older. Keep it longer than your cron interval. |

### Other options

| Key | Default | What it does |
|---|---|---|
| `timeout` | `10` | Seconds for one connection or request. |
| `slow_ms` | `3000` | A slower page is a warning. |
| `ssl_warn_days` | `14` | Warn when the certificate has fewer days left. |
| `max_pages` | `5` | Pages read for the link check. |
| `max_links` | `50` | Links tested per site. |
| `link_delay_ms` | `300` | Pause before each link check request. |
| `link_budget_seconds` | `120` | Time budget for one site's link check. |
| `links_every_hours` | `24` | How often links are checked. |
| `history_days` | `90` | How long uptime samples are kept. |
| `database` | `data/health.sqlite` next to `config.php` | The SQLite file. |
| `user_agent` | `website-health-check/<version> (+repository URL)` | Sent with HTTP requests. |
| `ca_file` | none | A CA bundle, only if certificate checks fail on your host. |

## Email alerts

Each run sends at most one email, listing everything that changed. This one was produced by the tool's own code with test data (a site that starts answering with status 500):

```text
Subject: [health-check] Shop: http is FAIL

The status of the following checks changed:

Shop (https://shop.example/)
  http: OK -> FAIL
  HTTP 500 in 90 ms

-- 
website-health-check 0.1.0
```

- A change is reported once `confirm_after` runs in a row (two by default) differ from the last reported status, so a single bad answer sends nothing. A check that swings between `WARN` and `FAIL` is reported, with its latest status. Recovery is confirmed the same way.
- **Broken links are reported at once**, because the link check runs only once a day.
- A first result of `OK` is the starting point and is not reported.
- If `mail()` fails, the change stays pending and is tried again on the next run, including a broken link alert.
- If `to` is empty, changes are still recorded as reported. Adding an address later does not send old failures.

Mail is sent with PHP's `mail()` function. Acceptance by `mail()` does not prove delivery, and messages from shared hosting can land in spam. Use a `from` address on your own domain, run `php bin/healthcheck test-email`, and check both the inbox and the spam folder.

## Status page

`public/index.php` is a read-only page built from the stored results. For each site it shows:

- **Up** or **Down**, from the latest `http` check,
- uptime for 24 hours, 7 days and 30 days, as the share of runs that found the page up (`OK` or `WARN`),
- the latest response time and one bar per day for 30 days (each bar also carries its date and uptime as text for screen readers),
- the status of every check, and the time of the last run.

It reads nothing from the request and opens no network connection. It appears with data after the first `run`. It does not reload itself; reload it to see newer results.

### When the folder is outside `public_html`

1. Create a folder such as `public_html/status`.
2. Copy `public/index.php` into it.
3. In the copy, change the `$app` line to the full path of the tool:

   ```php
   $app = '/home/youraccount/website-health-check';
   ```

4. Open `https://yourdomain.example/status/`.

### When the folder is inside `public_html`

On Apache or LiteSpeed with `.htaccess` enabled, nothing needs to be copied. For a folder at `public_html/website-health-check`, the page is at `https://yourdomain.example/website-health-check/public/`.

Then confirm that the rest is closed: `https://yourdomain.example/website-health-check/config.example.php` and `.../data/health.sqlite` must both be refused (403). If either one opens or downloads, move the folder out of `public_html`.

## Security

### Keep the folder out of the public web path

The folder holds your configuration and the database. Outside `public_html` is the safe place for it.

The `.htaccess` files protect it **only on Apache or LiteSpeed with `.htaccess` enabled**. They close `src`, `bin`, `data`, `tests`, `scripts` and `docs`, and deny files that start with `config` or a dot, `.git`, and `*.json`, `*.md`, `*.sqlite`, `*.lock` and backup files. Other files at the top of the folder are not blocked, so keep nothing private there.

On nginx, or any server that ignores `.htaccess`, set the web root to `public/` only, or keep the folder outside the web root and copy `index.php` as described above. Otherwise anyone could download `data/health.sqlite`.

If you move the database with the `database` option, keep it outside the web root too.

### The status page is public by default

Anyone who has the address can see your site names, uptime, response times and which checks are failing. With `show_details` set to `false` (the default), they do not see record contents, IP addresses, DKIM selectors or broken URLs. To turn the page off, set `enabled` to `false`.

To ask for a password, use **Directory Privacy** in cPanel on the folder that serves the page: `public/`, or the folder that holds your copy of `index.php`. Then open the page in a private browser window to confirm that the password is asked.

### Protection against server-side request forgery

A host is contacted only when every address it resolves to is public, and the connection is pinned to those addresses. Every redirect and every link passes the same test. Ports other than 80 and 443 are allowed only for the monitored site's own host and port, URLs with a user name or password are refused, and proxy settings from the environment are ignored.

The consequence: **private and internal hosts cannot be monitored.** This includes `localhost`, intranet addresses, and a public domain whose DNS answer on your server is a private address.

To report a vulnerability, follow [SECURITY.md](SECURITY.md).

## Limitations

- **A monitor on the same server as the site cannot report that the server is down.** For that, run it on a different host.
- SPF analysis is static. DNS lookups are counted from the record and its includes and redirects. Void lookups are not counted for `a` and `mx`, and macros are not expanded.
- DKIM needs the selector. The tool cannot discover it.
- DNS answers come from the resolver of the host that runs the tool, including anything it has cached.
- No JavaScript is run. `expect_text` and the link check see only the HTML that the server sends.
- The link check covers a sample, not the whole site. `srcset` and links inside CSS are not read.

## FAQ

### Why does SPF fail for my subdomain?

SPF is not inherited from the parent domain, so a site at `shop.example.com` is checked for its own record. Set `email_domain` to the domain that sends your mail, or set `email_checks` to `false`.

### Where do I find my DKIM selector?

In your mail provider's DNS instructions: it is the part before `._domainkey` in the record name. You can also read the `s=` value in the `DKIM-Signature` header of a message you sent.

### Why did I get no email although a check fails?

The failure may not have been seen on `confirm_after` runs yet, may already have been reported (you are told about changes, not reminded), or the message may be in the spam folder. `run --verbose` shows the current results.

### Why was a link not checked?

The server refused the request (401, 403, 429 or 999), or the address is private. Neither proves that the link is broken.

## Contributing

Bug reports and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before you start, and see [CHANGELOG.md](CHANGELOG.md) for what changed. The tests run offline:

```bash
php tests/run.php   # PHP tests
npm test            # all tests, needs Node.js 22 or newer
```

## License

MIT. See [LICENSE](LICENSE).

Made by [malik7mb7](https://malik7mb7.com/en/).
