# Changelog

## 0.2.1 (2026-12-02)

- README: the quickstart installs from PyPI (`pipx install php-vuln-check`), the sample output follows the install, and links to LICENSE, CONTRIBUTING, SECURITY and the code of conduct work on the PyPI page too. PyPI and Marketplace badges.
- No change in detection behavior or advisory data.

## 0.2.0 (2026-12-02)

- New advisory: **CVE-2026-129182** (`PHP85-BACKTRACE`, GHSA-2fjv-p558-g82m), a critical use-after-free in PHP 8.5 fatal-error backtraces, fixed in 8.5.13. PHP 8.5.12 now fails where it passed before. Older branches are reported as not affected, and that line is dropped when another advisory already covers the same target.
- PHP 8.6.0 (19 Nov 2026) is recognised as fixed for PHP2Shell and CVE-2026-129182, instead of an unknown branch needing review.
- "What to do" lists mitigations only for advisories with open findings.
- Advisory data re-checked on 2026-12-02 against PHP's advisories and php.net releases.
- Releases carry signed build provenance (`gh attestation verify`). A monthly workflow opens an issue when the advisory data is over 30 days old. OpenSSF Scorecard runs weekly.

## 0.1.5 (2026-12-02)

- The Action is listed on GitHub Marketplace. Its `action.yml` description is shorter to meet Marketplace's 125-character limit.
- No change in detection behavior.

## 0.1.4 (2026-10-23)

- Accuracy fix: older PHP branches have **no upstream release**, not "no fix". PHP published official source backports for 7.4, 8.0 and 8.1 on php-src branches (`PHP-7.4-CVE-2026-109618-109619`, `PHP-8.0-CVE-2026-109618-109619`, `PHP-8.1-CVE-2026-109618-109619`). The tool's messages, its "What to do" block, its references, the README and the site now say so. A build made from those branches still reads as vulnerable because its version number does not change.
- Advisory data re-checked on 2026-10-23.
- No change in detection behavior.

## 0.1.3 (2026-10-22)

- `scan`: when a Debian/Ubuntu package changelog is not installed (Docker's `ubuntu` and `debian` images strip `/usr/share/doc`), compare the package with the fixed builds in the vendor notice (`vendor_fixed` in `ADVISORIES`, starting with Ubuntu USN-8948-1). Before, these installs were always REVIEW. A fixed build only counts for the same build line, so Sury or other-release builds are never judged against it.
- `scan`: read PHP-FPM pool overrides (`php_value` / `php_admin_value` for the tracked settings) from the conventional `php-fpm.conf` and its includes, and report `fatal_error_backtraces` (PHP 8.5).
- Mitigations reordered to match PHP's advisory: `memory_limit=-1` in admin config first, then `session.upload_progress.enabled=0` (and `fatal_error_backtraces=0` on 8.5), and the multipart block only for applications that take no uploads.
- Reports warn when the advisory data is more than 30 days old (`DATA_CHECKED`), so a stale copy never looks authoritative.
- CI: an Ubuntu 24.04 run with the image's default of no package docs, which must report the distro PHP as PATCHED and show a pool override.

## 0.1.2 (2026-10-22)

- Fixed versions are now sourced from PHP's own advisories (GHSA-w8hw-w9fx-j79w, GHSA-6wmf-4rv5-p3rp), which are the first references in the tool, the SARIF output and the docs. The docs say plainly that those advisories cover 8.2 to 8.5 and that the PHP 5.4 start of the affected range comes from Sansec.
- Copyright holder is Ethoic Inc (LICENSE, package metadata, site metadata).
- Code of conduct, an rpm ownership test and an invariant test that PATCHED never appears without evidence.
- No change in detection behavior.

## 0.1.1 (2026-10-22)

Moved to the `ethoic-inc` GitHub organization. Project links, attribution ("An open-source project from Ethoic Inc") and the public contact address (hello@ethoic.com) updated; no change in behavior.

## 0.1.0 (2026-10-22)

First release, built the week PHP2Shell (CVE-2026-109618 / CVE-2026-109619) was disclosed.

- `scan`: finds PHP CLI, FPM, CGI, LiteSpeed and Apache mod_php on a host; reads the version by running `php -n -v` or from the binary; checks Debian/Ubuntu and RHEL-family package changelogs for backports; reports `session.upload_progress.enabled` and `memory_limit`.
- `images`: Dockerfiles (global `ARG` defaults, multi-stage aliases, line continuations, `COPY --from=`), compose files, Kubernetes manifests, a single `--image`, running containers with `--docker` and every pod in a cluster with `--kubectl`.
- `fleet`: runs `scan` on many hosts over SSH without installing anything.
- `url`: reads the advertised `X-Powered-By` version with one GET.
- Output as text, JSON, CSV or SARIF. Exit codes 0/1/2/3, where 3 covers errors and bad usage.
- Hardened after an independent security review: no PATCHED from values that can be overridden (build args, digests, third-party images, banners), no execution of untrusted binaries by default, hostile-input limits for files and processes, validated `fleet` output, sanitized text and CSV, and a NONE status so a host without PHP is not counted as patched.
- `scan` notices running processes that still use a replaced PHP file and asks for a restart.
- GitHub Action and pre-commit hook for CI gating and code scanning.
