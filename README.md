# Lab 4: Active Activity (Individual)

**Name:** Zahirah
**Class:** IKB21004 / IKB21403 — Vulnerability Analysis
**Target:** OWASP Juice Shop (self-hosted locally via Docker)
**Attacker:** Kali Linux VM (Nmap 7.99, `curl`, OWASP ZAP 2.17.0)

> **Scope and safety:** All testing was done against my own OWASP Juice Shop container, a deliberately vulnerable training application, running on `127.0.0.1:3000`. No real application, third-party system or public instance was targeted.

---

## Table of Contents
- [Summary](#summary)
- [Target Setup (Victim)](#target-setup-victim)
- [Own Host Setup (Attacker)](#own-host-setup-attacker)
- [Methodology: Active Footprinting Activities](#methodology-active-footprinting-activities)
- [Findings & Evidence](#findings--evidence)
- [Limitations / Interpretation](#limitations--interpretation)
- [Conclusion](#conclusion)

---

## Summary

| # | Activity | Type | Tool | Evidence |
|---|----------|------|------|----------|
| 1 | Network / port footprinting (ping sweep, port range, service detection) | Active | `nmap` | Figures 6–8 |
| 2 | HTTP header / banner grabbing | Active | `curl -I` | Figures 5, 7 |
| 3 | Application endpoint discovery (proxy-based crawling) | Active browsing, passive analysis | OWASP ZAP (Manual Explore) | Figures 9–17 |
| 4 | Hidden file / directory discovery | Active browsing, passive analysis | OWASP ZAP Sites tree | Figures 18–19 |
| 5 | Direct retrieval of discovered files (`robots.txt`, `sitemap.xml`, `/ftp/`) | Active | `curl` | Figures 20a–20b |

**Main results:** an unauthenticated directory listing at `/ftp/` that exposes backup files and a KeePass database; no `Content-Security-Policy` header; and 18 ZAP passive-scan alert types (0 High, 6 Medium, 7 Low, 5 Informational), some of which turned out to belong to third-party domains and not to the target.

---

## Target Setup (Victim)

Rather than using the public `juice-shop.herokuapp.com` instance, **OWASP Juice Shop was self-hosted locally** using the official Docker image, so the target was fully under my control and isolated from the internet.

Docker was not pre-installed on the Kali VM, so it was installed first:

```bash
docker --version
# Command 'docker' not found, but can be installed with: sudo apt install docker-cli

sudo apt update
sudo apt install -y docker.io
```

![Installing docker.io on Kali after confirming docker was not already present](./lab4-screenshots/02-attacker-install-docker.png)

*Figure 1: Docker was not available by default, so `docker.io` and its dependencies were installed via `apt`.*

```bash
sudo systemctl start docker
sudo systemctl status docker
```

![Docker service started and confirmed active (running)](./lab4-screenshots/03-attacker-docker-service-active.png)

*Figure 2: `docker.service` is `active (running)` before any container is started.*

The official Juice Shop image was then pulled and run, mapping container port 3000 to host port 3000:

```bash
sudo docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop
sudo docker ps
```

![docker run starting the juice-shop container, confirmed with docker ps](./lab4-screenshots/04-target-docker-run-juiceshop.png)

*Figure 3: The official `bkimminich/juice-shop` image is running as container `juice-shop`, confirmed `Up` by `docker ps`.*

**Result:** Juice Shop is live at `http://127.0.0.1:3000`.

![OWASP Juice Shop homepage loaded locally at 127.0.0.1:3000](./lab4-screenshots/01-juiceshop-homepage-local.png)

*Figure 4: The Juice Shop storefront loads, confirming the target is up and reachable.*

---

## Own Host Setup (Attacker)

The attacker machine is the same Kali Linux VM used in previous labs. Its network configuration was checked, and `curl -I` was used to confirm the target was reachable and to inspect its raw response headers before any scanning.

```bash
ip -br addr
curl -I http://127.0.0.1:3000
```

![ip -br addr showing the attacker's interfaces, and curl -I confirming the target responds](./lab4-screenshots/05-attacker-ip-addr-curl-confirm.png)

*Figure 5: The VM has `eth0` (`10.0.2.15`, NAT) and `docker0` (`172.17.0.1`, the Docker bridge that the Juice Shop container sits on). `curl -I` returns `HTTP/1.1 200 OK`. The headers show no `Content-Security-Policy` and an unusual `X-Recruiting: /#/jobs` header, a deliberate Juice Shop easter egg that points at a hidden route.*

---

## Methodology: Active Footprinting Activities

### Activity 1: Network / port footprinting (Nmap)

A ping sweep, a scan of the first 1000 ports, then a targeted scan and version probe of port 3000:

```bash
nmap -sn 127.0.0.1
nmap -p 1-1000 127.0.0.1
nmap -p 3000 127.0.0.1
nmap -sV -p 3000 127.0.0.1
```

![Full nmap scan sequence: ping sweep, 1-1000 port range, then targeted port 3000 scans](./lab4-screenshots/22-nmap-ping-portscan-sequence.png)

*Figure 6: The ping sweep shows the host is up. Ports 1–1000 are all closed (reset), so nothing else is listening in that range. Port 3000 is `open`, and Nmap guesses the service generically as `ppp`.*

![End of the nmap -sV fingerprint capture, followed by a repeat curl -I check](./lab4-screenshots/23-nmap-fingerprint-end-curl-recheck.png)

*Figure 7: Nmap cannot match the service to a known signature, but the raw fingerprint it captured identifies the target: it contains `OWASP Juice Shop`, a meta description calling it "probably the most modern and sophisticated insecure web application", and CORS methods (`GET, HEAD, PUT, PATCH, DELETE`). The same `X-Recruiting` header appears in the repeated `curl -I` below it.*

![Standalone nmap -sV run against port 3000 showing the full raw fingerprint](./lab4-screenshots/06-nmap-sV-port3000-fingerprint.png)

*Figure 8: A standalone `nmap -sV -p 3000` run. Inside the raw HTTP response, the root page sends `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Permissions-Policy` and `X-Recruiting`. This matters for the clickjacking finding below.*

**Interpretation:** Only one port is exposed (3000). Nmap alone cannot identify the application, so application-layer probing is needed. Note that this scan ran against the loopback address, so it shows what the host publishes through Docker's port mapping, not how a remote attacker would see a real network.

### Activity 2: HTTP header / banner grabbing (`curl -I`)

Already shown in Figure 5 and repeated in Figure 7. Results: `200 OK`, no `Content-Security-Policy`, and an `X-Recruiting: /#/jobs` header that leaks a hidden route.

### Activity 3: Application endpoint discovery (OWASP ZAP, Manual Explore)

ZAP's Manual Explore mode was used, browsing the target through Firefox while ZAP proxied and recorded every request.

```bash
zaproxy
```

![OWASP ZAP by Checkmarx 2.17.0 launching](./lab4-screenshots/07-zap-launching.png)

*Figure 9: ZAP 2.17.0 launching.*

![ZAP's Quick Start welcome screen, with Automated Scan and Manual Explore options](./lab4-screenshots/08-zap-welcome-screen.png)

*Figure 10: Manual Explore was chosen over Automated Scan so that specific flows (search, login) could be driven by hand.*

![Manual Explore screen configured to launch Firefox proxied through ZAP](./lab4-screenshots/09-zap-manual-explore-setup.png)

*Figure 11: Manual Explore configured to launch Firefox as the browser.*

**A setup mistake, and the fix:** the target URL was first entered as `127.0.0.1:13000` (an extra digit) instead of `127.0.0.1:3000`.

![ZAP error: connection refused to 127.0.0.1:13000](./lab4-screenshots/10-zap-wrong-port-13000-error.png)

*Figure 12: `HttpHostConnectException: Connection refused`. Nothing listens on port 13000. This was corrected to port 3000.*

![Juice Shop loading correctly through ZAP's proxy at the correct port, 3000](./lab4-screenshots/11-juiceshop-correct-port-3000.png)

*Figure 13: Juice Shop loads correctly through ZAP at port 3000.*

The application was then explored by hand to generate traffic for ZAP:

1. **Baseline functional test:** a normal search term (`apple`) to confirm search works before trying anything unusual.

   ![Search results for "apple" returning expected products](./lab4-screenshots/12-baseline-search-apple.png)

   *Figure 14: Normal search behaviour.*

2. **Login page:** navigated to `/#/login`, which generates traffic against the authentication flow.

   ![Login page loaded at /#/login](./lab4-screenshots/13-login-page-navigated.png)

   *Figure 15: Login page reached.*

ZAP's **History** tab recorded every request, including internal REST API calls that are not visible from the UI:

![ZAP History tab showing requests after the port fix, including REST config endpoints](./lab4-screenshots/14-zap-history-after-fix.png)

![Further ZAP History entries revealing REST API endpoints like /api/Challenges and /rest/products/search](./lab4-screenshots/15-zap-history-rest-api-endpoints.png)

*Figures 16 and 17: The History log reveals backend endpoints such as `/rest/admin/application-version`, `/rest/admin/application-configuration`, `/api/Challenges?name=Score...`, `/api/Quantitys/` and `/rest/products/search?q=`. This is useful attack-surface information before any payload is sent.*

### Activity 4: Hidden file / directory discovery (ZAP Sites tree)

ZAP's **Sites** tree, which organizes every discovered URL into folders, was reviewed for well-known footprinting targets.

![ZAP Sites tree showing robots.txt, sitemap.xml, and an /ftp directory under the target](./lab4-screenshots/24-zap-sites-robots-sitemap-ftp.png)

![ZAP Sites tree showing the /api, /rest, and /ftp folders directly under 127.0.0.1:3000](./lab4-screenshots/25-zap-sites-api-rest-ftp-tree.png)

*Figures 18 and 19: The tree lists `robots.txt`, `sitemap.xml` and a top-level `/ftp` folder alongside `/api` and `/rest`. Whether each entry really exists had to be confirmed by requesting it directly, which is Activity 5.*

### Activity 5: Direct retrieval of discovered files

```bash
curl http://127.0.0.1:3000/robots.txt
curl http://127.0.0.1:3000/sitemap.xml
curl http://127.0.0.1:3000/ftp/
```

![Terminal output of curl against robots.txt and sitemap.xml](./lab4-screenshots/26-curl-robots-sitemap.png)

*Figure 20a: `robots.txt` returns `Disallow: /ftp`, and the `sitemap.xml` request returns the app's HTML front page instead of a sitemap.*
 

| Request | Result | Interpretation |
|---------|--------|----------------|
| `/robots.txt` | `User-agent: *` / `Disallow: /ftp` | The owner is trying to hide `/ftp` from crawlers. Listing a path in `robots.txt` advertises it to an attacker. |
| `/sitemap.xml` | Returns the Angular app's `index.html`, **not** a sitemap | Juice Shop serves its front page for unknown paths, so **no real sitemap exists**. ZAP's Sites tree entry was a false positive from the request itself. |
| `/ftp/` | **Directory listing with no authentication**, 11 entries | See Finding 1. |

Entries returned by `/ftp/`:

```
quarantine/                 (directory)
acquisitions.md             909 bytes
announcement_encrypted.md   369237 bytes
coupons_2013.md.bak         131 bytes
eastere.gg                  324 bytes
encrypt.pyc                 573 bytes
incident-support.kdbx       3246 bytes
legal.md                    3047 bytes
package-lock.json.bak       750353 bytes
package.json.bak            4263 bytes
suspicious_errors.yml       723 bytes
```

curl also printed `(18) end of response with 59 bytes missing`, meaning the server closed the connection slightly early. The listing appears complete, but the last few bytes of the response were truncated.

---

## Findings & Evidence

### Finding 1: Unauthenticated directory listing at `/ftp/` (found manually, not by ZAP)

| | |
|---|---|
| **Severity (my assessment)** | High |
| **CWE** | 548 (Directory Listing), 530 (Exposure of Backup File) |
| **Found by** | Activities 4 and 5 |

**Evidence:** `curl http://127.0.0.1:3000/ftp/` (Figure 20b) returns a browsable listing with no login. It includes `incident-support.kdbx` (a KeePass password database), `.bak` copies of `package.json` and `package-lock.json`, `encrypt.pyc`, and documents such as `acquisitions.md` and `legal.md`.
**Impact:** Anyone who can reach the site can enumerate these files. Backups reveal the dependency list and versions (useful for finding known vulnerabilities), and a password vault is a direct target for offline cracking. I only listed the directory. I did not download or open the files.
**Remediation:** Disable directory listing, remove backup and vault files from the web root, and require authentication for anything that must be served. `robots.txt` is not an access control.

### Passive scan overview (ZAP)

Without sending any attack payloads, ZAP's passive scanner flagged **18 alert types** purely from normal browsing:

![ZAP Alerts tab listing all 18 passive-scan findings](./lab4-screenshots/16-zap-alerts-list-18-findings.png)

*Figure 21: The full alert list.*

| Risk | Alert (instances) | Checked against its URL? |
|------|-------------------|--------------------------|
| Medium | Content Security Policy (CSP) Header Not Set (3) | Yes, on target (Finding 2) |
| Medium | Cross-Domain Misconfiguration (systemic) | No |
| Medium | Missing Anti-clickjacking Header | Yes, on target (Finding 3) |
| Medium | Session ID in URL Rewrite (systemic) | No |
| Medium | Sub Resource Integrity Attribute Missing (2) | No |
| Medium | Vulnerable JS Library (2) | No |
| Low | Cookie without SameSite Attribute (2) | Partly: instances seen are on `exploit-db.com` |
| Low | Cross-Domain JavaScript Source File Inclusion (2) | No |
| Low | Private IP Disclosure | No |
| Low | Server Leaks Version Information via "Server" header | Yes, **off target** (`google-analytics.com`) |
| Low | Strict-Transport-Security Header Not Set | No |
| Low | Timestamp Disclosure - Unix (4) | No |
| Low | X-Content-Type-Options Header Missing (4) | No. The root page does send `nosniff` (Figure 8), so these come from other URLs |
| Informational | Information Disclosure - Suspicious Comments (8) | Yes, partly on target (Finding 4) |
| Informational | Modern Web Application (2) | No |
| Informational | Re-examine Cache-control Directives | No |
| Informational | Retrieved from Cache | No |
| Informational | Session Management Response Identified | No |

Only the alerts marked "Yes" were checked against their reported URLs, so the rest should be treated as unconfirmed leads.

### Finding 2: Content Security Policy (CSP) Header Not Set

| | |
|---|---|
| **Risk** | Medium |
| **Confidence** | High |
| **CWE / WASC** | 693 / 15 |
| **Instances** | `GET http://127.0.0.1:3000/` (target), `POST .../socket.io/` (target), `GET https://www.exploit-db.com/...` (off target) |

![Detail panel for the CSP Header Not Set alert](./lab4-screenshots/17-alert-csp-header-not-set.png)

*Figure 22: The alert detail, selected on the target's root URL.*

**Evidence:** The response from `http://127.0.0.1:3000/` has no `Content-Security-Policy` header, confirmed independently by `curl -I` (Figure 5) and the raw response in Figure 8.
**Impact:** Without CSP the browser has no server-declared limit on which script, style or frame sources it trusts, which weakens defense in depth against XSS and data injection.
**Remediation:** Set an appropriate `Content-Security-Policy` header on the web or application server.

### Finding 3: Missing Anti-clickjacking Header (scope-limited)

| | |
|---|---|
| **Risk (ZAP)** | Medium |
| **Confidence** | Medium |
| **CWE / WASC** | 1021 / 15 |

![Detail panel for the Missing Anti-clickjacking Header alert](./lab4-screenshots/18-alert-missing-anticlickjacking.png)

*Figure 23: The alert was raised on `POST http://127.0.0.1:3000/socket.io/?EIO=4&transport=polling...`, not on the main page.*

**Evidence:** The only on-target instance is the socket.io polling endpoint. The main page response carries `X-Frame-Options: SAMEORIGIN` (Figure 8).
**Impact:** The alert is technically valid, but the practical clickjacking risk is low, because the endpoint returns non-HTML transport data and the actual app pages are protected.
**Remediation:** Setting `X-Frame-Options` or a CSP `frame-ancestors` directive on all responses would clear the alert.
**Note:** An earlier draft of this report said the header was missing on the app in general. That was wrong, and is corrected here.

### Finding 4: Information Disclosure: Suspicious Comments

| | |
|---|---|
| **Risk** | Informational |
| **Instances** | 8 |

![Detail panel listing 8 instances of the Suspicious Comments alert, including Juice Shop's own JS bundles](./lab4-screenshots/20-alert-suspicious-comments.png)

*Figure 24: Instances of the alert.*

**Evidence:** Three of the 8 instances are in Juice Shop's own compiled bundles (`chunk-ChpS9ZCw.js`, `chunk-DUxhVIAN.js`, `main.js`), not only in third-party scripts.
**Impact:** Developer comments left in production JavaScript can leak implementation details or hints. Several official Juice Shop challenges are about exactly this kind of leftover artifact.
**Remediation:** Strip comments from production builds in the minification pipeline.

### Finding 5: `robots.txt` discloses a sensitive path

`robots.txt` contains `Disallow: /ftp`, which points straight at the exposed directory in Finding 1 (Figure 20a). Severity: Low as a finding on its own, but it is the signpost that led to Finding 1.

---

## Limitations / Interpretation

- **Mostly passive results.** The ZAP findings come from the passive scanner analyzing normal browsing. No adversarial payloads (SQL injection, XSS, authentication bypass) were sent, and the Automated/Active Scan was not used (Figure 10). The active elements of this lab are the Nmap scans, the `curl` requests and the manual file discovery. The listed vulnerabilities are therefore observed weaknesses, not demonstrated exploits.
- **Scope was not isolated to the target.** ZAP proxied the whole browser session, so several alerts were raised against third-party domains such as `google-analytics.com`, `fonts.googleapis.com`, `consent.cookiebot.com` and `exploit-db.com` (the last from an unrelated open tab).

  ![Server Leaks Version Information alert raised against google-analytics.com](./lab4-screenshots/19-alert-server-leaks-version-offtarget.png)

  *Figure 25: "Server Leaks Version Information" was raised against `https://www.google-analytics.com/analytics.js`, not Juice Shop.*

  ![ZAP Sites tree showing external domains mixed in alongside the target and the earlier mistaken port](./lab4-screenshots/21-zap-sites-scope-mixing.png)

  *Figure 26: External domains mixed into the Sites tree. The "18 alerts" count therefore overstates the findings against Juice Shop, which is why the table above records which alerts were verified.*
- **Only some alerts were verified.** Findings 2–4 were checked against their URLs. The remaining alerts in the table are leads that were not individually confirmed.
- **False positive found.** ZAP's Sites tree suggested a `sitemap.xml`, but a direct request showed the app only returns its front page for that path (Activity 5).
- **Anti-clickjacking was initially over-reported.** The alert applies to the socket.io endpoint only, as explained in Finding 3.
- **Files in `/ftp/` were listed, not retrieved.** I did not download or analyze their contents, so what they actually contain is not assessed here.
- **Loopback scan.** Nmap ran against `127.0.0.1`, so it reflects Docker's published ports, not remote exposure.
- **Truncated response.** curl reported `(18) end of response with 59 bytes missing` on the `/ftp/` request, so the final bytes of that response are missing.
- **A configuration mistake cost one step.** Entering port `13000` instead of `3000` (Figure 12) produced a connection error. It was caught from the error message, and is a reminder that "no alerts" can mean the scan never reached the target.

---

## Conclusion

Using five distinct active footprinting techniques against a locally hosted Juice Shop, I confirmed a single exposed service on port 3000, collected header and fingerprint information, mapped internal REST endpoints, and found an unauthenticated `/ftp/` directory listing that exposes backups and a password vault. ZAP's passive scan added 18 alert types, but checking them against their URLs showed that some belong to third-party domains and some (such as the clickjacking alert) are narrower than they first appear. The next step would be an authenticated or active scan to move from observed weaknesses to demonstrated exploitation.
