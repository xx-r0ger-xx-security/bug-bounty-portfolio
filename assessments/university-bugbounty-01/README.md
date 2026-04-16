# Security Assessment — Large University (Bug Bounty)

**Engagement type:** Authorized Bug Bounty Program  
**Scope:** All public-facing domains and subdomains operated by the organization  
**Recon surface:** ~720 subdomains enumerated, ~207 live hosts probed  
**Assessment date:** April 2026  
**Tester:** xx-r0ger-xx  

---

## Summary

Full WSTG-INFO and WSTG-CONF pass over ~207 live hosts. 12 findings logged; 9 downgraded after manual verification (nuclei false positives and gated endpoints), 3 confirmed reportable.

| Severity | Logged | Reportable |
|----------|--------|------------|
| Critical | 1 | 0 |
| High | 6 | 1 |
| Medium | 5 | 2 |
| Low | 0 | 0 |
| Info | 0 | 0 |
| **Total** | **12** | **3** |

---

## Methodology

### Phase 1 — Recon (WSTG-INFO)

```
subfinder -d [target] -all -o subdomains.txt
httpx -l subdomains.txt -sc -title -server -o live.txt
nuclei -l live.txt -t technologies/ -t exposures/ -t misconfigs/ -o nuclei-raw.txt
```

**Output:** 720 subdomains → 207 live hosts with status codes, titles, and server banners.

### Phase 2 — Manual Verification (WSTG-CONF)

Every nuclei finding and anomalous httpx result was manually tested with curl before being logged. This step downgraded 9 of 12 initial findings — several nuclei hits were on landing pages or login-gated endpoints that did not represent actual attack surface.

**Verification pattern:**
```bash
# Auth check — does gated content actually require auth?
curl -sI https://[target]/[path] | grep -i "www-auth\|location\|x-frame"

# Version disclosure — is the version reachable unauthenticated?
curl -sk https://[target]/api/system/status

# Subdomain takeover — is the hosting slot actually unclaimed?
nslookup [subdomain]
curl -sk https://[subdomain]/ | grep -i "not found\|unclaimed"
```

---

## Confirmed Findings

### F-01 — Subdomain Takeover (High)

**Type:** Subdomain Takeover  
**CWE:** CWE-350  

**Summary:**  
Two subdomains had dangling DNS A records pointing to a third-party shared hosting provider where no site was configured. The hosting provider's "Website Not Found" page was served, confirming the hostnames were unclaimed. An attacker who registers an account with the hosting provider and claims either hostname gains full control of content served under the organization's trusted domain.

**Subdomain names were especially dangerous for social engineering** — names implied internal staff-facing systems (`intranet`, `manage`), increasing the likelihood that phishing targets would enter credentials without suspicion.

**Attack chain:**
1. DNS A record resolves to third-party hosting provider IP
2. No site is configured at that IP for the hostname
3. Attacker registers hosting account, claims hostname
4. Attacker serves arbitrary content under trusted org domain
5. Potential: phishing login clones, session cookie theft (if cookies scoped to parent domain), reputational damage

**Verification:**
```bash
nslookup [subdomain-1]       # → third-party hosting IP
nslookup [subdomain-2]       # → same third-party hosting IP
curl -sk https://[subdomain-1]/ | grep -i "not found"   # → "Website Not Found – [Provider]"
curl -sk https://[subdomain-2]/ | grep -i "not found"   # → "Website Not Found – [Provider]"
```

**Remediation:** Remove dangling A records immediately. Conduct a periodic audit of all DNS records pointing to third-party hosting platforms (shared hosts, Netlify, GitHub Pages, Heroku, etc.) — any record where no site is claimed should be deleted.

---

### F-02 — NTLM/SPNEGO Windows Authentication Exposed on Public Internet (Medium)

**Type:** Misconfiguration  
**CWE:** CWE-287  

**Summary:**  
Six internet-facing IIS/10.0 hosts issued NTLM and/or Kerberos (Negotiate) authentication challenges to unauthenticated public internet clients. Windows Integrated Authentication (WIA) is designed for internal domain-joined networks. Exposing it to the public internet creates an NTLM relay and hash capture attack surface. One host additionally disclosed its SharePoint version via a response header.

**Affected hosts:** 6 IIS/10.0 servers (intranet portal, resource management system, UAT environment, space data system, 2× SharePoint instances)

**Attack chain:**
1. Attacker causes a victim's browser to make a request to any of the 6 hosts (XSS, malicious link, email tracking pixel)
2. Browser automatically responds to NTLM challenge with NTLMv2 hash
3. Attacker captures NTLMv2 hash for offline cracking (Hashcat)
4. Alternatively: attacker relays captured credentials to other internal services accepting NTLM auth
5. Bonus: NTLM Type 2 challenge messages leak internal NetBIOS domain name and computer name

**Verification:**
```bash
curl -sI https://[host]/ | grep -i "www-auth\|server"
# Returns:
# HTTP/1.1 401 Unauthorized
# Server: Microsoft-IIS/10.0
# WWW-Authenticate: Negotiate
# WWW-Authenticate: NTLM
```

**Remediation:**
- Place all six hosts behind VPN or WAF with IP allowlisting (on-campus + VPN ranges only)
- If public access required: migrate to SAML 2.0 or OIDC via the organization's existing identity provider
- Suppress `MicrosoftSharePointTeamServices` response header to prevent version disclosure

---

### F-03 — End-of-Life CMS Installation (Medium)

**Type:** Outdated Software  
**CWE:** CWE-1104  

**Summary:**  
A digital repository site was running Drupal 7, which reached official end-of-life on 5 January 2025. The Drupal Security Team no longer issues security advisories or patches for Drupal 7. The CMS version was confirmed via the HTML meta generator tag. The site hosted a complex Islandora digital repository platform with multiple contrib modules, adding attack surface beyond Drupal core. While some hardening was in place (blocked CHANGELOG.txt, xmlrpc.php, update.php, admin paths), the underlying CMS is unpatched and will remain so permanently.

**Known unpatched CVEs applicable to this installation:**

| CVE | Description | CVSS |
|-----|-------------|------|
| CVE-2018-7600 | Drupalgeddon 2 — Remote Code Execution | 9.8 |
| CVE-2018-7602 | RCE (follow-on to Drupalgeddon 2) | 9.8 |
| CVE-2019-6340 | REST API RCE via serialized data | 9.8 |

**Verification:**
```bash
curl -sk https://[target]/ | grep -i generator
# Returns: <meta name="Generator" content="Drupal 7 (http://drupal.org)" />

curl -sI https://[target]/
# Server: nginx
# Via: 1.1 varnish-v4
# Strict-Transport-Security: max-age=31536000; includeSubDomains
```

**Islandora attack surface:** Islandora is a Fedora-based digital repository platform. Its modules expose REST endpoints and Solr query interfaces that have historically had CVE histories independent of Drupal core.

**Remediation:**
- Migrate to Drupal 10 or 11 (Drupal provides migration tooling via the Migrate API, with Islandora-specific upgrade paths)
- Short-term: WAF rules targeting known Drupal 7 exploit patterns as a compensating control
- Bridge option: Drupal 7 Extended Security Support (D7ES) via a commercial vendor while migration is planned

---

## Downgraded Findings

9 of 12 initial findings were downgraded after manual verification. The pattern here is worth documenting — automated scanning tools regularly overstate severity because they fingerprint landing pages, not actual application state.

| Initial Finding | Initial Severity | Final | Reason |
|----------------|-----------------|-------|--------|
| Database admin panel (phpMyAdmin) | Critical | Low | `/phpmyadmin/` returns 401 with domain auth required — nuclei fingerprinted landing page HTML referencing phpMyAdmin, not the actual interface. Residual: landing page discloses internal DB hostnames. |
| Code quality platform (SonarQube) | High | Info | Version exposed without auth (`/api/system/status`), but project listing API returns empty — anonymous project access disabled. Not reportable alone. |
| ITSM platform (ServiceNow build) | High | Low | HTTP 200 is the login page, not the full app. REST API returns 401. No unauthenticated access. Residual: internet-exposed dev/build instance increases credential stuffing surface. |
| Java app server manager (Tomcat) | High | Info | `/manager/html` returns 403 on both prod and test hosts. No RCE path. Default landing page confirms server is running but no exploitable access. |
| Notebook platform (JupyterHub) | High | Low | Root URL is a static nginx index page, not JupyterHub. Actual instances at subpaths redirect to login. Hub API root returns version (4.0.2) without auth — all other endpoints 403. |
| Source control (GitLab) | Medium | Info | Registration disabled, public projects disabled, all explore paths redirect to sign-in. Fully locked down. |
| Research data directory | Medium | Low | Open directory listing confirmed, but hostname implies intentional public data sharing (research datasets). No credentials or config files found. |
| API gateway error disclosure | Medium | Info | SOAP XML fault body is standard CA/Layer7 policy format — no stack traces, no internal hostnames. Expected behavior. |
| API management portals (Azure APIM) | Medium | Info | Both prod and pre-prod portals return "content not yet published." No API catalog, no products, no routes accessible. |

**Key lesson:** Automated scanner results require manual verification before logging. In this engagement, 75% of initial findings were false positives or non-exploitable exposures. Verify auth gates, check actual API responses (not just status codes), and confirm hosting platform ownership before claiming subdomain takeover.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| subfinder | Passive + active subdomain enumeration |
| httpx | Live host probing — status codes, titles, server banners, tech fingerprinting |
| nuclei | Template-based vulnerability scanning (technologies, exposures, misconfigs) |
| ffuf | Directory and path fuzzing on 403/interesting targets |
| curl | Manual verification of all nuclei findings |
| nslookup / dig | DNS resolution verification for subdomain takeover |
| nmap | Port scanning on identified IP ranges |

---

## References

- [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/)
- [HackerOne — Subdomain Takeover Guide](https://www.hackerone.com/application-security/guide-subdomain-takeovers)
- [Drupal 7 EOL Announcement — PSA-2023-06-07](https://www.drupal.org/psa-2023-06-07)
- [CWE-350](https://cwe.mitre.org/data/definitions/350.html) — Reliance on Reverse DNS Resolution for a Security-Critical Action
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html) — Improper Authentication
- [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html) — Use of Unmaintained Third Party Components
