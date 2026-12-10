# PhishTrace — Offline Email Triage

`BLUE TEAM / EMAIL SECURITY / PYTHON`

PhishTrace combines an original phishing case study with a dependency-free offline email triage CLI. It extracts reviewable evidence without opening links, contacting reputation services, executing attachments or assigning a phishing verdict.

## Quick start

Python 3.9+; no third-party dependencies.

```bash
python triage_email.py examples/synthetic.eml
python -m unittest -v
```

Use synthetic or explicitly authorized evidence. JSON output contains defanged sender and URL hostnames, reported authentication outcomes (not independently verified), attachment sizes and SHA-256 hashes, and review notes. It deliberately omits raw email body, addresses, URL paths and query parameters, and attachment filenames. Output may still contain sensitive hostnames or hashes; review before sharing.

## Investigation boundaries

- SPF none is not SPF fail. Authentication-Results headers may be forged; establish trusted gateway provenance separately.
- A sender-domain mismatch is a lead, not proof of phishing. Exact domain comparison is not organizational-domain alignment.
- Link extraction is limited to HTTP(S) text and selected HTML attributes; nested message/container attachments and all obfuscation methods are not comprehensively analyzed.
- SHA-256 identifies bytes, not maliciousness. No live enrichment, attachment detonation, or automated blocking occurs.
- Maximum input size: 5 MiB. Process untrusted email in an approved isolated environment.

## Original investigation

`BLUE TEAM / EMAIL SECURITY / THREAT INVESTIGATION`

Internship Task 2 Submission  
Candidate: Abinesh S   
Date of Analysis: August 6, 2025  

## Executive summary

This document presents a comprehensive forensic analysis of a real-world phishing email impersonating a solar panel installer. The email exhibits multiple threat indicators including email spoofing, absence of a positive SPF authentication result, content-based social engineering, and URL redirection to potentially malicious tracking domains. This assessment provides both technical and behavioral analysis, as would be performed in a Security Operations Center (SOC) environment.


✉️ Email Metadata and Envelope Details

| Field               | Value                                                                 |
|--------------------|------------------------------------------------------------------------|
| From           | [redacted]@appjj[.]serenitepure[.]fr                                     |
| Reply-To       | [redacted]@aichakandisha[.]com                                                |
| Sender IP      | 57[.]128[.]69[.]202                                                         |
| Return-Path    | [redacted]@dturm[.]de                                                       |
| Subject        | =?UTF-8?B?8J+Uiw==?= Zonnepanelen voor een goede prijs                |
| Date           | Wed, 6 Augest 2025 04:56:15 +0000                                     |
| SPF Result     | None (no SPF result establishing authorization)                                         |
| Authentication | dkim=none, dmarc=none, compauth=fail                                  |


 🔎 Key Phishing Indicators

| Indicator                     | Description                                                                 |
|-------------------------------|-----------------------------------------------------------------------------|
| 1. Spoofed sender domain  | The domain `serenitepure[.]fr` is not associated with any known solar provider.   |
| 2. Reply-To mismatch    | Email replies are directed to `aichakandisha[.]com`, a completely unrelated domain. |
| 3. SPF result absent | SPF none is not equivalent to SPF fail.                    |
| 4. Suspicious URLs        | CTA links point to `go[.]nltrck[.]com`, a tracking host requiring reputation and redirect validation.          |
| 5. Social engineering     | Uses urgency: "Wacht daarom niet langer..." (Don't wait any longer...)          |
| 6. Lack of personalization | No name, generic greeting, broad targeting language.                           |
| 7. Grammar issues         | Misspellings such as "aanbiederes" and broken Dutch syntax.                     |
| 8. Poor branding          | No logos, legitimate signatures, or verification badges.                        |



🧠 Behavioral & Content Analysis

The content is emotionally manipulative, targeting homeowners' anxiety about rising energy prices. It presents a false solution (solar panel offers) and directs users to click on a button leading to a third-party tracker:

> Link Preview:** `hxxp://go[.]nltrck[.]com/[redacted]`

The structure mimics legitimate marketing campaigns but lacks opt-out links, privacy notices, or proper regulatory compliance.


🧰 Threat Intelligence and IOC Summary

- Sender IP: 57[.]128[.]69[.]202  
- Suspicious Domain: `aichakandisha[.]com`  
- Tracking URL: `go[.]nltrck[.]com`  
- Authentication: SPF, DKIM and DMARC reported as none; composite authentication reported fail  

These indicators align with known tactics in phishing campaigns categorized under:  
- MITRE ATT&CK T1566.002 — Spearphishing Link (candidate mapping; not proof of targeted delivery)


Recommended Actions (SOC Perspective)

| Action Item                                 | Description                                                    |
|---------------------------------------------|--------------------------------------------------------------- |
| **Report and block sender IP**              | Validate reputation, ownership and business impact before blocking.|
| **Add domain to watchlist**                 | Monitor `aichakandisha[.]com` and `nltrck[.]com` in threat feeds.  |
| **Educate users on language red flags**     | Conduct phishing simulations using similar email structures.   |
| **Review URL redirect behavior**            | Use approved isolated analysis or passive intelligence; do not open the link directly. |



🌐 Tools and Methodologies Used

- Manual Email Header Inspection  
- SPF/DKIM/DMARC Validation  
- WHOIS and DNS Lookups  
- Behavioral Analysis of Email Body  
- MITRE ATT&CK Mapping  
- URL Hover and Threat Intelligence Lookups  



📘 Conclusion

This email is a sophisticated example of phishing using low-fidelity spoofing and social engineering. While not overly complex, it exploits user trust and economic pressure to drive action. Detection required correlating technical metadata with behavioral cues. Proper security controls and employee training are critical to identifying and mitigating such threats.

Submission Prepared For: Cybersecurity Internship - Task 2  
Prepared By:** Abinesh S 


> Historical internship case study. Indicators are investigative leads, not proof of current malicious reputation. The current raw-email example has been replaced with a synthetic fixture. The original case-study conclusions are historical. No live indicators were revalidated in this documentation update.
