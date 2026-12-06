# Security Policy

WKrawler is a forensic collection tool. It handles sensitive data, and the integrity of the evidence it produces matters, so we take security reports seriously.

## Supported versions

Only the latest code on the `main` branch receives fixes. There are no tagged releases yet.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private reporting instead:

1. Go to the **Security** tab of this repository.
2. Click **Report a vulnerability**.
3. Describe the problem and, if you can, how to reproduce it.

We will answer as soon as we can, tell you whether we accept the report, and credit you in the fix if you want.

## What is in scope

- Ways to **bypass or fool the integrity checks**: for example, changing evidence without `verify_case.py` noticing, forging the manifest, the Ed25519 signature or the RFC 3161 timestamp.
- Leaks of the **real IP or DNS queries** when `--tor` is used.
- Exposure of the **private signing key** (for example, written inside the evidence folder or with loose permissions).
- Command injection, path traversal or unsafe file handling when the tool processes content from a target (pages, attachments, cookies, EXIF data).
- Crashes or resource exhaustion caused by a malicious page or file.

## What is out of scope

- Findings that need a modified copy of the source code or access to the machine that runs WKrawler.
- Accuracy limits of the extractors (false positives or negatives), which are documented in the README. Those are welcome as normal issues.
- Problems in third-party tools that WKrawler only calls (cURL, Tor, ExifTool, tcpdump, OpenSSL, Chromium). Please report them to their own projects.
- Use of WKrawler against targets you are not authorized to investigate. See the legal and ethical notice in the README.

## Handling test data

The lab in `benchmarks/lab/` is synthetic. If you share a case folder to reproduce a problem, remove any real evidence from it first.
