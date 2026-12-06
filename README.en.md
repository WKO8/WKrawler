# WKrawler

🇧🇷 [Português](README.md) | 🇺🇸 English

A web evidence collector for digital forensics (DFIR) and open-source intelligence (OSINT). It works on regular websites, the deep web and `.onion` services on the Tor network.

The idea is simple. You point WKrawler at a target you are authorized to investigate, and it gives you back a case folder that **anyone else can check later**. Every page, attachment and network trace goes into a hash manifest. The manifest is signed with Ed25519 and gets an RFC 3161 timestamp. Along the way, it also extracts what investigators usually look for: civil IDs, crypto wallets, emails, phone numbers, PGP/SSH keys, password hashes, `.onion` addresses and more.

The project follows the **ISO/IEC 27037:2012** guidelines (identification, collection, acquisition and preservation of digital evidence). This does not make it a "legal validity certificate". See the note right below.

<p align="center">
  <img src="assets/screenshots/term_crawl.png" alt="WKrawler running against the local lab" width="85%">
</p>

---

## Before you use it: two important notes

About legal validity, WKrawler is a technical support tool. No software can guarantee, by itself, that evidence will be accepted in court. That depends on the chain of custody (in Brazil, arts. 158-A to 158-F of the Code of Criminal Procedure), on the report of a qualified expert and on due process. What the tool does is provide the technical safeguards (hashes, a real cURL trace, a signature, a timestamp and provenance metadata) so the collection can be audited and reproduced.

About responsible use, WKrawler collects content from public networks and `.onion` services and extracts potentially sensitive data. Use it only on targets you are legally authorized to investigate: formally authorized forensic work and investigations, academic research in a controlled environment, or your own systems. Follow the LGPD (the Brazilian data protection law) and the terms of use of the services you access. The authors are not responsible for misuse.

---

## Contents

- [What it does](#what-it-does)
- [Installation](#installation)
- [First collection](#first-collection)
- [Usage examples](#usage-examples)
- [Command-line options](#command-line-options)
- [What a collection produces](#what-a-collection-produces)
- [Verifying a case](#verifying-a-case)
- [What it extracts](#what-it-extracts)
- [WKrawler Experimental Forum (FEWK)](#wkrawler-experimental-forum-fewk)
- [Measured results](#measured-results)
- [Known limitations](#known-limitations)
- [Architecture and internals](#architecture-and-internals)
- [Tests](#tests)
- [Reproducing the measurements](#reproducing-the-measurements)
- [License](#license)

---

## What it does

The default engine (`native`) gives you a real network trace. It uses the system `curl` binary with `--trace-ascii` and `--trace-time`, so the network log in the case folder is exactly what cURL wrote, not text built afterwards. For sites that only show their content after running JavaScript, there is the `spa` engine, based on Chromium (Playwright).

Tor is used without DNS leaks when you pass `--tor`. WKrawler starts several Tor instances, uses SOCKS5h (names are resolved on the Tor side) and rotates circuits during the collection. Before it starts, it runs an exit check against the Tor Project API and saves the result in `metadata.json`, to show that the real IP of the workstation was not exposed.

Integrity is protected in three layers. First, the SHA-256 and SHA-512 hashes of each file are computed while the file is written. Then the `integrity.sha256` manifest gets an **Ed25519** signature. Finally, it gets an **RFC 3161** timestamp from an external authority (TSA), which proves *when* the manifest existed. The private key that WKrawler generates is written **outside** the evidence folder, so whoever receives the package does not receive the key with it.

The provenance of the collection is saved in `metadata.json`. It holds the exact command that was run, the case and examiner data (if you provide them), the SHA-256 hash of the WKrawler source code, the versions of Python, cURL, ExifTool, Tor and tcpdump, and the NTP sync state of the clock.

In the field, you can also take full-page screenshots (`--capture-screenshot`) as a visual record and capture raw packets with `tcpdump` (`--pcap`). Attachments are downloaded together with their full ExifTool metadata (`.exif.json`), and binary files that arrive disguised as HTML pages (PDF, images, ZIP, GZIP, ELF, TIFF) are rejected. Reports come out as TXT and as an Excel workbook (`.xlsx`) with 5 tabs.

---

## Installation

### Directly on your machine

WKrawler was developed and tested on **Linux**. You need **Python 3.11+** and a few system programs (for Windows, see the section below):

```bash
# Debian / Ubuntu
sudo apt install tor curl libimage-exiftool-perl tcpdump   # tcpdump is only for --pcap

# macOS
brew install tor exiftool
```

Then the Python environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# only if you use --engine spa or --capture-screenshot
python -m playwright install --with-deps chromium
```

### With Docker

If you prefer an isolated and reproducible environment, with nothing to install except Docker:

```bash
docker build -t wkrawler .

docker run --rm -v "$(pwd)/reports:/app/reports" wkrawler \
  http://example1234567890abcdef.onion 2 --tor \
  --case-id "IPL-2026/001" --investigator-name "Examiner Doe" \
  --badge-id "12345" --agency "Forensic Police" --capture-screenshot
```

The image already includes cURL, Tor, ExifTool, tcpdump and the Playwright Chromium. Keep in mind that the generated private key stays inside the container, unless you mount a volume and use `--key-dir` (see [Private key storage](#private-key-storage)).

### On Windows

The easiest way on Windows is to use the same Linux environment the tool was tested in, in one of two ways. The first is **Docker Desktop** with the WSL2 backend: after `docker build -t wkrawler .`, the collection command is the same as in the previous section, only the volume mount changes to match your terminal (`-v "${PWD}/reports:/app/reports"` in PowerShell, `-v "%cd%/reports:/app/reports"` in `cmd`). The second is to install **WSL2 with Ubuntu** and follow the Debian/Ubuntu steps above inside it. In both cases, `--pcap` and timestamp verification work as they do on Linux.

You can also try to run it directly on Windows, but this was **not tested**. The code calls `curl`, `tor`, `openssl` and `exiftool` by name, so in principle you only need them on your `PATH`: Windows 10/11 already ships `curl.exe`, Tor can come from the Tor Expert Bundle, ExifTool from the official site (exiftool.org) and OpenSSL, for example, from Git for Windows. The Python environment is created with `py -m venv .venv` and activated with `.venv\Scripts\activate`, and the rest of the installation is the same. There are known limits in this mode: `--pcap` depends on `tcpdump`, which does not exist on Windows; the clock sync check uses `timedatectl` and `chronyc`, so `metadata.json` will record the state as not verified; and step 3 of `verify_case.py` looks for the certificate bundle in Linux paths, so outside Linux (this also applies to macOS) it may not find the TSA certificate chain. The generated private key goes to `%LOCALAPPDATA%\WKrawler\keys`, or to the folder given in `--key-dir`. For a forensic job where full verification matters, prefer Docker or WSL2.

---

## First collection

The safest way to try it is against the synthetic lab that comes with the repository (no real data, no external network):

```bash
# terminal 1: start the test forum at http://127.0.0.1:8099
python benchmarks/lab/run_lab.py --port 8099 --no-tor

# terminal 2: collect, with depth 2 and screenshots
python main.py http://127.0.0.1:8099/ 2 --capture-screenshot
```

When it finishes, the folder `reports/127_0_0_1_8099_<date>/` will have everything described in [What a collection produces](#what-a-collection-produces). To check it:

```bash
python verify_case.py reports/127_0_0_1_8099_<date>
```

The console messages of the tool are in Portuguese, as in the screenshots below.

<p align="center">
  <img src="assets/screenshots/term_verify.png" alt="Output of verify_case.py: all three steps passed" width="85%">
</p>

---

## Usage examples

**`.onion` service with case data and screenshots**
```bash
python main.py http://example1234567890abcdef.onion 2 --tor \
  --case-id "IPL-2026/001" --investigator-name "Examiner Doe" \
  --badge-id "98765-PC" --agency "Forensic Police" \
  --capture-screenshot --keywords "fraud,document,contact"
```

**Large forum, with more parallelism**
```bash
python main.py http://example1234567890abcdef.onion 3 --tor \
  --concurrency 8 --parser-concurrency 6 --download-concurrency 8 --hasher-concurrency 4
```

**Site that depends on JavaScript**
```bash
python main.py https://example.com 2 --engine spa --tsa-url http://timestamp.digicert.com
```

**With raw traffic capture** (you need permission to run `tcpdump`)
```bash
python main.py https://example.com 2 --pcap --pcap-interface eth0
```

### Private key storage

When you do not pass `--sign-key`, WKrawler generates an Ed25519 key and writes the private part outside the evidence folder, in `<case>_ed25519_private.pem` (permission 0600, without overwriting an existing file). The folder is chosen in this order:

1. `--key-dir`
2. the `WKRAWLER_KEY_DIR` environment variable
3. the user data folder: `$XDG_DATA_HOME/wkrawler/keys` (or `~/.local/share/wkrawler/keys`) on Linux and macOS; `%LOCALAPPDATA%\WKrawler\keys` on Windows.

In real forensic work, the recommended way is to keep the key on removable media or a cryptographic device and pass it with `--sign-key`:

```bash
python main.py https://example.com 2 --key-dir /media/examiner/token/keys
```

---

## Command-line options

Usage: `python main.py URL [depth] [options]`. The default depth is 2.

| Option | What it does |
| :--- | :--- |
| `--engine {native,curl,spa}` | Capture engine. `native` (default, same as `curl`) uses the system cURL; `spa` uses Chromium. |
| `--tor` | Starts Tor instances, uses SOCKS5h and rotates circuits. Required for `.onion`. |
| `--profile {desktop,mobile,bot}` | User-Agent and headers profile. The `bot` profile imitates search engine crawlers; use it only where it is allowed. |
| `--keywords "a,b,c"` | Keywords to count and locate. If empty, it uses `TERMOS_BUSCA` from `.env`. |
| `--capture-screenshot` | Full-page screenshot of each collected page. |
| `--pcap`, `--pcap-interface IF` | Packet capture with `tcpdump` (default interface: `any`). |
| `--sign-key PATH` | Uses your own Ed25519 private key (PEM) instead of generating one. |
| `--key-dir DIR` | Where to write the generated private key. |
| `--tsa-url URL` | RFC 3161 timestamp authority (default: `http://timestamp.digicert.com`). |
| `--case-id`, `--investigator-name`, `--badge-id`, `--agency` | Case and examiner data, saved in `metadata.json`. |
| `--concurrency N` | Simultaneous network requests (default: 5). |
| `--parser-concurrency N` | HTML parsing workers (default: 4). |
| `--download-concurrency N` | Attachment download and EXIF workers (default: 4). |
| `--hasher-concurrency N` | Hash workers (default: 2). |
| `--screenshot-concurrency N` | Simultaneous browsers for screenshots (default: 4). |
| `--timeout S` | Timeout per request, in seconds (default: 60). |
| `--regex-only` | **Experiments only:** turns off the validators and keeps just the regular expressions. Do not use it in real forensic work. |

Environment variables:

| Variable | Effect |
| :--- | :--- |
| `TERMOS_BUSCA` | Default keywords (see `.env.example`). Completely optional. |
| `WKRAWLER_KEY_DIR` | Folder for the generated private key. |
| `WKRAWLER_JITTER=off` | Turns off the random delay between requests. **It exists only to measure performance**; against real targets, leave it on. |

---

## What a collection produces

Each run creates `reports/<domain>_<date-time>/`:

```
reports/example_com_2026-08-13_12-00-00/
├── metadata.json              provenance: command, case, examiner, Tor, NTP, code hash
├── extracted_entities.txt     text report with everything that was extracted
├── investigation_report.xlsx  workbook with 5 tabs
├── cookies/
│   └── cookies.txt            cookie jar in Netscape format
└── evidence/
    ├── req_0001_body.html           raw HTML
    ├── req_0001_trace.txt           cURL trace, with timestamps
    ├── req_0001_screenshot.png      (with --capture-screenshot)
    ├── capture.pcap                 (with --pcap)
    ├── files/                       downloaded attachments + req_XXXX_name.exif.json
    ├── integrity.sha256             SHA-256 manifest
    ├── integrity.sha512             SHA-512 manifest
    ├── integrity.sha256.sig         Ed25519 signature
    ├── integrity.sha256.tsr         RFC 3161 timestamp
    └── ed25519_public.pem           public key (the private key is never here)
```

The workbook has the tabs **Geral** (counts), **Repetições** (repetitions), **Rastreabilidade** (the click path to each page), **Anexos & EXIF** (attachments) and **Artefatos & Dark Net** (artifacts). Texts longer than about 30 thousand characters are split into linked rows (`Parte 1/N`, `Parte 2/N`), so they do not hit the Excel cell limit and nothing is lost.

---

## Verifying a case

`verify_case.py` exists so that **someone else** (a technical assistant, another examiner, the defense, a judge) can check the collection without trusting whoever made it. The check runs in three steps. In the first, it recomputes the SHA-256 of everything in `evidence/` and compares it with the manifest, and it also reports extra or missing files. In the second, it checks the Ed25519 signature of the manifest. In the third, it checks the RFC 3161 token and the certificate chain of the TSA.

```bash
# direct check
python verify_case.py reports/example_com_2026-08-13_12-00-00

# check against a public key you received through another channel
python verify_case.py reports/example_com_2026-08-13_12-00-00 --trusted-pubkey my_public_key.pem
```

Note that, without `--trusted-pubkey`, step 2 trusts the public key that comes *inside* the package. This catches accidental changes, but someone who rebuilt the whole package with another key would go unnoticed. So, for serious use, **deliver the public key through a separate channel** and use `--trusted-pubkey`. The tests in `tests/test_tampering.py` cover 8 kinds of tampering, including a rewritten manifest and a swapped key.

---

## What it extracts

| Type | Classes | How it is validated |
| :--- | :--- | :--- |
| **Crypto assets** | BTC, ETH, SOL, DOGE, XMR, TRX (USDT-TRC20), LTC, XRP | Checksums: Base58Check, Bech32, EIP-55 (Keccak-256), Monero address structure, point on the Ed25519 curve for Solana |
| **Dark net** | Onion v3, PGP/GPG keys, SSH keys, IPv4/IPv6, password hashes (bcrypt, sha512crypt, sha256crypt, md5crypt) | Onion v3 with SHA3-256 checksum |
| **Civil IDs** | CPF and CNPJ (Brazil), SSN (USA), DNI/NIE (Spain), Codice Fiscale (Italy), NINO (UK), СНИЛС and ИНН (Russia) | Check digits, ranges and the rules of each country |
| **Contact** | Emails, phone numbers, usernames | Format patterns and rules |
| **Text** | Person names, street addresses | Heuristics (see the limitations) |

Street addresses cover English, Portuguese, Spanish, French, Italian, German and Russian, in the form "street type + street name + number". Names are checked against a compact table (`src/extractors/data/name_flags.tsv.gz`, 1.5 MiB and about 440 thousand common names) built from the World Names Dataset by `scripts/build_name_data.py`. The `names-dataset` package (about 1.9 GB of RAM) is only needed if you want to **rebuild** the table, not to use WKrawler.

---

## WKrawler Experimental Forum (FEWK)

To measure the tool without touching real data, the repository includes **FEWK** (in Portuguese, *Fórum Experimental WKrawler*), a synthetic forum in `benchmarks/lab/corpus/`, served by a local server. It has static pages, a page that only fills in its data after JavaScript runs (to test the `spa` engine), six attachments (PDF, DOCX, XLSX, images, ZIP) and a page of **decoys**: values that *look like* a CPF, a wallet or a name but fail validation. Every expected value is listed in `benchmarks/lab/corpus/ground_truth.json`, and the metrics are computed against it.

Everything in FEWK is synthetic: the names are made up, the emails use fictional domains (some of them may exist), and the documents and wallets are public test examples or values generated only to pass the check digits, and none of them belongs to a real person.

<p align="center">
  <img src="assets/screenshots/fewk_index.png" alt="FEWK home page, with synthetic wallets, documents, contacts and hashes" width="85%">
</p>

The dynamic page of FEWK is the one that tells the two engines apart: emails, usernames and DOGE/XRP wallets only appear after the browser runs the JavaScript.

<p align="center">
  <img src="assets/screenshots/fewk_spa.png" alt="FEWK dynamic page, with data injected by an API" width="85%">
</p>

To start the lab (with or without a test `.onion` service):

```bash
python benchmarks/lab/run_lab.py --port 8080              # HTTP + onion service (needs tor)
python benchmarks/lab/run_lab.py --port 8080 --no-tor     # HTTP only
```

---

## Measured results

The numbers below come from the run of December 6, 2026 on FEWK (5 pages, 6 attachments, 340 decoys), with 30 repetitions per tool for time and memory. The figures are generated by `benchmarks/metrics/charts.py` from the measurement files, never from numbers typed by hand.

### Collection coverage

All the tools we compared acquire the 5 pages and the 6 attachments of FEWK. The difference is in what comes with them: only WKrawler does the extraction, the signature and the timestamp, and only the engines with a browser (WKrawler `spa` and Browsertrix) see the content generated by JavaScript.

<p align="center">
  <img src="assets/figures/en/fig_cobertura.png" alt="Page and attachment coverage: all tools reach 100%" width="90%">
</p>

### Time and memory

Median of 30 runs. The WKrawler measurement includes extraction, sealing and a **real** RFC 3161 timestamp (DigiCert). The other tools measure only the collection. The "no jitter" series turns off the random anti-blocking delay (`WKRAWLER_JITTER=off`) to compare the collection under equal conditions; the normal series is the operational behavior.

<p align="center">
  <img src="assets/figures/en/fig_tempo_memoria.png" alt="Time and peak memory of WKrawler, Wget, Scrapy and Browsertrix" width="85%">
</p>

| | Time (median) | Memory (median) |
| :--- | ---: | ---: |
| WKrawler cURL | 7.95 s (2.64 s without jitter) | 180 MB |
| WKrawler SPA | 18.7 s (14.4 s without jitter) | 1301 MB |
| Browsertrix | 10.6 s | 347 MB |
| Scrapy | 0.85 s | 77 MB |
| Wget (WARC) | 0.02 s | 6.5 MB |

In other words, WKrawler is slower and heavier than the tools that only download. The cost is what it does on top (validated extraction, hashes, signature, timestamp) and, in the operational series, the deliberate random delay. Memory is not measured the same way for every tool (PSS of the process tree for WKrawler, RSS for Wget and Scrapy, anonymous container memory for Browsertrix), so the values are close, not identical.

### Extraction quality

Precision (P), recall (R) and F1 per class, for both engines. For cURL, the micro-averaged F1 is 0.96 (P 0.97 and R 0.95). The difference between the engines is in the entities that only exist after the JavaScript runs.

<p align="center">
  <img src="assets/figures/en/fig_heatmap_classes.png" alt="Heatmap of precision, recall and F1 per class, for cURL and SPA" width="75%">
</p>

### What the validators add

To isolate the effect of validation, the same collection was repeated with `--regex-only` (the same patterns, without checksums or check digits). Recall does not change, but precision drops sharply in several classes. Of the 340 decoys, full WKrawler accepts 1, and regex only accepts 122.

<p align="center">
  <img src="assets/figures/en/fig_baseline_regex.png" alt="Precision of full WKrawler versus regular expressions only" width="70%">
</p>

### Comparison with bulk_extractor

`bulk_extractor` was run on the Wget mirror. Among the FEWK classes, it covers only emails and phone numbers. On emails it gets everything right. On phone numbers it returns the number truncated, which drops the F1 to 0.00 (0.63 if the truncated number is accepted).

<p align="center">
  <img src="assets/figures/en/fig_extracao_bulk_extractor.png" alt="F1 on emails and phone numbers: WKrawler cURL, WKrawler SPA and bulk_extractor" width="70%">
</p>

> All these results come from **a synthetic corpus written by the authors themselves**. They show that the pipeline works and how each part contributes, but they do not replace an evaluation on real and diverse data.

---

## Known limitations

Street addresses are the weakest point: on FEWK, precision was 0.54 and recall was 0.51, because recognition relies only on the "street + name + number" form, with no dictionary and no geocoding. Person names have high recall (1.00) but low precision (0.62), since some capitalized words that are not names still pass the table, so the list of names should be treated as a lead, not as a finding. Recall is also below 1.00 for password hashes (0.82) and SSN (0.83) in both engines, and for emails (0.82) and usernames (0.90) in the cURL engine. The `spa` engine recovers the last two because they are injected by JavaScript.

Validating a check digit also does not prove that the document exists: a "valid" CPF or wallet can be just a sequence that passes the math, so WKrawler filters noise but does not confirm identities. The `spa` engine uses a lot of memory (about 1.3 GB with the browsers) and is not recommended for small machines. Finally, the whole evaluation was done on a synthetic corpus, as explained in the previous section.

---

## Architecture and internals

The collection is an asynchronous pipeline with four stages and queues between them, so the network never waits for the CPU.

In the first stage, WKrawler downloads the pages and writes the HTML and the trace. In the second, it parses the DOM with Selectolax, runs the regular expressions and the validators and discovers new links. The third stage downloads attachments with Tor isolation, without repeating URLs, and runs ExifTool on them. In the fourth, the SHA-256 and SHA-512 hashes are computed as the files are written.

When screenshots are on, a separate group of workers with isolated browsers handles them, without disturbing the cURL trace.

Where to look if you want to read or extend the code:

| Folder | Contents |
| :--- | :--- |
| `src/core/` | Pipeline orchestration (`crawler.py`) and parsing (`parser.py`) |
| `src/engines/` | Capture engines: native cURL and Playwright |
| `src/extractors/` | Patterns, document and wallet validators, names and addresses |
| `src/forensics/` | Integrity, signing, timestamp, audit, provenance, PCAP, key storage |
| `src/exporters/` | TXT and Excel reports |
| `src/utils/` | Tor, proxies, cookies, attachments, security |
| `benchmarks/` | The FEWK lab and all the measurement code |
| `tests/` | Unit and integration tests |

---

## Tests

```bash
pytest          # 131 tests
pytest -v       # with details
```

The tests cover, among other things, case tampering (`test_tampering.py`): changing one byte of the HTML or of an attachment, adding or deleting files, rewriting the manifest, corrupting the signature, swapping the trusted key and forging the timestamp, with each case required to be caught at the right step. There are also tests for blind multilingual extraction (`test_blind_multilingual.py`), civil IDs (`test_civil_ids.py`), wallet validators (`test_crypto_validators.py`) and addresses (`test_address_patterns.py`). The full pipeline, including the Excel report, is exercised in `test_pipeline.py`, and key storage and the jitter switch have their own tests (`test_key_store.py` and `test_jitter_switch.py`).

---

## Reproducing the measurements

All the measurement code is in `benchmarks/`. A single command runs the tests, the per-class benchmark, the regex-only baseline, the time and memory measurement (with and without jitter), the comparison with the other tools, and generates the figures:

```bash
bash benchmarks/run_full_measurement.sh 30      # 30 repetitions (default)
```

Everything is written to `measurements/<date-time>/`. The figures come out in Portuguese by default; add `--lang en` when you call `benchmarks.metrics.charts` to get them in English. For the comparison with Wget, Scrapy, Browsertrix and bulk_extractor, you need:
- a separate `.venv-compare` environment (with Scrapy, matplotlib and so on);
- Docker, with the `webrecorder/browsertrix-crawler` image and the bulk_extractor image built from `benchmarks/compare/bulk_extractor.Dockerfile`.

If any of these is missing, the script warns you and skips that step. During the time measurement, avoid using the machine: the script waits for the load to drop between runs, and anything else running disturbs the results.

---

## License

[LICENSE](LICENSE)
