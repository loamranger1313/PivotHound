# PivotHound

**PivotHound** is a modular command-line OSINT lookup toolkit. Give it one identifier (a phone number, email, IP, domain, username, name, address, lat/lon, an image, or a social profile URL) and it queries **every relevant source it has**, keyed APIs plus free no-key services, in parallel. It then writes the raw JSON from each source and a combined, readable Markdown report. With pivoting turned on it also pulls new identifiers out of the results and follows them, hop by hop, and shows a tree of how each finding links back to the original target.

It runs with **zero keys**: the no-key sources still work, and any source whose key is missing is skipped and listed in the report as "skipped (no key)". Add whatever free keys you have and it gets more thorough.

Author: **[loamranger1313](https://github.com/loamranger1313)** · License: MIT

---

## Features

- **10 target types:** `phone`, `email`, `ip`, `domain`, `username`, `name`, `latlon`, `address`, `image` (see [Image mode](#image-mode---image-path-or-url)), `social_profile_url` (alias `url`; see [Social profile URL](#social-profile-url)).
- **Many sources per target, run in parallel.** One source failing, timing out or hitting its quota never stops the others.
- **Works with no keys, or any subset of keys.** Missing-key sources are reported, not fatal.
- **Automatic pivoting** (`--pivot N`, up to 3 hops): extracts emails, phones, usernames, domains, IPs and names from results, dedupes them, skips junk and generic values (role/noreply addresses, example.com, big providers and platforms, CDN/cloud IP ranges, private IPs, toll-free numbers...), tracks what was already queried, and caps pivots per hop to protect quotas.
- **Quota-aware:** scarce free tiers are skipped on pivot hops unless you pass `--pivot-full`, and a source that reports a quota/rate-limit error is not called again during the run. Every report ends with a per-source call table.
- **Entity connection map:** `graph.html` (interactive, offline), plus `graph.graphml` and `graph.json` for Gephi / yEd / Maltego. See [Entity connection map](#entity-connection-map-graphhtml).
- **Runs on Linux, macOS and Windows** (see [Windows install](#windows-install)).
- **Reports:** `reports/<type>_<value>_<timestamp>/` containing `summary.md` (status table, per-source findings, pivot tree + Mermaid graph, call summary), `raw/<source>.json` for every source, `meta.json`, and `pivots/` sub-reports.
- **Secrets stay out of reports:** key values are scrubbed from saved output.
- **Easy to extend:** every source is a small decorated function in `sources.d/`. Drop in a file, done.
- **Linux/Kali friendly:** Python 3 + `requests`, no browser needed.

## Installation (Kali / Debian / Ubuntu / other Linux)

```bash
sudo apt update && sudo apt install -y python3 python3-venv git
git clone https://github.com/loamranger1313/PivotHound.git
cd PivotHound
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-image.txt   # optional: image mode (Pillow, imagehash, local OCR, QR)
```

(Optional) add keys:

```bash
cp keys.env.example keys.env
chmod 600 keys.env
# edit keys.env and paste the keys you have
```

## Windows install

Native Windows works (Python 3.10+; CI runs Windows with Python 3.12). Two ways:

**Option A: one script (PowerShell)**

```powershell
git clone https://github.com/loamranger1313/PivotHound.git
cd PivotHound
powershell -ExecutionPolicy Bypass -File .\install.ps1            # add -Extras (holehe/Sherlock/Maigret/user-scanner) and/or -Image
```

**Option B: by hand**

```powershell
winget install Python.Python.3.12                                  # or python.org (tick "Add python.exe to PATH")
git clone https://github.com/loamranger1313/PivotHound.git; cd PivotHound
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt      # optional: -r requirements-extra.txt -r requirements-image.txt
copy keys.env.example keys.env                                     # then edit keys.env in Notepad (all keys are optional)
.\.venv\Scripts\python.exe pivothound.py username octocat --pivot 0
start (Get-ChildItem reports | Sort-Object LastWriteTime | Select-Object -Last 1).FullName   # open the report folder, then graph.html
```

PowerShell's default execution policy blocks `Activate.ps1`. Run `.\.venv\Scripts\python.exe` directly; you do not need to activate the virtual environment. A `keys.env` file in this folder is picked up automatically.

Notes: keys are also read from `%APPDATA%\pivothound\keys.env`; run `$env:PIVOTHOUND_KEYS="NUL"` for a no-keys run. Reports and files are written as UTF-8 and the console is switched to UTF-8 automatically. `chmod 600` has no effect on Windows, so keep `keys.env` in your user profile. Image mode: install `exiftool.exe` from <https://exiftool.org> (rename `exiftool(-k).exe` to `exiftool.exe`, keep its `exiftool_files` folder, add it to PATH or set `$env:EXIFTOOL`); without it Pillow's EXIF reader is used. Tesseract (optional OCR) is found in `C:\Program Files\Tesseract-OCR`. The optional tools run as `python -m <tool>` and need nothing on PATH. Very long report paths can hit the 260-character limit: use a short `--out C:\ph`.

**WSL alternative:** `wsl --install -d Ubuntu`, then follow the Linux steps above inside Ubuntu (exiftool: `sudo apt install libimage-exiftool-perl`; open `graph.html` from Windows at `\\wsl$\Ubuntu\home\<you>\PivotHound\reports`).

## Keys

Keys are read, in this order:

1. `--keys FILE` on the command line, or the `PIVOTHOUND_KEYS` environment variable (path to a keys file; point it at `/dev/null` to force no-key mode)
2. `./keys.env` next to the script
3. `~/.config/pivothound/keys.env`
4. Exported environment variables (`export SHODAN_KEY=...`) override values from the file.

`keys.env.example` lists every supported variable with the signup URL and a free-tier note. `build_keys_env.py` can create or update `keys.env` from exported variables or a directory of key files without printing values:

```bash
python3 build_keys_env.py                                  # writes ./keys.env (chmod 600)
python3 build_keys_env.py --out ~/.config/pivothound/keys.env
python3 build_keys_env.py --from-dir ~/my_key_files
```

See what is registered and which sources are ready:

```bash
python3 pivothound.py --list-sources
```

## Usage

```bash
python3 pivothound.py ip 8.8.8.8
python3 pivothound.py domain example.com
python3 pivothound.py username torvalds
python3 pivothound.py email test@example.com
python3 pivothound.py phone +14155552671
python3 pivothound.py name "Jane Doe" --loc "Springfield, IL"
python3 pivothound.py address "1600 Pennsylvania Ave Washington DC"
python3 pivothound.py latlon 38.8977,-77.0365
python3 pivothound.py --image photo.jpg --image-url https://example.com/photo.jpg
python3 pivothound.py url https://github.com/someone
python3 pivothound.py social_profile_url https://x.com/someone
```

The last line printed is the report directory. Add `--print` to also print `summary.md`.

### Options

| Option | Meaning |
|---|---|
| `--pivot N` | Follow new identifiers found in the results for N hops. Default `1`, max `3`, `0` = target only. |
| `--pivot-cap K` | Maximum pivot lookups per hop (default `10`). |
| `--pivot-full` | Let pivot lookups also use quota-scarce sources (SerpApi, numverify, Abstract, PDL, Hunter, WPScan...). |
| `--pivot-min-conf N` | Only pivot on identifiers with confidence >= N (0-100, default `60`). Everything below is listed under "Not pivoted (low confidence)" in the report. |
| `--loc PLACE` | Location for `name` lookups, e.g. `"Asheboro, NC"`. Repeat the flag or separate with `;` for several places. Every state is queried; matching cities raise a record's confidence. |
| `--alias NAME` | Alias / maiden / former name for `name`, `email` lookups (repeatable or `;`-separated). Searched in the records sources and used to build handle variants. Never printed in the report. |
| `--dob DATE` | Date of birth (`YYYY-MM-DD`, `MM/DD/YYYY` or `YYYY`). Only used to score records (age/DOB consistent = higher confidence) and as handle-variant digits (86, 1986, 0811, ...). Never printed in the report. |
| `--no-variants`, `--variant-cap N`, `--variant-seeds a,b` | Generated handle variants (see below): turn off, change the cap (default 20), or reuse the digits of handles you already know. |
| `--socrata-q TERMS`, `--socrata-dataset domain/id`, `--socrata-where SOQL` | Optional Socrata discovery search / dataset query for name lookups (see below). |
| `--company` | Extra context for `name` lookups (used by People Data Labs). |
| `--image PATH_OR_URL` | Image mode (see below). Same as `image PATH_OR_URL`. |
| `--image-url URL` | Public URL of a *local* `--image` file, so the reverse-image engines can fetch it. |
| `--no-reverse` / `--no-cloud` | Image mode: skip the reverse-image engines / never upload the image to a cloud labeler. |
| `--no-graph` | Do not write `graph.html` / `graph.graphml` / `graph.json`. |
| `--no-extra-tools` | Skip the optional third-party tools (holehe, Sherlock, Maigret, user-scanner). |
| `--us-args "FLAGS"` | user-scanner flags (default `-v -t 20 -d 7`; env `USER_SCANNER_ARGS`). |
| `--tool-timeout SECS` | Wall-clock cap per third-party tool (see [Optional tools](#optional-tools-holehe-sherlock-maigret-user-scanner)). |
| `--maigret-top N` / `--maigret-full` | Maigret site cap (default 500) / run every site. |
| `--nsfw` / `--loud` | Sherlock adult sites / run modules that may alert the target (off by default). |
| `--no-fp-control` | Skip the random-control false-positive check for the optional tools. |
| `--only a,b` / `--skip a,b` | Run or skip sources by name prefix. |
| `--out DIR` | Report directory (default `./reports`, or `$PIVOTHOUND_REPORTS`). |
| `--keys FILE` | Keys file to use. |
| `--list-sources` | List all sources, their keys and whether the key is present. |

```bash
python3 pivothound.py username torvalds --pivot 2 --pivot-cap 5
python3 pivothound.py ip 8.8.8.8 --pivot 0
python3 pivothound.py email test@example.com --skip serpapi,pdl
```

### How pivoting decides what to follow

Every identifier found in results gets a 0-100 confidence. Structured sources about the target (breach records, enrichment APIs, Gravatar, DNS, account probes) score 80; list-style sources (reverse-IP, subdomains, cert logs) 40. Web/search results only count when the result text contains the exact target string (email, or a distinctive local part), and only identifiers within ~100 characters of it (70); identifiers from results that never mention the target score 10. Corroboration by another source adds 8. Generic webmail/hosting domains (gmail.com, blogspot.com, github.io...) are never pivoted, Gmail dots/+tags are deduplicated, and the email local part is derived as a username pivot. Anything under the threshold is listed in the report so you can still review it.

### Generated handle variants

For `email` and `name` lookups PivotHound builds likely usernames and probes them on a small set of reliable sites (low-cost probes, not full lookups). Inputs: names from *structured* results (Abstract/IPQS sender name, profile names, `--alias`), the email local part, and digits found in the local part, in `--dob` and in `--variant-seeds` handles. Patterns: `firstlast`, `first.last`, `first_last`, `flast`, `lastfirst`, `last.first`, `last_first`, `f.last`, each with and without the digits. The list is capped (`--variant-cap`, default 20, best score first) and handles shorter than 7 characters are skipped because they collide with strangers. The report shows them under **Generated variant hits**, split into *name-matching page* (the handle exists and the page title shows the target's name) and *exists under a different name* (not evidence).

### Site probe accuracy

`site_probe` uses a public existence check where one exists (TikTok oEmbed, Steam profile XML, Mastodon lookup API, Telegram page, Hacker News and GitLab APIs) and otherwise compares the page against a control handle. A hit is **confirmed** only when a public check passes or the exact handle appears in the page title/description. Sites that return the same page (or a login wall / bot challenge) for every handle and have no cheap check (Instagram, Spotify, Twitch, Replit, Reddit, PyPI, Medium, Kaggle) go to an **unverifiable** bucket instead of counting as hits.

### Public records (name lookups)

`name` lookups add a **Records** section (sources named `rec_*`). Rows are matched on name, plus state/city from `--loc`, so other people with the same name will appear; each row gets a match label (name only / state / city / age-DOB consistent). Records never feed pivoting.

| Source | Key | What it searches |
|---|---|---|
| `rec_fec_contributions` | `APIDATAGOV_API_KEY` | FEC individual contributions (name, city, state, employer, occupation, date, amount, committee); state filter from `--loc` |
| `rec_npi_registry` | none | NPI Registry provider search by name (street address and phone are left out of the summary) |
| `rec_faa_aircraft` | none | FAA aircraft registry owner-name search (HTML page; the page shows no address, so no state filter) |
| `rec_courtlistener` | `COURTLISTENER_TOKEN` | CourtListener v4 search, RECAP dockets by party name. Anonymous search returns 401, so the source skips until a token is set |
| `rec_socrata_discover`, `rec_socrata_dataset` | `SOCRATA_APP_TOKEN` (optional) | Off by default. `--socrata-q "terms"` searches the Socrata catalog for datasets; `--socrata-dataset domain/id [--socrata-where SoQL]` queries one dataset. Nothing person-specific is hardcoded |
| `rec_ncvoter_file` | `NCVOTER_FILE` | Optional local file lookup, see below |

`socrata.py` is a small standalone CLI for the same helpers: `python3 socrata.py discover "voter registration"` and `python3 socrata.py query data.cityofnewyork.us/erm2-nwe9 --where "borough='QUEENS'" --limit 5`.

**FCC ULS license search:** the public search endpoints (`data.fcc.gov/api/license-view`, `wireless2.fcc.gov/UlsApp`) answered `403 Access Denied` to scripted requests when tested, so no source is included. The FCC publishes bulk ULS data you can search locally instead.

**NC voter data (optional):** the NC State Board of Elections publishes the voter registration file as a free bulk download at <https://dl.ncsbe.gov/> (look under `data/` for `ncvoter_Statewide.zip` or a county file). It is several GB, so PivotHound does not download it. Download it yourself and set `NCVOTER_FILE=/path/to/ncvoter_Statewide.zip` (or the extracted `.txt`) and `name` lookups will scan it for exact first+last name matches (city from `--loc` and age/DOB from `--dob` raise confidence). Voter files are public records but personal data: keep the file and any reports private.

## Social profile URL

```bash
python3 pivothound.py url https://github.com/someone
python3 pivothound.py social_profile_url https://x.com/someone
python3 pivothound.py url github.com/someone --pivot 1
.\.venv\Scripts\python.exe pivothound.py url https://github.com/someone
```

`social_profile_url` is the target type. `url` is a short alias; the report directory still uses `social_profile_url`. The scheme and a leading `www.` are optional.

PivotHound normalizes the link (tracking parameters such as `utm_*`, `igshid`, `si` and `s`, plus fragments and trailing slashes), follows public HTTP redirects, and matches the result against the platform table in `profileurl.py`. Known shapes include GitHub, X/Twitter (`x.com`, `twitter.com`, `mobile.twitter.com`), Instagram, Facebook (`profile.php?id=`, `people/Name/id`, `m.facebook.com`), TikTok (`@user`, and `vm.tiktok.com` short links after they redirect), Reddit (`/user/` and `/u/`, including `old.reddit.com`), YouTube (`@handle`, `/c/`, `/user/`, `/channel/UC…`, `youtu.be`), LinkedIn (`/in/` and `/pub/`), Twitch, Steam (`/id/` and `/profiles/<steamid64>`), Telegram (`t.me` and `telegram.me`), Mastodon-style `instance/@user`, and link-in-bio pages (Linktree and the same kind of host).

A post URL keeps the author when the path has one (`https://x.com/someone/status/123`) and does not treat the status id as a username. Numeric ids and YouTube channel ids are stored on the account and are not pivoted as usernames. An unrecognized site still runs: the last path segment is a username candidate at confidence 35 (listed under "Not pivoted" unless you lower `--pivot-min-conf`), plus whatever the public page metadata says.

The page fetch is one request, size-capped, with the usual timeout. It does not log in. A login wall or a page whose title is only the platform name ("Instagram", "Facebook", "TikTok", ...) is treated as no profile data: the handle parsed from the URL is kept, and the login-page title is not recorded. A public `og:description` or embedded JSON-LD name/bio is still used when it names a person. Profile links on known platforms (and other big account sites, including a `/profile/` or `/user/` URL) are accounts, not the person's own website, so they are not pivoted as domains. Where a platform already has a free no-login API, that is used as well: GitHub (the `GITHUB_TOKEN` already in `keys.env`, or anonymous), GitLab, Reddit, Mastodon, and YouTube oEmbed. Display name, bio, avatar and outbound links are written into the report. Emails, phones, usernames and personal domains in that text go through the same pivot engine as any other lookup (a handle taken from a known profile URL scores 80, so it is followed at the default threshold) and onto the entity map: the URL is the seed, linked to the account, the handle, and whatever else was public.

Adding a host or a path is a new row in `PLATFORMS` in `profileurl.py`.

## Image mode (`--image <path-or-url>`)

```bash
python3 pivothound.py --image evidence.jpg                                   # local analysis only (+ manual links)
python3 pivothound.py --image evidence.jpg --image-url https://host/evidence.jpg   # + reverse image search
python3 pivothound.py --image https://example.com/photo.jpg                  # URL input: downloaded, analysed, reverse-searched
python3 pivothound.py --image photo.jpg --no-cloud --no-reverse              # nothing leaves the machine
```

What it does, in the order of the report:

| Step | Source | Needs |
|---|---|---|
| Metadata: GPS, device (make/model/lens/serials), timestamps, software/editors, author/copyright/IPTC/XMP, C2PA/AI-provenance hints, edit/stripped-metadata flags | `img_exif` | nothing. Uses **exiftool** when found (`$EXIFTOOL`, `PATH`, or `vendor/`), otherwise Pillow (+ piexif). `sudo apt install libimage-exiftool-perl` gives the fullest output (maker notes, XMP history) |
| File hashes (md5/sha1/sha256) and perceptual hashes (phash, dhash, ahash, whash, colorhash) | `img_hashes` | `pip install imagehash` for the perceptual ones |
| OCR text + leads in it (emails, URLs, @handles, phones, domains) | `img_ocr` | `pip install rapidocr-onnxruntime` (local, pure pip) or `apt install tesseract-ocr`; reported as "no OCR engine" if neither |
| QR code payloads | `img_qr` | `opencv` (comes with rapidocr) |
| GPS pivot: if coordinates are embedded, every `latlon` source runs on them (reverse geocode, nearby street imagery, sunrise/sunset, Wi-Fi...) and is linked from the report | `pivots/gps_latlon/` | the usual latlon keys |
| Reverse image search: Google Lens via SerpApi and Serper, SerpApi `google_reverse_image`, SerpApi Yandex Images | `serpapi_lens`, `serper_lens`, `serpapi_reverse`, `serpapi_yandex` | `SERPAPI_KEY` / `SERPER_KEY` **and a public image URL** (see below). SerpApi spends 3 credits per image (4 if Lens needs its second request) |
| Cloud labeling / OCR (optional): OCR.space, Imagga tags, Gemini scene description, Cloudflare Workers AI detection + captioning, Hugging Face detection + classification | `ocrspace_image`, `imagga_tags`, `gemini_vision`, `cf_detect`, `cf_caption`, `hf_detect`, `hf_classify` | the free keys in `keys.env.example` (image-mode block). Only run when the key is set |
| SHA-256 lookup | `virustotal_image_hash` | `VIRUSTOTAL_KEY` |

**Reverse search needs a public URL.** Google, Yandex and the SERP APIs fetch the picture themselves, so they cannot read a file on your disk. Give `--image` a URL, or pass `--image-url` with a URL where the same file is reachable. PivotHound never uploads your file for you. If you host it yourself, delete it afterwards. Without a URL those sources are reported as skipped and the report still prints **manual links** for Google Lens, Bing Visual Search, Yandex Images, TinEye and Baidu (one-click links when a URL is known, upload pages otherwise). Bing and TinEye have no usable free API, so they are manual only.

**Cloud privacy.** Cloud labelers never receive your original file: PivotHound re-encodes a downscaled JPEG without EXIF/GPS/XMP first. Check each provider's retention terms (Gemini's free tier may use prompts to improve Google products), or use `--no-cloud`.

**What it deliberately does not do.** PivotHound does **not identify people by face.** There is no face recognition, no face search (PimEyes, FaceCheck.id and similar are not used), no face embeddings and no face matching, and the vision prompts tell the models not to identify or describe people beyond how many are visible. Pictures of people are analysed only for non-identifying context: metadata, text, objects, scene and location clues. This is a design decision, not a missing feature, and it will not be added.

Image mode does not pivot automatically (apart from the GPS lookup above). Use leads from the OCR/QR/EXIF sections as inputs to other lookups yourself.

## Entity connection map (`graph.html`)

Every run writes an interactive map of everything it found, built from the data the run already has (pivot tree, the identifiers the pivot engine saw but did not follow, and each lookup's structured results). Nothing is queried again.

![PivotHound entity map of a GitHub test handle (octocat), no keys](docs/images/graph-demo.png)

*Demo: `python pivothound.py username octocat --pivot 0` with no keys, view filtered to confirmed hits (the "Likely" and "Not followed" boxes unticked). Gold star = the target; teal hexagons = accounts confirmed by site_probe / Sherlock / Maigret / user-scanner.*

| File | Use |
|---|---|
| `graph.html` | Self-contained and offline (vis-network is inlined; no CDN, no network). Open it in any browser. |
| `graph.graphml` | Import into Gephi, yEd or Maltego. Node attributes: label, type, confidence, score, hop, sources, URLs, details. |
| `graph.json` | `{"meta", "nodes", "edges"}` for your own tooling. |

* **Nodes:** the target (large gold star, glowing border) and emails, usernames, domains, IPs, phones, names, accounts/sites, breaches, images and locations. Color and shape show the type.
* **Edges** are labeled with the source or tool that produced them (click one to see all producers and the reason).
* **Confidence:** thick white border = *confirmed* (the seed, strongly corroborated pivots, accounts confirmed by two tools or by profile data); thin border = *likely*; dashed and faded = *not followed* (candidates below the pivot threshold or over the cap); dashed red and very faded = *unreliable* (a site that also answers "yes" for a random control account, or is on the `fp_sites.txt` denylist). **Unreliable nodes are hidden by default**; tick "show unreliable" to see them.
* **Interaction:** drag, zoom, physics on/off, "Layout by hop" (rows by pivot depth), search box (matches value, source, URL and details, and keeps their neighbours visible), filters by entity type, confidence and maximum hop. Clicking a node opens a side panel with its sources, clickable URLs, details, confidence and connections.
* **Pivot hops** are shown as depth (the hop filter, the "Layout by hop" rows, and `hop N` in the panel); the seed is always visible.
* `--no-graph` skips the three files. The Markdown report links `graph.html` at the top and keeps the static Mermaid pivot tree.
* Library: [vis-network](third_party/vis-network/README.md) 9.1.9 (Apache-2.0 OR MIT, license files kept in `third_party/vis-network/`).

## Optional tools (holehe, Sherlock, Maigret, user-scanner)

```bash
pip install -r requirements-extra.txt     # all optional; a missing tool is reported as "skipped" and nothing else is affected
```

| Source | Target | What it does |
|---|---|---|
| `user_scanner` | username | [user-scanner](https://github.com/kaifcodec/user-scanner): ~2,500 site modules, **full set by default**. Default flags are `-v -t 20 -d 7` (`-v` verbose, `-t` 20 s per-request timeout, `-d` 7 s delay between *targets*; it is not a thread count - use `-C N` for concurrency). Override with `--us-args "..."` or `USER_SCANNER_ARGS`. Takes ~1 min; the tool timeout is 1 h. Every row is kept: hits (with profile data such as name/ID/join date), other statuses, and the list of sites that errored. |
| `user_scanner_email` | email | The same tool's ~220 email modules. Modules that would notify the target (password-reset style) are skipped by the tool itself; `--us-args "--allow-loud"` or `--loud` runs them. |
| `holehe` | email | [holehe](https://github.com/megadose/holehe) through its Python API (~120 modules). **Password-recovery modules (they send a reset mail) and the two modules that submit a login attempt (`hubspot`, `parler`) are off by default**; `--loud` enables them. |
| `sherlock` | username | [Sherlock](https://github.com/sherlock-project/sherlock), `--print-found`, 15 s per request. |
| `maigret` | username | [Maigret](https://github.com/soxoj/maigret), top 500 sites by default (`--maigret-top N`, or `--maigret-full` for everything), with the profile data it extracts. Hits flagged "similar username" are ignored when merging. |
| `username_hits` / `email_hits` | | Merge + dedupe of all of the above (and of `site_probe` for usernames) by profile URL and site name. **confirmed** = two independent checks agree, or the page returned real profile data (user-scanner), or `site_probe` confirmed it. **single-tool** hits are listed but do not pivot. Only confirmed hits expose their profile data/handles to the pivot engine. |

Timeouts: `--tool-timeout SECS` / `PIVOTHOUND_TOOL_TIMEOUT` (defaults: user-scanner 3600, Maigret 900 or 3600 with `--maigret-full`, Sherlock 900, holehe 300). A tool that times out keeps its partial output and is marked `TIMED OUT`.

### False-positive protection

Site modules break whenever a tool updates its site list; a module can start answering "yes" for every username or e-mail. So every run also checks a **random control** that cannot exist (`zz` + 14 random letters; for e-mail the same domain as the target):

* user-scanner, Sherlock and Maigret scan the control in parallel with the real target; holehe re-asks *only* the modules that reported a hit. The control result is cached for the whole run, so pivot hops reuse it.
* Any site that also reports a hit for the control is moved to **`unreliable_check`**: listed separately with a short reason, never counted as confirmed or likely, and never pivoted. If the control could not be scanned (timeout, rate limit) the report says so and the hits are marked unchecked (holehe: `inconclusive`).
* **Denylist:** `sources.d/fp_sites.txt` suppresses modules you know are bad. One entry per line, `SiteName` (all tools) or `tool:SiteName` (tools: `sherlock`, `maigret`, `user_scanner`, `user_scanner_email`, `holehe`); matched case-insensitively on letters and digits; `#` starts a comment. Denylisted hits also show up under `unreliable_check` with the reason "denylisted".
* `--no-fp-control` (or `PIVOTHOUND_FP_CONTROL=0`) turns the control off.

### Keys and tokens for these tools

None of the four needs an API key. Optional settings: user-scanner `-P proxy-file` and `-C concurrency` (put them in `--us-args`); Maigret `--proxy`, `--tor-proxy`, `--cookies-jar-file` and an optional `openai_api_key` for its AI summary (not used by PivotHound); Sherlock `--proxy`; holehe has no configuration. Proxies help only when a site blocks your IP (403 / timeouts are counted as "inconclusive", never as a hit).

## Supported services

Generated from the registry; run `python3 pivothound.py --list-sources` for the live list. GitHub calls use `GITHUB_TOKEN` when present and fall back to unauthenticated access.

Optional third-party tools (`sherlock`, `maigret`, `user_scanner`, `holehe`, `user_scanner_email`, plus the merged `username_hits` / `email_hits`) add to the **Username** and **Email** rows; see [Optional tools](#optional-tools-holehe-sherlock-maigret-user-scanner).

| Target type | No-key sources | Keyed sources (env var → source) |
|---|---|---|
| **Domain** | crtsh, dns_records, hudsonrock_domain, rdap_whois, wayback_cdx | `ABUSECH_KEY` → urlhaus_host<br>`BEVIGIL_KEY` → bevigil_subdomains, bevigil_urls<br>`BUILTWITH_KEY` → builtwith_free<br>`CERTSPOTTER_KEY` → certspotter<br>`CRIMINALIP_KEY` → criminalip_domain<br>`DNSDUMPSTER_KEY` → dnsdumpster<br>`FULLHUNT_KEY` → fullhunt<br>`GRAYHATWARFARE_KEY` → grayhatwarfare_files<br>`HOSTIO_TOKEN` → hostio_full<br>`HUNTER_KEY` → hunter_domain_search<br>`HYBRIDANALYSIS_KEY` → hybridanalysis_domain<br>`LEAKIX_KEY` → leakix_domain<br>`LEAKLOOKUP_KEY` → leaklookup_domain<br>`NETLAS_KEY` → netlas_domains<br>`ONYPHE_KEY` → onyphe_domain<br>`OTX_KEY` → otx_domain, otx_passive_dns<br>`PULSEDIVE_KEY` → pulsedive_domain<br>`SECURITYTRAILS_KEY` → securitytrails_domain, securitytrails_subdomains<br>`SERPAPI_KEY` → serpapi_mentions<br>`SERPER_KEY` → serper_mentions, serper_site<br>`SHODAN_KEY` → shodan_dns<br>`URLSCAN_KEY` → urlscan<br>`VIEWDNS_KEY` → viewdns_reverse_ip, viewdns_whois<br>`VIRUSTOTAL_KEY` → virustotal_domain, virustotal_subdomains<br>`WHOISXML_KEY` → whoisxml_subdomains, whoisxml_whois<br>`WPSCAN_KEY` → wpscan<br>`XFORCE_KEY,XFORCE_PASSWORD` → xforce_url<br>`ZOOMEYE_KEY` → zoomeye_domain |
| **Email** | github_commit_search_author, github_commit_search_committer, github_user_search, gravatar, hudsonrock_email, leakcheck_public, xposedornot_analytics, xposedornot_breaches | `ABSTRACT_EMAIL_KEY` → abstract_email<br>`EMAILREP_KEY` → emailrep<br>`HUNTER_KEY` → hunter_verifier<br>`INTELX_KEY` → intelx<br>`IPQS_KEY` → ipqualityscore_email<br>`LEAKLOOKUP_KEY` → leaklookup<br>`MAILBOXVALIDATOR_KEY` → mailboxvalidator<br>`PDL_KEY` → pdl_person_enrich<br>`SERPAPI_KEY` → serpapi_web<br>`SERPER_KEY` → serper_local_part, serper_web<br>`WHOISXML_KEY` → whoisxml_email_verification |
| **IP** | geojs, hudsonrock_ip, ipwho_is, nominatim_reverse_of_ip_coords, reverse_dns, shodan_internetdb | `ABSTRACT_IP_KEY` → abstract_ip<br>`ABUSECH_KEY` → urlhaus_host<br>`ABUSEIPDB_KEY` → abuseipdb<br>`CENSYS_TOKEN` → censys_host<br>`CRIMINALIP_KEY` → criminalip<br>`GREYNOISE_KEY` → greynoise_community<br>`HOSTIO_TOKEN` → hostio_ip_domains<br>`IP2LOCATION_KEY` → ip2location<br>`IPDATA_KEY` → ipdata<br>`IPGEOLOCATION_KEY` → ipgeolocation<br>`IPINFO_TOKEN` → ipinfo<br>`IPQS_KEY` → ipqualityscore<br>`LEAKIX_KEY` → leakix_host<br>`NETLAS_KEY` → netlas_host<br>`NETWORKSDB_KEY` → networksdb_ip<br>`ONYPHE_KEY` → onyphe_ip<br>`OPENCAGE_KEY` → opencage_reverse_of_ip_coords<br>`OTX_KEY` → otx<br>`PROXYCHECK_KEY` → proxycheck<br>`PULSEDIVE_KEY` → pulsedive_ip<br>`SERPER_KEY` → serper_web<br>`SHODAN_KEY` → shodan_host<br>`URLSCAN_KEY` → urlscan_ip<br>`VIRUSTOTAL_KEY` → virustotal_ip<br>`WHOISXML_KEY` → whoisxml_ip_geo<br>`XFORCE_KEY,XFORCE_PASSWORD` → xforce_ip<br>`ZOOMEYE_KEY` → zoomeye_host |
| **lat/lon and address** | nominatim_reverse, nominatim_search, sunrise_sunset | `OPENCAGE_KEY` → opencage<br>`SERPAPI_KEY` → serpapi_web<br>`SERPER_KEY` → serper_web<br>`WIGLE_API_NAME,WIGLE_API_TOKEN` → wigle_networks_nearby |
| **Name** | github_user_search | `NAMEAPI_KEY` → nameapi_parse<br>`PDL_KEY` → pdl_person_enrich, pdl_person_search<br>`SERPAPI_KEY` → serpapi_web<br>`SERPER_KEY` → serper_social, serper_web<br>`STACKEXCHANGE_KEY` → stackexchange_users |
| **Image** | img_exif, img_hashes, img_ocr (needs rapidocr or tesseract), img_qr | `SERPAPI_KEY` → serpapi_lens, serpapi_reverse, serpapi_yandex<br>`SERPER_KEY` → serper_lens<br>`OCRSPACE_KEY` → ocrspace_image<br>`IMAGGA_KEY,IMAGGA_SECRET` → imagga_tags<br>`GEMINI_KEY` → gemini_vision<br>`CF_ACCOUNT_ID,CF_API_TOKEN` → cf_detect, cf_caption<br>`HF_TOKEN` → hf_detect, hf_classify<br>`VIRUSTOTAL_KEY` → virustotal_image_hash |
| **Phone** | hudsonrock_username(phone), leakcheck_public | `ABSTRACT_PHONE_KEY` → abstract_phone<br>`NUMLOOKUPAPI_KEY` → numlookupapi<br>`NUMVERIFY_KEY` → numverify<br>`SERPAPI_KEY` → serpapi_web<br>`SERPER_KEY` → serper_web, serper_web_plain<br>`VERIPHONE_KEY` → veriphone |
| **Username** | github_user, github_user_search, gravatar_username, hudsonrock_username, keybase, leakcheck_public, site_probe | `LEAKLOOKUP_KEY` → leaklookup_username<br>`SERPAPI_KEY` → serpapi_web<br>`SERPER_KEY` → serper_web<br>`STACKEXCHANGE_KEY` → stackexchange_network_accounts, stackexchange_users |

## Extensible and customizable sources

The source list is **expandable and meant to be customized**. You can:

- **Add your own sources** (any API, RSS feed, local tool output, ...).
- **Drop in more free keys:** copy `keys.env.example` to `keys.env` and fill in whichever you have.
- **Plug in paid API tiers or paid keys.** Paid tiers of services that are already supported usually work with the **same key variable**; just put the paid key in `keys.env`. Only the provider's own limits change.
- Change or remove existing sources by editing the module in `sources.d/`.

The list will keep growing; contributions are welcome.

### How to add a source

1. **Add a key variable** (skip this for no-key sources): put `MYSERVICE_KEY=...` in `keys.env`, and add the same name to `keys.env.example` so others know about it.
2. **Add or modify a module** in `sources.d/`: create `sources.d/70_myservice.py` or append to an existing file.

Minimal source template:

```python
# sources.d/70_myservice.py
from osintlib import source, GET, POST, key

@source("ip", "myservice_ip", keys=["MYSERVICE_KEY"])     # target type(s), unique source name, required key var(s)
def _(c):                                                 # c = context: c.ip, c.email, c.domain, c.user, c.name, c.e164, c.q ...
    return GET(f"https://api.myservice.example/v1/ip/{c.ip}",
               headers={"Authorization": f"Bearer {key('MYSERVICE_KEY')}"})

@source(["email", "username"], "myservice_lookup")        # no keys=[] => no-key source; a list registers several types
def _(c):
    return GET("https://myservice.example/lookup", params={"q": c.v})
```

The function must return JSON-serializable data (dict/list). Raise `SourceError("message")` for custom failures. Optional decorator arguments: `phase=2` (runs after the first wave and can read `c.results`), and `summ=fn(data)` to supply a custom Markdown summary. Then check it with:

```bash
python3 pivothound.py --list-sources
python3 pivothound.py ip 8.8.8.8 --only myservice --pivot 0
```

## Example report (fake data)

The following is an illustration with **invented** values, not a real lookup.

````markdown
# OSINT report: email `jane.doe@example.com`
_Generated 2026-01-01 12:00 ET (America/New_York)_

**Sources answered:** 9/10 attempted. 2 more are wired but have no key yet (emailrep, intelx).

## Pivot tree (depth 1, cap 10/hop, 2 pivots)

```text
email `jane.doe@example.com`  **(target)**
├─ username `janedoe_example`  — via github_user_search → `items[0].login`  [8/9 sources answered]
└─ name `Jane Doe`  — via pdl_person_enrich → `data.full_name`  [4/4 sources answered]
```

## Source status

| Source | Status | Notes |
|---|---|---|
| gravatar | ok |  |
| xposedornot_breaches | ok |  |
| hudsonrock_email | ok |  |
| leakcheck_public | ok |  |

## gravatar
- **avatar_exists**: False
- no public Gravatar profile

## xposedornot_breaches
- 2 breaches: ExampleBreach2019, AnotherExample2021

## Skipped (no key)
- emailrep — needs EMAILREP_KEY
- intelx — needs INTELX_KEY

## Source call summary (quota-friendly)

| Source | Calls | OK | No data | Errors | Quota hit | Skipped |
|---|---|---|---|---|---|---|
| gravatar | 1 | 1 | 0 | 0 | 0 | 0 |

**Total API/web calls this run: 12** across 3 lookups (1 target + 2 pivots).
````

## Responsible use

PivotHound is for **lawful, authorized research only**: your own data, data you have permission to investigate, security research, journalism, due diligence and similar legitimate purposes.

- Follow the laws that apply to you (privacy, data protection, computer-misuse and anti-stalking laws).
- Respect each API's and website's **Terms of Service, robots rules and rate limits**. Free tiers have small quotas; use `--pivot`, `--pivot-cap`, `--only` and `--skip` sensibly.
- **Do not use it for stalking, harassment, doxxing, discrimination, or to build profiles of people without a lawful basis.**
- Results from third-party sources can be wrong, stale or about someone else with the same name. Verify before relying on them, especially low-confidence enrichment matches.
- Image mode never identifies people by face, and you should not try to work around that with other tools on pictures of private individuals.
- You are responsible for how you use the tool and for the keys you configure. The author provides it "as is", without warranty (see LICENSE).

## License

MIT © 2026 Loamranger (loamranger1313). See [LICENSE](LICENSE).
