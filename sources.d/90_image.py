"""Image sources (type `image`, run with `--image <path-or-url>`).

Local, no key:   img_hashes, img_exif (exiftool, else Pillow/piexif), img_ocr (rapidocr / tesseract), img_qr
Reverse search:  serper_lens, serpapi_lens, serpapi_reverse, serpapi_yandex   (need a PUBLIC image URL: pass a URL, or --image-url with a local file)
Cloud labeling:  ocrspace_image, imagga_tags, gemini_vision, cf_detect, cf_caption (OpenAI-compatible vision chat), hf_detect, hf_classify   (only run when their key is set; get a metadata-stripped JPEG copy)
There is deliberately NO face recognition / face search source here or anywhere in the toolkit.
"""
import glob, hashlib, json, os, re, shutil, subprocess, base64
from osintlib import source, GET, POST, key, KEYS, SourceError, HOME, trunc, basic
import imagemode as IM

I = "image"
def _img(c): return c.opts.get("img") or {}
def _path(c):
    p = _img(c).get("path")
    if not p: raise SourceError("no image prepared")
    return p
def _need_url(c):
    if c.opts.get("no_reverse"): return None, {"skipped": True, "reason": "--no-reverse"}
    u = _img(c).get("public_url")
    if not u: return None, {"skipped": True, "reason": "local file has no public URL: engines fetch the image themselves. Upload it somewhere you trust and pass --image-url URL (or give --image a URL)"}
    return u, None
def _no_cloud(c):
    if c.opts.get("no_cloud"): return {"skipped": True, "reason": "--no-cloud"}
    return None

# ============================================================ hashes
def _hashes_summ(d):
    L = [f"- file: {d['format']} {d['width']}x{d['height']} {d['mode']}, {d['size_bytes']:,} bytes" + (", animated (%d frames)" % d["frames"] if d.get("frames", 1) > 1 else "")]
    L += [f"- md5 `{d['md5']}`", f"- sha1 `{d['sha1']}`", f"- sha256 `{d['sha256']}`"]
    if d.get("perceptual"): L.append("- perceptual: " + ", ".join(f"{k} `{v}`" for k, v in d["perceptual"].items()))
    else: L.append(f"- perceptual hashes unavailable: {d.get('perceptual_note')}")
    L.append("- Compare perceptual hashes by Hamming distance (imagehash: `h1 - h2`); <= ~8 for phash/dhash usually means the same picture (resized, recompressed or lightly edited).")
    return "\n".join(L)

@source(I, "img_hashes", summ=_hashes_summ)
def _(c):
    from PIL import Image, ImageOps
    p = _path(c); data = open(p, "rb").read()
    im = Image.open(p)
    out = {"format": im.format, "width": im.size[0], "height": im.size[1], "mode": im.mode, "frames": getattr(im, "n_frames", 1), "size_bytes": len(data),
           "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(), "sha256": hashlib.sha256(data).hexdigest()}
    try:
        import imagehash
        g = ImageOps.exif_transpose(im).convert("RGB")
        out["perceptual"] = {"phash": str(imagehash.phash(g)), "dhash": str(imagehash.dhash(g)), "ahash": str(imagehash.average_hash(g)), "whash": str(imagehash.whash(g)), "colorhash": str(imagehash.colorhash(g))}
    except ImportError: out["perceptual_note"] = "pip install imagehash"
    return out

@source(I, "virustotal_image_hash", keys=["VIRUSTOTAL_KEY"])
def _(c):
    sha = hashlib.sha256(open(_path(c), "rb").read()).hexdigest()
    d = GET(f"https://www.virustotal.com/api/v3/files/{sha}", headers={"x-apikey": key("VIRUSTOTAL_KEY")}, ok_404=True)
    if d.get("_not_found"): d["note"] = "file hash not known to VirusTotal (normal for a private photo)"
    return d

# ============================================================ metadata
WIN = os.name == "nt"
def find_exiftool():
    """exiftool: $EXIFTOOL, PATH (exiftool / exiftool.exe), or a copy under ./vendor or ./exiftool. On Windows only exiftool.exe works (the Perl script needs Perl);
    download the Windows executable from https://exiftool.org (rename `exiftool(-k).exe` to `exiftool.exe`, keep its exiftool_files folder next to it) or just skip it: Pillow is the fallback."""
    cands = [os.environ.get("EXIFTOOL"), shutil.which("exiftool")]
    pats = ("vendor/exiftool*/exiftool.exe", "exiftool/exiftool.exe", "exiftool.exe") if WIN else ("vendor/exiftool-*/exiftool", "vendor/Image-ExifTool-*/exiftool", "exiftool/exiftool")
    for pat in pats: cands += sorted(glob.glob(os.path.join(HOME, pat)), reverse=True)
    for x in cands:
        if x and os.path.isfile(x): return x
    return None

def _exiftool_cmd(et):
    if et.lower().endswith(".exe"): return [et]
    if WIN:
        perl = shutil.which("perl")
        if not perl: raise OSError("exiftool script needs Perl on Windows; use exiftool.exe from https://exiftool.org")
        return [perl, et]
    return [et] if os.access(et, os.X_OK) else ["perl", et]

SKIP_GROUPS = {"System", "File", "ExifTool", "Composite"}
def _run_exiftool(et, path):
    base = _exiftool_cmd(et)
    def j(args):
        r = subprocess.run(base + ["-j", "-G1", "-a", "-u", "-struct", "-charset", "filename=utf8"] + args + [path], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
        if not r.stdout.strip(): raise SourceError("exiftool: " + (r.stderr.strip()[:200] or "no output"))
        return json.loads(r.stdout)[0]
    printed = j([])
    num = {}
    try: num = j(["-n", "-GPSLatitude", "-GPSLongitude", "-GPSAltitude", "-GPSAltitudeRef", "-GPSImgDirection", "-GPSSpeed", "-GPSHPositioningError"])
    except Exception: pass
    ver = subprocess.run(base + ["-ver"], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.strip()
    return printed, num, ver

def _pillow_meta(path):
    """Fallback without exiftool: Pillow EXIF/GPS/IPTC/XMP (+ piexif for the thumbnail if installed). Fewer tags than exiftool (no maker notes)."""
    from PIL import Image, ExifTags
    im = Image.open(path); tags, num = {}, {}
    ex = im.getexif()
    for k, v in ex.items():
        if k in (0x8769, 0x8825, 0xA005): continue
        tags["IFD0:" + ExifTags.TAGS.get(k, str(k))] = v
    for ifd_id, grp, T in ((0x8769, "ExifIFD", ExifTags.TAGS), (0xA005, "InteropIFD", ExifTags.TAGS)):
        try:
            for k, v in ex.get_ifd(ifd_id).items(): tags[f"{grp}:{T.get(k, k)}"] = v
        except Exception: pass
    gps = {}
    try:
        gps = dict(ex.get_ifd(0x8825))
        for k, v in gps.items(): tags["GPS:" + ExifTags.GPSTAGS.get(k, str(k))] = v
    except Exception: pass
    def dms(v, ref):
        d = float(v[0]) + float(v[1]) / 60 + float(v[2]) / 3600
        return -d if ref in ("S", "W") else d
    try:
        if 2 in gps and 4 in gps:
            num["GPS:GPSLatitude"] = dms(gps[2], gps.get(1)); num["GPS:GPSLongitude"] = dms(gps[4], gps.get(3))
        if 6 in gps: num["GPS:GPSAltitude"] = float(gps[6]) * (-1 if gps.get(5) in (1, b"\x01") else 1)
        if 17 in gps: num["GPS:GPSImgDirection"] = float(gps[17])
    except Exception: pass
    try:
        from PIL import IptcImagePlugin
        iptc = IptcImagePlugin.getiptcinfo(im) or {}
        names = {(2, 5): "ObjectName", (2, 25): "Keywords", (2, 55): "DateCreated", (2, 60): "TimeCreated", (2, 80): "By-line", (2, 90): "City", (2, 95): "Province-State", (2, 101): "Country-PrimaryLocationName", (2, 105): "Headline", (2, 110): "Credit", (2, 115): "Source", (2, 116): "CopyrightNotice", (2, 120): "Caption-Abstract"}
        for k, v in iptc.items():
            if isinstance(v, list): v = [x.decode("utf8", "replace") if isinstance(x, bytes) else x for x in v]
            elif isinstance(v, bytes): v = v.decode("utf8", "replace")
            tags["IPTC:" + names.get(k, f"{k[0]}:{k[1]}")] = v
    except Exception: pass
    xmp = im.info.get("xmp") or im.info.get("XML:com.adobe.xmp")
    if xmp:
        xs = xmp.decode("utf8", "replace") if isinstance(xmp, bytes) else str(xmp)
        for tag in ("CreatorTool", "Creator", "Rights", "Title", "Description", "CreateDate", "ModifyDate", "MetadataDate", "DocumentID", "OriginalDocumentID", "InstanceID"):
            m = re.search(rf"<(?:\w+):{tag}[^>]*>(.*?)</(?:\w+):{tag}>", xs, re.S)
            if m: tags["XMP:" + tag] = re.sub(r"<[^>]+>", " ", m.group(1)).strip()[:300]
        tags["XMP:_packet"] = f"present ({len(xs)} chars)"
    for k in ("comment", "dpi", "jfif", "adobe", "icc_profile"):
        if k in im.info:
            v = im.info[k]; tags["Other:" + k] = f"{len(v)} bytes" if isinstance(v, (bytes, bytearray)) else v
    try:
        import piexif
        ex2 = piexif.load(path)
        if ex2.get("thumbnail"): tags["IFD1:ThumbnailImage"] = f"({len(ex2['thumbnail'])} bytes embedded thumbnail)"
        mn = ex2.get("Exif", {}).get(piexif.ExifIFD.MakerNote)
        if mn: tags["ExifIFD:MakerNote"] = f"({len(mn)} bytes, not decoded without exiftool)"
    except Exception: pass
    tags["File:ImageSize"] = f"{im.size[0]}x{im.size[1]}"
    return {k: v for k, v in tags.items() if not isinstance(v, bytes)}, num

def _val(v):
    if isinstance(v, (list, tuple)): return ", ".join(str(x) for x in v)
    if isinstance(v, dict): return json.dumps(v)[:300]
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(v)).strip()

PATS = {
    "device": r"^(Make|Model|LensMake|LensModel|LensInfo|Lens|LensID|SerialNumber|BodySerialNumber|InternalSerialNumber|CameraSerialNumber|LensSerialNumber|OwnerName|CameraOwnerName|FirmwareVersion|HostComputer|DeviceManufacturer|DeviceModel|ImageUniqueID|UniqueCameraModel|ShutterCount|ImageCount|FileNumber|CameraTemperature|DeviceSettingDescription)$",
    "timestamps": r"^(DateTimeOriginal|CreateDate|DateTimeDigitized|ModifyDate|MetadataDate|DateCreated|TimeCreated|DigitalCreationDate|DigitalCreationTime|OffsetTime|OffsetTimeOriginal|OffsetTimeDigitized|SubSecTime|SubSecTimeOriginal|SubSecTimeDigitized|GPSDateStamp|GPSTimeStamp|GPSDateTime|DateTime|HistoryWhen|ThumbnailDateTime|TimeZone|DaylightSavings|DateSent|ReleaseDate)$",
    "software": r"^(Software|CreatorTool|ProcessingSoftware|HistorySoftwareAgent|HistoryAction|HistoryChanged|Format|DocumentID|OriginalDocumentID|InstanceID|DerivedFromDocumentID|DerivedFromInstanceID|PhotoshopQuality|HasCrop|History|ProfileCreator|ProfileDescription|ClaimGenerator|ClaimGeneratorInfo|AppVersion|Application)$",
    "author": r"^(Artist|Copyright|Creator|By-line|By-lineTitle|Byline|Credit|Source|CopyrightNotice|Rights|Owner|OwnerID|Author|Writer-Editor|Contact|CreatorWorkEmail|CreatorWorkURL|CreatorWorkTelephone|CreatorAddress|CreatorCity|CreatorCountry|CreatorRegion|CreatorPostalCode|CopyrightOwnerName|ImageCreator|Photographer|LicensorName|LicensorEmail|LicensorURL|UsageTerms|WebStatement|Publisher|AttributionName|AttributionURL|Instructions|SpecialInstructions|ImageSupplier|ObjectName|Headline|Title|XPAuthor|XPComment|XPKeywords|XPSubject|XPTitle)$",
    "description": r"^(ImageDescription|Description|Caption-Abstract|UserComment|Comment|Keywords|Subject|CatalogSets|Label|Rating|Location|City|Province-State|State|Country|Country-PrimaryLocationName|Sub-location|Sublocation|CountryCode|LocationShown.*|SceneType|Scene)$",
}
def _highlights(tags, num):
    """Group the interesting tags. `tags` is {"Group:Name": value}."""
    H = {k: {} for k in PATS}
    for full, v in tags.items():
        grp, _, name = full.rpartition(":")
        if grp.split("-")[0] in SKIP_GROUPS and not name.startswith("GPS"): continue
        if str(v).startswith("(Binary data") or not _val(v).strip(): continue
        for sect, rx in PATS.items():
            if re.match(rx, name, re.I):
                key_ = name if name not in H[sect] else full
                if key_ in H[sect] and H[sect][key_] == _val(v): continue
                H[sect][key_] = _val(v)[:300]; break
    gps = {}
    n = {k.split(":")[-1]: v for k, v in num.items()}
    la, lo = n.get("GPSLatitude"), n.get("GPSLongitude")
    if isinstance(la, (int, float)) and isinstance(lo, (int, float)) and not (la == 0 and lo == 0):
        gps = {"lat": round(la, 6), "lon": round(lo, 6)}
        if isinstance(n.get("GPSAltitude"), (int, float)): gps["altitude_m"] = round(n["GPSAltitude"], 1)
        if isinstance(n.get("GPSImgDirection"), (int, float)): gps["direction_deg"] = round(n["GPSImgDirection"], 1)
        if isinstance(n.get("GPSHPositioningError"), (int, float)): gps["accuracy_m"] = n["GPSHPositioningError"]
        gps["google_maps"] = f"https://www.google.com/maps?q={la:.6f},{lo:.6f}"; gps["openstreetmap"] = f"https://www.openstreetmap.org/?mlat={la:.6f}&mlon={lo:.6f}#map=17/{la:.6f}/{lo:.6f}"
    H["gps"] = gps
    other_gps = {k: _val(v)[:80] for k, v in tags.items() if k.rpartition(":")[2].startswith("GPS") and k.rpartition(":")[2] not in ("GPSLatitude", "GPSLongitude", "GPSLatitudeRef", "GPSLongitudeRef")}
    if other_gps: H["gps_other"] = other_gps
    return H

def _flags(tags, H, img):
    f = []
    exif_present = any(k.split(":")[0] in ("IFD0", "ExifIFD", "EXIF", "GPS", "IFD1", "InteropIFD", "MakerNotes") or "Maker" in k.split(":")[0] for k in tags if k.rpartition(":")[2] not in ("Orientation", "XResolution", "YResolution", "ResolutionUnit", "YCbCrPositioning", "ExifImageWidth", "ExifImageHeight"))
    if not exif_present: f.append("No camera EXIF at all: typical of a screenshot, a download from a platform that strips metadata (Facebook, Instagram, X, Signal, WhatsApp...) or a deliberately scrubbed file.")
    if H["gps"]: f.append("Embedded GPS coordinates: the photographer's position (or the position the device believed it had).")
    sw = " ".join(H["software"].values()).lower()
    for w, label in (("photoshop", "Adobe Photoshop"), ("lightroom", "Adobe Lightroom"), ("gimp", "GIMP"), ("snapseed", "Snapseed"), ("canva", "Canva"), ("picsart", "PicsArt"), ("affinity", "Affinity"), ("paint.net", "Paint.NET"), ("pixelmator", "Pixelmator"), ("facetune", "Facetune"), ("midjourney", "Midjourney"), ("dall-e", "DALL-E"), ("stable diffusion", "Stable Diffusion"), ("firefly", "Adobe Firefly"), ("openai", "OpenAI"), ("gemini", "Google Gemini"), ("imagen", "Google Imagen")):
        if w in sw: f.append(f"Software field mentions {label}: the file passed through (or was made by) that tool.")
    if any(re.search(r"c2pa|jumbf|contentcredentials|claim_?generator", k, re.I) for k in tags): f.append("C2PA / Content Credentials (JUMBF) data present: provenance manifest, inspect it with c2patool or contentcredentials.org/verify.")
    for k in tags:
        if re.search(r"digitalsourcetype", k, re.I) and "trained" in str(tags[k]).lower(): f.append("IPTC DigitalSourceType says AI-generated (trainedAlgorithmicMedia).")
    to, md = H["timestamps"].get("DateTimeOriginal"), H["timestamps"].get("ModifyDate") or H["timestamps"].get("DateTime")
    if to and md and to[:10] != md[:10]: f.append(f"ModifyDate ({md}) differs from DateTimeOriginal ({to}): edited or re-saved after capture.")
    if any(k.endswith("ThumbnailImage") or k.endswith("PreviewImage") or k.endswith("JpgFromRaw") for k in tags): f.append("Embedded thumbnail/preview present: it can still show the original framing if the picture was cropped afterwards (extract with `exiftool -b -ThumbnailImage`).")
    sn = [k for k in H["device"] if "serial" in k.lower()]
    if sn: f.append("Device serial number present: the same body can be linked across photos (search other images for it).")
    if H["author"]: f.append("Author/copyright/creator fields present (see table).")
    if img.get("source") == "url" and img.get("http_last_modified"): f.append(f"Server Last-Modified header for the URL: {img['http_last_modified']} (when the host's copy last changed, not when it was taken).")
    return f

def _exif_summ(d):
    H = d["highlights"]; L = [f"- engine: {d['engine']}; {d['tag_count']} tags read"]
    g = H.get("gps") or {}
    if g:
        L.append(f"- **GPS: {g['lat']}, {g['lon']}**" + (f", altitude {g['altitude_m']} m" if "altitude_m" in g else "") + (f", facing {g['direction_deg']}°" if "direction_deg" in g else "") + (f", accuracy ±{g['accuracy_m']} m" if "accuracy_m" in g else "") + f"  ([Google Maps]({g['google_maps']}), [OSM]({g['openstreetmap']}))")
    else: L.append("- GPS: none embedded")
    for sect, title in (("device", "Device"), ("timestamps", "Timestamps"), ("software", "Software / editing"), ("author", "Author / rights"), ("description", "Description / location text")):
        if H.get(sect): L += [f"- **{title}:**"] + [f"  - {k}: {trunc(v, 160)}" for k, v in list(H[sect].items())[:24]]
    if H.get("gps_other"): L.append("- other GPS tags: " + "; ".join(f"{k.rpartition(':')[2]}={v}" for k, v in list(H["gps_other"].items())[:8]))
    if d["flags"]: L += ["- **Flags:**"] + [f"  - {x}" for x in d["flags"]]
    other = sorted({k.split(":")[0] for k in d["all_tags"]})
    L.append(f"- tag groups present: {', '.join(other)} (every tag is in raw/img_exif.json)")
    return "\n".join(L)

@source(I, "img_exif", summ=_exif_summ)
def _(c):
    p = _path(c); et = find_exiftool(); engine = None
    if et:
        try:
            printed, num, ver = _run_exiftool(et, p); engine = f"exiftool {ver}"
            tags = {k: v for k, v in printed.items() if k != "SourceFile"}
            num = {k: v for k, v in num.items() if k != "SourceFile"}
        except (OSError, subprocess.SubprocessError, ValueError): et = None
    if not et:
        tags, num = _pillow_meta(p)
        engine = "Pillow" + (" + piexif" if _has("piexif") else "") + " fallback (install exiftool for maker notes, XMP history and more)"
    tags = {k: v for k, v in tags.items() if not (k.split(":")[0] in ("System", "ExifTool") or k.endswith(("Directory", "FileName", "SourceFile")))}
    H = _highlights(tags, num)
    return {"engine": engine, "tag_count": len(tags), "highlights": H, "flags": _flags(tags, H, _img(c)), "all_tags": {k: (_val(v)[:400]) for k, v in tags.items()}}

def _has(m):
    try: __import__(m); return True
    except Exception: return False

# ============================================================ OCR + QR
LEAD_RX = {"emails": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "urls": r"(?:https?://|www\.)[^\s\"'<>]+", "handles": r"(?<![\w@])@[A-Za-z0-9_.]{3,30}",
           "phones": r"(?<!\d)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)", "ips": r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "domains": r"\b[a-z0-9-]{2,}\.(?:com|net|org|io|co|us|uk|de|ru|info|biz|app|dev|me|tv|xyz)\b"}
def leads_from(text):
    out = {}
    for k, rx in LEAD_RX.items():
        v = sorted({m.strip(".,;:)") for m in re.findall(rx, text, re.I)})
        if v: out[k] = v[:20]
    return out

def _ocr_summ(d):
    if d.get("engine") is None: return "- no OCR engine available. Install one: `pip install rapidocr-onnxruntime` (pure pip, bundled models) or `sudo apt install tesseract-ocr` (+ `pip install pytesseract`)."
    L = [f"- engine: {d['engine']}; {len(d['lines'])} text lines"]
    if d["lines"]: L += ["", "```text", d["text"][:2500], "```"]
    else: L.append("- no text found")
    if d.get("leads"): L += ["- possible leads in the text (not verified): " + "; ".join(f"{k}: {', '.join(f'`{x}`' for x in v[:6])}" for k, v in d["leads"].items())]
    return "\n".join(L)

@source(I, "img_ocr", summ=_ocr_summ)
def _(c):
    p = _path(c); lines, engine = [], None
    try:
        from rapidocr_onnxruntime import RapidOCR
        from PIL import Image, ImageOps
        import numpy as np
        im = ImageOps.exif_transpose(Image.open(p)).convert("RGB")
        if max(im.size) > 3000: im.thumbnail((3000, 3000))
        res, _ = RapidOCR()(np.array(im)[:, :, ::-1])
        for box, txt, sc in (res or []):
            lines.append({"text": txt, "conf": round(float(sc), 3), "y": int(min(pt[1] for pt in box)), "x": int(min(pt[0] for pt in box))})
        lines.sort(key=lambda r: (r["y"] // 12, r["x"]))
        engine = "rapidocr-onnxruntime (local)"
    except ImportError: pass
    tess = shutil.which("tesseract") or next((x for x in (r"C:\Program Files\Tesseract-OCR\tesseract.exe", r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe") if WIN and os.path.isfile(x)), None)
    if engine is None and tess:
        r = subprocess.run([tess, p, "stdout", "--psm", "11"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        lines = [{"text": t.strip(), "conf": None} for t in r.stdout.splitlines() if t.strip()]; engine = "tesseract (local)"
    if engine is None: return {"engine": None, "lines": [], "text": "", "leads": {}}
    text = "\n".join(l["text"] for l in lines)
    return {"engine": engine, "lines": lines, "text": text, "leads": leads_from(text)}

def _qr_summ(d):
    if not d["codes"]: return "- no QR code found" + (f" ({d['note']})" if d.get("note") else "")
    return "\n".join(f"- QR payload: `{trunc(x, 300)}`" for x in d["codes"])

@source(I, "img_qr", summ=_qr_summ)
def _(c):
    try:
        import cv2, numpy as np
    except ImportError: return {"codes": [], "note": "pip install opencv-python-headless to decode QR codes"}
    from PIL import Image, ImageOps
    im = np.array(ImageOps.exif_transpose(Image.open(_path(c))).convert("RGB"))[:, :, ::-1].copy()
    det, codes = cv2.QRCodeDetector(), []
    for scale in (1.0, 0.5, 2.0):
        img = cv2.resize(im, None, fx=scale, fy=scale) if scale != 1.0 else im
        try:
            ok, vals, _pts, _ = det.detectAndDecodeMulti(img)
            codes = [v for v in (vals or []) if v] if ok else []
        except cv2.error: codes = []
        if codes: break
    return {"codes": sorted(set(codes))}

# ============================================================ reverse image search (public URL required)
def _rev_item(it):
    return {"title": it.get("title") or "", "source": it.get("source") or it.get("displayed_link") or "", "link": it.get("link") or it.get("url") or ""}
def _rev_summ(label, lists):
    def f(d):
        L, n = [], 0
        for name, items in lists(d):
            if not items: continue
            L.append(f"- **{name}** ({len(items)}):")
            for it in items[:10]:
                x = _rev_item(it); n += 1
                L.append(f"  - {trunc(x['title'], 90) or '(no title)'} — {x['source'][:40]} — {x['link'][:160]}")
        if d.get("query_hint"): L.insert(0, f"- engine's best guess: {d['query_hint']}")
        return "\n".join(L) or "- no matches returned"
    return f

def _serper_lens_lists(d): return [("organic matches", d.get("organic") or [])]
@source(I, "serper_lens", keys=["SERPER_KEY"], summ=_rev_summ("Serper Lens", _serper_lens_lists))
def _(c):
    u, skip = _need_url(c)
    if skip: return skip
    return POST("https://google.serper.dev/lens", headers={"X-API-KEY": key("SERPER_KEY"), "Content-Type": "application/json"}, json_body={"url": u})

def _lens_lists(d):
    ex = d.get("exact_matches") or []
    kg = d.get("knowledge_graph") or []
    return [("exact matches", ex), ("visual matches", d.get("visual_matches") or []), ("knowledge graph", kg if isinstance(kg, list) else [kg]), ("related content", d.get("related_content") or [])]
@source(I, "serpapi_lens", keys=["SERPAPI_KEY"], summ=_rev_summ("SerpApi Google Lens", _lens_lists))
def _(c):
    u, skip = _need_url(c)
    if skip: return skip
    d = GET("https://serpapi.com/search.json", params={"engine": "google_lens", "url": u, "api_key": key("SERPAPI_KEY")})
    if not d.get("visual_matches") and not d.get("exact_matches"):    # famous subjects can come back as an AI-overview token only: ask for the match list explicitly (1 extra credit)
        d2 = GET("https://serpapi.com/search.json", params={"engine": "google_lens", "url": u, "type": "visual_matches", "api_key": key("SERPAPI_KEY")})
        d["visual_matches"] = d2.get("visual_matches") or []; d["_retried_type_visual_matches"] = True
    d.pop("ai_overview", None)       # only an opaque page_token
    return d

def _rev_lists(d): return [("image results", d.get("image_results") or []), ("visual matches", d.get("visual_matches") or [])]
@source(I, "serpapi_reverse", keys=["SERPAPI_KEY"], summ=_rev_summ("SerpApi google_reverse_image", _rev_lists))
def _(c):
    u, skip = _need_url(c)
    if skip: return skip
    d = GET("https://serpapi.com/search.json", params={"engine": "google_reverse_image", "image_url": u, "api_key": key("SERPAPI_KEY")})
    q = (d.get("search_information") or {}).get("query_displayed")
    if q: d["query_hint"] = q
    return d

def _yandex_lists(d):
    tags = [{"title": t.get("text") or t.get("title") or t.get("tag") or str(t), "link": t.get("link") or "", "source": "tag"} for t in (d.get("image_tags") or []) if isinstance(t, dict)]
    return [("Yandex tags", tags), ("image results", d.get("image_results") or []), ("similar images", d.get("similar_images") or [])]
@source(I, "serpapi_yandex", keys=["SERPAPI_KEY"], summ=_rev_summ("SerpApi Yandex", _yandex_lists))
def _(c):
    u, skip = _need_url(c)
    if skip: return skip
    return GET("https://serpapi.com/search.json", params={"engine": "yandex_images", "url": u, "api_key": key("SERPAPI_KEY")})

# ============================================================ cloud labeling / OCR (keys optional; metadata-stripped copy is uploaded)
NO_FACE_PROMPT = ("Describe this image for an investigator in plain factual terms: scene, setting, notable objects, any visible text or signage (transcribe it exactly, with language), "
                  "landmarks or architecture, vehicles, weather/season/time-of-day cues, and anything that hints at the country, region or city. "
                  "Do NOT identify or name any real person, and do not guess identity, ethnicity, age or other traits of people from their faces or bodies; just say how many people are visible and what they are doing. "
                  "If you recognise a landmark or place say so with a confidence (high/medium/low) and why.")

def _list_summ(title_key, score_key="score", n=15):
    def f(d):
        items = d.get("items") or []
        if d.get("text") is not None and not items: return "```text\n" + (d["text"][:2500] or "(no text found)") + "\n```" + (f"\n- engine: {d.get('engine','')}" if d.get("engine") else "")
        return "\n".join(f"- {x.get(title_key)}" + (f" ({x.get(score_key)})" if x.get(score_key) is not None else "") for x in items[:n]) or "- nothing returned"
    return f

def _ocrspace_summ(d):
    t = d.get("text", "")
    L = ["```text", t[:2500] or "(no text found)", "```"]
    lead = leads_from(t)
    if lead: L.append("- possible leads: " + "; ".join(f"{k}: {', '.join(f'`{x}`' for x in v[:6])}" for k, v in lead.items()))
    return "\n".join(L)
@source(I, "ocrspace_image", keys=["OCRSPACE_KEY"], summ=_ocrspace_summ)
def _(c):
    s = _no_cloud(c)
    if s: return s
    body = IM.cloud_copy(_path(c), 2400, 950_000)             # free plan: 1 MB limit
    d = POST("https://api.ocr.space/parse/image", headers={"apikey": key("OCRSPACE_KEY")}, data={"OCREngine": "2", "scale": "true", "isOverlayRequired": "false", "detectOrientation": "true"}, files={"file": ("image.jpg", body, "image/jpeg")}, timeout=90)
    if d.get("IsErroredOnProcessing"): raise SourceError("OCR.space: " + _val(d.get("ErrorMessage") or d.get("ErrorDetails")), "quota" if "limit" in _val(d.get("ErrorMessage")).lower() else "error")
    return {"text": "\n".join(r.get("ParsedText", "") for r in d.get("ParsedResults", [])).strip(), "exit_code": d.get("OCRExitCode")}

def _imagga_summ(d): return "\n".join(f"- {t['tag'].get('en')} ({round(t['confidence'])}%)" for t in (d.get("result", {}).get("tags") or [])[:20]) or "- no tags"
@source(I, "imagga_tags", keys=["IMAGGA_KEY", "IMAGGA_SECRET"], summ=_imagga_summ)
def _(c):
    s = _no_cloud(c)
    if s: return s
    body = IM.cloud_copy(_path(c), 1600, 4_000_000)
    return POST("https://api.imagga.com/v2/tags", headers={"Authorization": basic(key("IMAGGA_KEY"), key("IMAGGA_SECRET"))}, files={"image": ("image.jpg", body, "image/jpeg")}, timeout=60)

def _gemini_summ(d): return d.get("text") or "- empty response"
@source(I, "gemini_vision", keys=["GEMINI_KEY"], summ=_gemini_summ)
def _(c):
    s = _no_cloud(c)
    if s: return s
    model = KEYS.get("GEMINI_MODEL") or os.environ.get("GEMINI_MODEL") or "gemini-flash-latest"
    body = IM.cloud_copy(_path(c), 1600, 3_000_000)
    d = POST(f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent", headers={"x-goog-api-key": key("GEMINI_KEY"), "Content-Type": "application/json"},
             json_body={"contents": [{"parts": [{"text": NO_FACE_PROMPT}, {"inline_data": {"mime_type": "image/jpeg", "data": base64.b64encode(body).decode()}}]}]}, timeout=90)
    parts = (((d.get("candidates") or [{}])[0].get("content") or {}).get("parts")) or []
    txt = "\n".join(p.get("text", "") for p in parts).strip()
    if not txt: raise SourceError("Gemini returned no text: " + trunc(json.dumps(d.get("promptFeedback") or d)[:300], 300))
    return {"model": model, "text": txt, "note": "free-tier Gemini API requests may be used by Google to improve its products; the image sent had its metadata stripped"}

def _cf_url(model): return f"https://api.cloudflare.com/client/v4/accounts/{key('CF_ACCOUNT_ID')}/ai/run/{model}"
def _cf_hdr(): return {"Authorization": f"Bearer {key('CF_API_TOKEN')}"}
def _detect_summ(d):
    seen = {}
    for x in d.get("items") or []: seen.setdefault(x["label"], []).append(x["score"])
    return "\n".join(f"- {k} x{len(v)} (best {max(v)})" for k, v in sorted(seen.items(), key=lambda kv: -max(kv[1]))) or "- nothing detected"
@source(I, "cf_detect", keys=["CF_ACCOUNT_ID", "CF_API_TOKEN"], summ=_detect_summ)
def _(c):
    s = _no_cloud(c)
    if s: return s
    d = POST(_cf_url("@cf/facebook/detr-resnet-50"), headers=dict(_cf_hdr(), **{"Content-Type": "application/octet-stream"}), data=IM.cloud_copy(_path(c), 1200, 3_000_000), timeout=90)
    if d.get("success") is False: raise SourceError("Cloudflare: " + _val(d.get("errors")))
    return {"items": [{"label": r.get("label"), "score": round(r.get("score", 0), 2)} for r in (d.get("result") or []) if r.get("score", 0) >= 0.4]}

@source(I, "cf_caption", keys=["CF_ACCOUNT_ID", "CF_API_TOKEN"], summ=_gemini_summ)
def _(c):
    s = _no_cloud(c)
    if s: return s
    model = KEYS.get("CF_VISION_MODEL") or os.environ.get("CF_VISION_MODEL") or "@cf/mistralai/mistral-small-3.1-24b-instruct"    # llava-1.5 was retired by Cloudflare (HTTP 410)
    uri = "data:image/jpeg;base64," + base64.b64encode(IM.cloud_copy(_path(c), 1024, 700_000)).decode()
    d = POST(f"https://api.cloudflare.com/client/v4/accounts/{key('CF_ACCOUNT_ID')}/ai/v1/chat/completions", headers=_cf_hdr(),
             json_body={"model": model, "max_tokens": 600, "messages": [{"role": "user", "content": [{"type": "text", "text": NO_FACE_PROMPT}, {"type": "image_url", "image_url": {"url": uri}}]}]}, timeout=120)
    txt = ((((d.get("choices") or [{}])[0]).get("message") or {}).get("content") or "").strip()
    if not txt: raise SourceError("Cloudflare returned no text: " + trunc(json.dumps(d)[:300], 300))
    return {"model": model, "text": txt}

def _hf(model, c):
    body = IM.cloud_copy(_path(c), 1024, 3_000_000)
    return POST(f"https://router.huggingface.co/hf-inference/models/{model}", headers={"Authorization": f"Bearer {key('HF_TOKEN')}", "Content-Type": "image/jpeg"}, data=body, timeout=90)
@source(I, "hf_detect", keys=["HF_TOKEN"], summ=_detect_summ)
def _(c):
    s = _no_cloud(c)
    if s: return s
    d = _hf("facebook/detr-resnet-50", c)
    return {"items": [{"label": r.get("label"), "score": round(r.get("score", 0), 2)} for r in d if r.get("score", 0) >= 0.4]} if isinstance(d, list) else d
@source(I, "hf_classify", keys=["HF_TOKEN"], summ=_list_summ("label"))
def _(c):
    s = _no_cloud(c)
    if s: return s
    d = _hf("google/vit-base-patch16-224", c)
    return {"items": [{"label": r.get("label"), "score": round(r.get("score", 0), 2)} for r in d[:10]]} if isinstance(d, list) else d
