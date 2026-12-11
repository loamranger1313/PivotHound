"""imagemode - helpers for PivotHound image lookups (`--image <path-or-url>`).

Local analysis (metadata, hashes, OCR, QR) never leaves the machine. Reverse-image engines need a public URL; cloud labelers only run when you
configured their key and always receive a metadata-stripped, downscaled JPEG copy (never the original file).

DELIBERATE EXCLUSION: nothing in this tool identifies people by face. No face recognition, face search (PimEyes, FaceCheck.id, ...),
face embeddings or face matching are used, and the cloud/vision prompts explicitly forbid identifying individuals.
"""
import io, os, re, urllib.parse
import requests

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
BOT_UA = "pivothound/1.1 (+https://github.com/loamranger1313/PivotHound)"
MAX_BYTES = 40 * 1024 * 1024
EXT = {"JPEG": ".jpg", "PNG": ".png", "GIF": ".gif", "WEBP": ".webp", "TIFF": ".tif", "BMP": ".bmp", "MPO": ".jpg", "HEIF": ".heic", "AVIF": ".avif"}

class ImageError(Exception): pass

def _pil():
    from PIL import Image
    try:
        import pillow_heif; pillow_heif.register_heif_opener()      # optional: HEIC/HEIF support
    except Exception: pass
    return Image

def prepare(val, outdir, image_url=None):
    """Resolve `--image` into {path, public_url, source, ...}. A URL input is downloaded into the report dir (kept for reference)."""
    try: Image = _pil()
    except ImportError: raise ImageError("image mode needs Pillow: pip install -r requirements-image.txt") from None
    info = {"input": val}
    if re.match(r"^https?://", val, re.I):
        try:
            r = requests.get(val, headers={"User-Agent": BOT_UA, "Accept": "image/*,*/*;q=0.5"}, timeout=40, stream=True)   # honest UA first (Wikimedia etc. require one)
            if r.status_code in (403, 406): r = requests.get(val, headers={"User-Agent": UA, "Accept": "image/*,*/*;q=0.5"}, timeout=40, stream=True)   # some CDNs block non-browser UAs
        except requests.RequestException as e: raise ImageError(f"download failed: {type(e).__name__}: {e}") from None
        if r.status_code >= 400: raise ImageError(f"download failed: HTTP {r.status_code}")
        buf = b""
        for chunk in r.iter_content(65536):
            buf += chunk
            if len(buf) > MAX_BYTES: raise ImageError(f"image larger than {MAX_BYTES // 1048576} MB; refusing")
        try:
            im = Image.open(io.BytesIO(buf)); fmt = im.format
        except Exception as e: raise ImageError(f"URL did not return a readable image ({r.headers.get('content-type','?')}): {e}")
        path = os.path.join(outdir, "image_input" + EXT.get(fmt, ".img")); open(path, "wb").write(buf)
        info.update(path=path, source="url", public_url=val, content_type=r.headers.get("content-type", ""), http_last_modified=r.headers.get("last-modified", ""), downloaded_copy=path)
    else:
        path = os.path.abspath(os.path.expanduser(val))
        if not os.path.isfile(path): raise ImageError(f"file not found: {path}")
        try: Image.open(path).verify()
        except Exception as e: raise ImageError(f"not a readable image: {e}")
        info.update(path=path, source="file", public_url=None)
        if image_url:
            if not re.match(r"^https?://", image_url, re.I): raise ImageError("--image-url must be an http(s) URL")
            info["public_url"] = image_url; info["url_note"] = "supplied with --image-url; assumed to be the same picture as the local file"
    info["size_bytes"] = os.path.getsize(info["path"])
    return info

def manual_links(public_url=None):
    """Always-printed manual reverse-search links. With a public URL they are one-click; otherwise they are the upload pages."""
    if public_url:
        u = urllib.parse.quote(public_url, safe="")
        return [("Google Lens", f"https://lens.google.com/uploadbyurl?url={u}"),
                ("Bing Visual Search", f"https://www.bing.com/images/search?view=detailv2&iss=sbi&form=SBIVSP&sbisrc=UrlPaste&q=imgurl:{u}"),
                ("Yandex Images", f"https://yandex.com/images/search?rpt=imageview&url={u}"),
                ("TinEye", f"https://tineye.com/search?url={u}"),
                ("Baidu Images", f"https://graph.baidu.com/details?isfromtusoupc=1&tn=pc&carousel=0&promotion_name=pc_image_shituindex&extUiData%5BisLogoShow%5D=1&image={u}")]
    return [("Google Lens (upload)", "https://lens.google.com/"), ("Bing Visual Search (upload)", "https://www.bing.com/visualsearch"),
            ("Yandex Images (upload via the camera icon)", "https://yandex.com/images/"), ("TinEye (upload)", "https://tineye.com/"), ("Baidu Images (upload)", "https://graph.baidu.com/pcpage/index?tpl_from=pc")]

def cloud_copy(path, max_side=1600, max_bytes=None):
    """Re-encode as a metadata-free (no EXIF/GPS/XMP) RGB JPEG, downscaled; returns bytes. Used for every cloud upload."""
    Image = _pil()
    from PIL import ImageOps
    im = ImageOps.exif_transpose(Image.open(path)); im.load()
    if im.mode not in ("RGB", "L"):
        bg = Image.new("RGB", im.size, (255, 255, 255))
        im = im.convert("RGBA"); bg.paste(im, mask=im.split()[-1]); im = bg
    elif im.mode == "L": im = im.convert("RGB")
    side = max_side
    while True:
        w = im.copy(); w.thumbnail((side, side))
        for q in (88, 78, 66, 54, 42):
            b = io.BytesIO(); w.save(b, "JPEG", quality=q, optimize=True)         # fresh save: no exif/icc/xmp carried over
            if not max_bytes or b.tell() <= max_bytes: return b.getvalue()
        if side <= 200: return b.getvalue()
        side = int(side * 0.75)

def disclaimer():
    return ("_Face policy: this tool deliberately does not identify people by face (no face recognition, face search, face embeddings or matching). "
            "Pictures of people are analysed only for non-identifying context: text, objects, scene, location clues and metadata._")

def _n(results, name, fn):
    try: return fn(results.get(name) or {})
    except Exception: return None

def head(img, results, geo=None):
    """Top-of-report block for image lookups: key findings, manual reverse-search links, reverse-search requirement, face policy."""
    L = ["## Image", ""]
    L.append(f"- input: `{img.get('input')}` ({'downloaded from URL' if img.get('source') == 'url' else 'local file'}; {img.get('size_bytes', 0):,} bytes)")
    if img.get("downloaded_copy"): L.append(f"- local copy kept in this report: `{os.path.basename(img['downloaded_copy'])}`")
    L.append("- public URL for reverse search: " + (f"`{img['public_url']}`" + (f" ({img['url_note']})" if img.get("url_note") else "") if img.get("public_url") else "**none**, so the Google Lens / SerpApi / Serper / Yandex reverse sources were skipped. Local files must be reachable by the engines: host the file somewhere you trust and re-run with `--image-url <URL>`, or use the manual upload links below."))
    h = results.get("img_hashes") or {}
    if h: L.append(f"- sha256 `{h.get('sha256')}`" + (f"; phash `{h['perceptual']['phash']}`" if h.get("perceptual") else ""))
    L += ["", "### Key findings", ""]
    ex = results.get("img_exif") or {}; H = ex.get("highlights") or {}
    g = H.get("gps") or {}
    L.append(f"- **GPS:** {g['lat']}, {g['lon']}" + (f" (altitude {g['altitude_m']} m)" if 'altitude_m' in g else "") + f" — [map]({g['google_maps']})" if g else "- GPS: none embedded")
    if geo: L.append(f"  - reverse geocode: {geo}")
    dev = H.get("device") or {}
    mm = " ".join(x for x in (dev.get("Make"), dev.get("Model")) if x)
    L.append(f"- device: {mm or 'not recorded'}" + (f"; lens {dev['LensModel']}" if dev.get("LensModel") else "") + ("; serial present" if any("serial" in k.lower() for k in dev) else ""))
    ts = H.get("timestamps") or {}
    L.append("- taken: " + (ts.get("DateTimeOriginal") or ts.get("CreateDate") or "no capture timestamp") + (f" (modified {ts['ModifyDate']})" if ts.get("ModifyDate") and ts.get("ModifyDate") != ts.get("DateTimeOriginal") else ""))
    if H.get("software"): L.append("- software: " + "; ".join(f"{v}" for k, v in list(H["software"].items())[:4]))
    if H.get("author"): L.append("- author/rights: " + "; ".join(f"{k}={v[:60]}" for k, v in list(H["author"].items())[:5]))
    for f in (ex.get("flags") or [])[:6]: L.append(f"- flag: {f}")
    ocr = results.get("img_ocr") or {}
    if ocr.get("lines"): L.append(f"- OCR: {len(ocr['lines'])} text lines" + ("; leads: " + "; ".join(f"{k} {', '.join(v[:3])}" for k, v in ocr["leads"].items()) if ocr.get("leads") else ""))
    elif ocr.get("engine") is None and "img_ocr" in results: L.append("- OCR: no engine installed (see img_ocr section)")
    qr = (results.get("img_qr") or {}).get("codes")
    if qr: L.append("- QR codes: " + "; ".join(f"`{x[:80]}`" for x in qr))
    rv = {"serper_lens": _n(results, "serper_lens", lambda d: len(d.get("organic") or [])), "serpapi_lens": _n(results, "serpapi_lens", lambda d: len(d.get("visual_matches") or [])),
          "serpapi_reverse": _n(results, "serpapi_reverse", lambda d: len(d.get("image_results") or []) + len(d.get("visual_matches") or [])), "serpapi_yandex": _n(results, "serpapi_yandex", lambda d: len(d.get("image_results") or []))}
    ran = {k: v for k, v in rv.items() if v and k in results and not results[k].get("skipped")}
    if ran: L.append("- reverse-image matches: " + ", ".join(f"{k} {v}" for k, v in ran.items()))
    cloud = [k for k in ("ocrspace_image", "imagga_tags", "gemini_vision", "cf_detect", "cf_caption", "hf_detect", "hf_classify") if k in results and not results[k].get("skipped")]
    if cloud: L.append("- cloud labelers that answered (metadata-stripped copy sent): " + ", ".join(cloud))
    L += ["", "### Manual reverse image search", "", "Always worth trying by hand: each engine indexes different sites (Yandex and Bing are often better than Google for places, scenes and products; TinEye is good at finding the earliest copy).", ""]
    L += [f"- [{n}]({u})" for n, u in manual_links(img.get("public_url"))]
    L += ["", disclaimer(), ""]
    return L
