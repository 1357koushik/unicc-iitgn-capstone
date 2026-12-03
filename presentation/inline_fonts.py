"""Replace Google Fonts <link> tags in an HTML file with inline @font-face rules (base64 woff2),
so the page renders with its real fonts offline. Only the latin subset is kept.
Usage: python inline_fonts.py in.html out.html"""
import base64, re, sys, urllib.request

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
cache = {}

def get(url):
    if url not in cache:
        cache[url] = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=60).read()
    return cache[url]

def inline(css: str) -> str:
    out = []
    # keep only latin blocks (Google marks each block with /* latin */ etc.)
    for label, block in re.findall(r"/\* ([\w-]+) \*/\s*(@font-face\s*{[^}]*})", css):
        if label != "latin":
            continue
        def rep(m):
            data = base64.b64encode(get(m.group(1))).decode()
            return f"url(data:font/woff2;base64,{data})"
        out.append(re.sub(r"url\((https://[^)]+)\)", rep, block))
    return "\n".join(out)

src, dst = sys.argv[1], sys.argv[2]
html = open(src, encoding="utf-8").read()
links = re.findall(r'<link href="(https://fonts\.googleapis\.com/css2[^"]+)" rel="stylesheet">', html)
faces = "\n".join(inline(get(u.replace("&amp;", "&")).decode()) for u in links)
html = re.sub(r'<link rel="preconnect"[^>]*>\s*', "", html)
html = re.sub(r'<link href="https://fonts\.googleapis\.com/css2[^"]+" rel="stylesheet">', "", html)
html = html.replace("<style>", "<style>\n/* === EMBEDDED FONTS (offline-safe) === */\n" + faces + "\n", 1)
open(dst, "w", encoding="utf-8").write(html)
print(dst, len(html) // 1024, "KiB,", faces.count("@font-face"), "faces")
