"""Build the Threat Retrieval & Matching deck into one self-contained HTML file.

    python presentation/build.py

Reads presentation/src/ in name order (head, slides, components CSS, foot), injects the real data
files (vector, ATT&CK slice, full JSON notes) and embeds the Google Fonts as base64 so the deck
works offline. Writes presentation/threat-retrieval-matching.html.
"""
import html
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "src"
OUT = HERE / "threat-retrieval-matching.html"


def main() -> None:
    head = (SRC / "00-head.html").read_text(encoding="utf-8")
    css = (SRC / "40-components.css").read_text(encoding="utf-8")
    slides = "".join(p.read_text(encoding="utf-8") for p in sorted(SRC.glob("[1-3]*.html")))
    foot = (SRC / "90-foot.html").read_text(encoding="utf-8")

    head = head.replace("</style>", css + "\n</style>", 1)
    foot = foot.replace("/*@VEC@*/[]", (SRC / "vec0144.json").read_text(encoding="utf-8"))
    foot = foot.replace("/*@ATT@*/{nodes:[],edges:[]}", (SRC / "attgraph.json").read_text(encoding="utf-8"))

    def notes(m: re.Match) -> str:
        text = (SRC / m.group(1)).read_text(encoding="utf-8")
        return f'<aside class="notes">{html.escape(text)}</aside>'
    slides = re.sub(r'<aside class="notes" data-src="([^"]+)"></aside>', notes, slides)

    tmp = HERE / "_build.html"
    tmp.write_text(head + slides + foot, encoding="utf-8")
    subprocess.run([sys.executable, str(HERE / "inline_fonts.py"), str(tmp), str(OUT)], check=True)
    tmp.unlink()


if __name__ == "__main__":
    main()
