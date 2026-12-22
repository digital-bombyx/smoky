"""Builds the translated pages of the site: site/ru/, site/zh-CN/ and so on.

site/index.html is the only page edited by hand. A translation is a file
site/i18n/<language>.json: the English text exactly as it stands in
index.html (inner HTML, any whitespace) -> the translated text. Text with no
translation stays in English, so a change in index.html never breaks the
site. pages.yml runs this script on every deploy; the output isn't committed.

    python scripts/build-site.py            build, warn about gaps
    python scripts/build-site.py --check    the same, but gaps are an error

Preview: python -m http.server -d site
"""

import html.parser
import json
import pathlib
import re
import sys

SITE = pathlib.Path(__file__).resolve().parent.parent / "site"
URL = "https://db-smoky.site/"
# Attributes that hold visible text
ATTRS = "alt|content|aria-label|data-done|data-fail"


def flexible(text):
    return r"\s+".join(re.escape(w) for w in text.split())


def translate(page, strings):
    """Returns the page and the keys that are no longer in index.html."""
    unused = []
    # Longest first: a short text may be a part of a longer one. Finished
    # pieces are hidden behind markers so they aren't translated twice.
    done = []

    def put(text):
        done.append(text)
        return f"\0{len(done) - 1}\0"

    for en in sorted(strings, key=len, reverse=True):
        body = flexible(en)
        new = strings[en]
        page, a = re.subn(
            rf"(>\s*){body}(?=\s*<)", lambda m: m[1] + put(new), page
        )
        page, b = re.subn(
            rf'(\b(?:{ATTRS})="){body}(?=")',
            lambda m: m[1] + put(new.replace('"', "&quot;")),
            page,
        )
        if a + b == 0:
            unused.append(en)
    return re.sub("\0(\\d+)\0", lambda m: done[int(m[1])], page), unused


class Text(html.parser.HTMLParser):
    """Visible text of a page, for finding what isn't translated."""

    def __init__(self, page):
        super().__init__()
        self.found, self.skip = set(), 0
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        self.skip += tag in ("style", "script")
        for name, value in attrs:
            if name in ATTRS.split("|") and value:
                self.add(value)

    def handle_endtag(self, tag):
        self.skip -= tag in ("style", "script")

    def handle_data(self, data):
        if not self.skip:
            self.add(data)

    def add(self, text):
        text = " ".join(text.split())
        if re.search(r"[A-Za-z]{2}", text):
            self.found.add(text)


def build(english, file):
    lang = file.stem
    data = json.loads(file.read_text(encoding="utf-8"))
    page, unused = translate(english, data["strings"])
    page = page.replace('<html lang="en">', f'<html lang="{lang}">')
    page = page.replace(
        f'<link rel="canonical" href="{URL}">',
        f'<link rel="canonical" href="{URL}{lang}/">',
    ).replace(f'property="og:url" content="{URL}"', f'property="og:url" content="{URL}{lang}/"')
    page = page.replace("/blob/main/README.md", f"/blob/main/{data['readme']}")

    # Language switcher: this page is one folder deeper and is the current one
    page = page.replace(' aria-current="page"', "")
    page = page.replace(f'data-lang="{lang}"', f'data-lang="{lang}" aria-current="page"')
    page = re.sub(r'(data-lang="[^"]+"[^>]* href=")(?:\./)?', r"\1../", page)

    # Pictures: own ones (assets/<lang>/) where they exist
    def asset(m):
        own = SITE / "assets" / lang / m[2]
        return f"{m[1]}../assets/{lang + '/' if own.exists() else ''}{m[2]}"

    page = re.sub(r'((?:src|href)=")assets/([^"]+)', asset, page)

    out = SITE / lang / "index.html"
    out.parent.mkdir(exist_ok=True)
    out.write_text(page, encoding="utf-8", newline="\n")

    same = set(data.get("same", []))
    left = sorted((Text(page).found & Text(english).found) - same)
    return unused, left


def main():
    english = (SITE / "index.html").read_text(encoding="utf-8")
    gaps = 0
    for file in sorted((SITE / "i18n").glob("*.json")):
        unused, left = build(english, file)
        print(f"{file.stem}: {len(left)} not translated, {len(unused)} outdated")
        for text in unused:
            print(f"::warning::{file.name}: not in index.html any more: {text[:100]}")
        for text in left:
            print(f"::warning::{file.name}: no translation: {text[:100]}")
        gaps += len(unused) + len(left)
    return 1 if gaps and "--check" in sys.argv else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
