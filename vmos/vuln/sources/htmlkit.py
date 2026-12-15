"""Reading an ordinary web page without trusting it: its tables, its links and its plain text, with the standard library only. Nothing on the page is run or followed."""
from __future__ import annotations

import re
from html.parser import HTMLParser

SKIP = {"script", "style", "noscript", "template", "svg", "title"}
BREAKS = {"p", "div", "li", "tr", "section", "article", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre", "br", "header", "footer", "dd", "dt"}
MAX_TABLES, MAX_ROWS, MAX_LINKS = 60, 400, 4000


def _lines(parts) -> str:
    """Pieces of text and line breaks -> lines of text, spaces squeezed, empty lines dropped."""
    text = "".join(parts)
    return "\n".join(x for x in (re.sub(r"[ \t\r\f\v ]+", " ", ln).strip() for ln in text.split("\n")) if x)


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables: list[list[list[dict]]] = []                    # table -> row -> cell {"text", "links": [(href, text)], "bold": [text]}
        self.links: list[tuple[str, str]] = []
        self.meta: dict[str, str] = {}
        self._text: list[str] = []
        self._open: list[dict] = []                                 # tables that are open now (a table can sit inside a cell)
        self._skip = 0
        self._a: dict | None = None
        self._b = 0
        self._bold: list[str] = []

    # ---- helpers
    def _cell(self):
        return self._open[-1]["cell"] if self._open and self._open[-1]["cell"] is not None else None

    def _add(self, s):
        self._text.append(s)
        c = self._cell()
        if c is not None:
            c["parts"].append(s)

    # ---- events
    def handle_starttag(self, tag, attrs):
        a = dict((k, v or "") for k, v in attrs)
        if tag in SKIP:
            self._skip += 1
            return
        if self._skip:
            return
        if tag == "meta":
            k = (a.get("property") or a.get("name") or "").lower()
            if k in ("article:published_time", "date", "og:updated_time", "article:modified_time") and a.get("content") and k not in self.meta:
                self.meta[k] = a["content"][:40]
        elif tag == "time" and a.get("datetime") and "time" not in self.meta:
            self.meta["time"] = a["datetime"][:40]
        elif tag == "table":
            if len(self.tables) + len(self._open) < MAX_TABLES:
                self._open.append({"rows": [], "row": None, "cell": None})
        elif tag == "tr" and self._open:
            self._open[-1]["row"] = []
        elif tag in ("td", "th") and self._open and self._open[-1]["row"] is not None:
            self._open[-1]["cell"] = {"parts": [], "links": [], "bold": []}
        elif tag == "a":
            self._a = {"href": a.get("href", ""), "text": []}
        elif tag in ("b", "strong"):
            self._b += 1
            if self._b == 1:
                self._bold = []
        if tag in BREAKS:
            self._add("\n")

    def handle_endtag(self, tag):
        if tag in SKIP:
            self._skip = max(0, self._skip - 1)
            return
        if self._skip:
            return
        if tag in ("td", "th") and self._open and self._open[-1]["cell"] is not None:
            t = self._open[-1]
            c = t["cell"]
            t["row"].append({"text": _lines(c["parts"]), "links": c["links"], "bold": c["bold"]})
            t["cell"] = None
        elif tag == "tr" and self._open and self._open[-1]["row"] is not None:
            t = self._open[-1]
            if t["row"] and len(t["rows"]) < MAX_ROWS:
                t["rows"].append(t["row"])
            t["row"] = None
        elif tag == "table" and self._open:
            t = self._open.pop()
            self.tables.append(t["rows"])
        elif tag == "a" and self._a is not None:
            href, text = self._a["href"].strip(), re.sub(r"\s+", " ", "".join(self._a["text"])).strip()
            self._a = None
            if href and len(self.links) < MAX_LINKS:
                self.links.append((href, text))
            c = self._cell()
            if href and c is not None:
                c["links"].append((href, text))
        elif tag in ("b", "strong") and self._b:
            self._b -= 1
            if self._b == 0:
                t = re.sub(r"\s+", " ", "".join(self._bold)).strip()
                c = self._cell()
                if t and c is not None:
                    c["bold"].append(t)
        if tag in BREAKS:
            self._add("\n")

    def handle_data(self, data):
        if self._skip or not data:
            return
        self._add(data)
        if self._a is not None:
            self._a["text"].append(data)
        if self._b:
            self._bold.append(data)

    @property
    def text(self) -> str:
        return _lines(self._text)


def parse(raw: bytes | str) -> Page:
    """A page's tables, links and text. A page that is not HTML at all simply has none of them."""
    s = raw if isinstance(raw, str) else raw.decode("utf-8", "replace")
    p = Page()
    try:
        p.feed(s)
        p.close()
    except Exception:                                               # a page this odd is read as far as it went
        pass
    return p
