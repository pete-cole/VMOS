"""Windows policy templates for Directory Services Policy: read Microsoft's own ADMX and ADML files (the "Administrative Templates" every Windows version ships in
C:\\Windows\\PolicyDefinitions) so the custom policy studio can offer EVERY Windows setting, with Microsoft's own title and explanation, and write it the way the Group Policy
editor does.

Nothing from Microsoft is kept in the program. The administrator loads a zip of the folder once; it is read here in memory (never unpacked to disk, never run), turned into one
catalog file in Yado One's own state folder, and used from there. The files are untrusted: sizes are capped, nothing outside the XML is looked at, and XML that declares its own
entities is refused.

What a template setting becomes in Registry.pol follows the rules of the ADMX format (MS-GPREG and the ADMX schema):
  Not configured  nothing is written.
  Enabled         the policy's own value (enabledValue, or the number 1 when it only has a value name), its enabledList, and one value for every element of the setting.
  Disabled        the policy's disabledValue (or the number 0), its disabledList, and a "**del.<name>" for every element, so the values go away on the computer.
Lists are written as numbered values, and an old list is cleared first ("**delvals.") unless the setting says it adds to the list."""
from __future__ import annotations

import gzip
import io
import json
import os
import re
import tempfile
import threading
import time
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

CATALOG_VERSION = 1
MAX_ZIP = 40 << 20                      # the most a zip may weigh
MAX_MEMBERS = 5000                      # the most files a zip may hold
MAX_XML = 16 << 20                      # one file, unpacked
MAX_TOTAL = 400 << 20                   # all files together, unpacked
MAX_POLICIES = 60000
DEL, DELVALS = "**del.", "**delvals."
PAGE = 40


class TemplateError(ValueError):
    """A problem with the templates, in words for the administrator."""


# ---- reading the XML ---------------------------------------------------------------------------------------------------------------
def _ln(e) -> str:
    t = e.tag
    return t.rsplit("}", 1)[-1] if isinstance(t, str) else ""


def _kids(e, name: str) -> list:
    return [c for c in e if _ln(c) == name] if e is not None else []


def _kid(e, name: str):
    k = _kids(e, name)
    return k[0] if k else None


def _xml(data: bytes):
    """The root of an XML file as Windows writes them: UTF-8 with or without a mark, or UTF-16 (whose own declaration says "unicode", which Python does not know)."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace")
    elif data[:3] == b"\xef\xbb\xbf":
        text = data[3:].decode("utf-8", "replace")
    elif b"\x00" in data[:4]:
        text = data.decode("utf-16-le" if data[1:2] == b"\x00" else "utf-16-be", "replace")
    else:
        text = data.decode("utf-8", "replace")
    if re.search(r"<!\s*(ENTITY|DOCTYPE)", text, re.I):
        raise TemplateError("The file declares its own entities, which is not allowed.")
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
    try:
        return ET.fromstring(text)
    except ET.ParseError as e:
        raise TemplateError(f"The XML is not valid ({e}).") from None


def _int(s, default=None):
    try:
        t = str(s).strip()
        return int(t, 16) if t.lower().startswith("0x") else int(t)
    except (TypeError, ValueError):
        return default


def _tidy(text: str, limit: int = 12000) -> str:
    """Microsoft's explanations carry the indentation of the file: keep the paragraphs, drop the rest."""
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in (text or "").replace("\r", "").split("\n")]
    out = re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()
    return out[:limit]


def _resolve(text, strings: dict) -> str:
    if text is None:
        return ""
    return re.sub(r"\$\((?:string|resource)\.([^)]+)\)", lambda m: strings.get(m.group(1), m.group(1)), text).strip()


# ---- one ADML file: the words -----------------------------------------------------------------------------------------------------
def _presentation(p) -> dict:
    items, order, notes = {}, [], []
    for c in p:
        t = _ln(c)
        if t == "text":
            txt = _tidy("".join(c.itertext()), 600)
            if txt and len(notes) < 6:
                notes.append(txt)
            continue
        ref = c.get("refId")
        if not ref:
            continue
        d: dict = {"kind": t, "label": "", "default": None}
        if t in ("decimalTextBox", "longDecimalTextBox"):
            d["label"] = _tidy("".join(c.itertext()), 300)
            d["default"] = _int(c.get("defaultValue"))
        elif t == "checkBox":
            d["label"] = _tidy("".join(c.itertext()), 300)
            d["default"] = (c.get("defaultChecked") or "").lower() == "true"
        elif t == "dropdownList":
            d["label"] = _tidy("".join(c.itertext()), 300)
            d["default"] = _int(c.get("defaultItem"))
        elif t in ("textBox", "comboBox"):
            lab, dv = _kid(c, "label"), _kid(c, "defaultValue")
            if dv is None:
                dv = _kid(c, "default")
            d["label"] = _tidy("".join(lab.itertext()), 300) if lab is not None else ""
            d["default"] = "".join(dv.itertext()) if dv is not None else None
        else:                                                           # listBox, multiTextBox
            d["label"] = _tidy("".join(c.itertext()), 300)
        items[ref] = d
        order.append(ref)
    return {"items": items, "order": order, "notes": notes}


def _adml(data: bytes) -> tuple[dict, dict]:
    root = _xml(data)
    strings, pres = {}, {}
    for n in root.iter():
        t = _ln(n)
        if t == "string" and n.get("id"):
            strings[n.get("id")] = "".join(n.itertext())
        elif t == "presentation" and n.get("id"):
            pres[n.get("id")] = _presentation(n)
    return strings, pres


# ---- one ADMX file: the settings ------------------------------------------------------------------------------------------------------
def _value(v) -> dict | None:
    """<value><decimal value="1"/></value> and the like: {t: dword|qword|sz|del, v}."""
    if v is None:
        return None
    for x in v:
        t = _ln(x)
        if t == "decimal":
            return {"t": "dword", "v": _int(x.get("value"), 0)}
        if t == "longDecimal":
            return {"t": "qword", "v": _int(x.get("value"), 0)}
        if t == "string":
            return {"t": "sz", "v": "".join(x.itertext())}
        if t == "delete":
            return {"t": "del"}
    return None


def _items(node, default_key) -> list[dict]:
    """The items of an enabledList, disabledList, trueList, falseList or valueList."""
    out = []
    if node is None:
        return out
    dk = node.get("defaultKey") or default_key
    for it in _kids(node, "item"):
        val = _value(_kid(it, "value"))
        if val and it.get("valueName") is not None:
            out.append({"k": it.get("key") or dk, "n": it.get("valueName"), "val": val})
    return out


def vkey(val: dict | None) -> str:
    """The name an enum choice is kept under: its value, so a newer template that adds a choice does not move the others."""
    if not val:
        return "x:"
    return {"dword": "d:", "qword": "q:", "sz": "s:", "del": "x:"}.get(val["t"], "x:") + (str(val.get("v", "")) if val["t"] != "del" else "")


def _element(e, pres: dict, S) -> dict | None:
    t = _ln(e)
    eid = e.get("id")
    if t not in ("decimal", "longDecimal", "text", "boolean", "enum", "list", "multiText") or not eid:
        return None
    p = pres["items"].get(eid, {}) if pres else {}
    el: dict = {"id": eid, "type": t, "vn": e.get("valueName"), "k": e.get("key"), "req": (e.get("required") or "").lower() == "true", "label": p.get("label") or eid}
    low = {k.lower(): v for k, v in e.attrib.items()}                    # one Microsoft file writes "maxvalue"
    if t in ("decimal", "longDecimal"):
        el["min"] = _int(low.get("minvalue"), 0)
        el["max"] = _int(low.get("maxvalue"), 9999)
        el["text"] = (low.get("storeastext") or "").lower() == "true"
        el["default"] = p.get("default")
    elif t == "text":
        el["maxlen"] = _int(low.get("maxlength"), 1023)
        el["expand"] = (low.get("expandable") or "").lower() == "true"
        el["default"] = p.get("default") or ""
    elif t == "boolean":
        el["yes"], el["no"] = _value(_kid(e, "trueValue")), _value(_kid(e, "falseValue"))
        el["yes_list"], el["no_list"] = _items(_kid(e, "trueList"), None), _items(_kid(e, "falseList"), None)
        el["default"] = bool(p.get("default"))
    elif t == "enum":
        items = []
        for it in _kids(e, "item"):
            val = _value(_kid(it, "value"))
            items.append({"label": S(it.get("displayName")) or "(unnamed)", "val": val, "k": vkey(val), "more": _items(_kid(it, "valueList"), None)})
        el["items"] = items
        di = p.get("default")
        el["default"] = items[di]["k"] if isinstance(di, int) and 0 <= di < len(items) else (items[0]["k"] if items else "")
    elif t == "list":
        el["additive"] = (low.get("additive") or "").lower() == "true"
        el["explicit"] = (low.get("explicitvalue") or "").lower() == "true"
        el["prefix"] = e.get("valuePrefix") or ""
        el["default"] = []
    else:                                                               # multiText
        el["maxn"] = _int(low.get("maxstrings"), 0)
        el["default"] = []
    return el


def _parse_admx(data: bytes, stem: str, strings: dict, pres: dict) -> dict:
    root = _xml(data)
    S = lambda s: _resolve(s, strings)                                  # noqa: E731
    pn = _kid(root, "policyNamespaces")
    target = _kid(pn, "target")
    if target is None:
        raise TemplateError("The file has no policyNamespaces.")
    tns = target.get("namespace") or stem
    prefixes = {target.get("prefix") or "": tns}
    for u in _kids(pn, "using"):
        prefixes[u.get("prefix") or ""] = u.get("namespace") or ""

    def ref(r) -> str:
        r = (r or "").strip()
        if ":" in r:
            p, n = r.split(":", 1)
            return f"{prefixes.get(p, p)}:{n}"
        return f"{tns}:{r}" if r else ""

    cats, supp, pols = {}, {}, []
    for c in _kids(_kid(root, "categories"), "category"):
        if c.get("name"):
            par = _kid(c, "parentCategory")
            cats[f"{tns}:{c.get('name')}"] = {"t": S(c.get("displayName")) or c.get("name"), "p": ref(par.get("ref")) if par is not None else ""}
    sp = _kid(root, "supportedOn")
    for d in _kids(_kid(sp, "definitions"), "definition"):
        if d.get("name"):
            supp[f"{tns}:{d.get('name')}"] = S(d.get("displayName")) or d.get("name")
    for p in _kids(_kid(root, "policies"), "policy"):
        name = p.get("name")
        if not name:
            continue
        cls = (p.get("class") or "Machine").strip().lower()
        if cls not in ("machine", "user", "both"):
            cls = "machine"
        pr = pres.get((p.get("presentation") or "").replace("$(presentation.", "").rstrip(")")) if p.get("presentation") else None
        key = (p.get("key") or "").strip("\\")
        par, so = _kid(p, "parentCategory"), _kid(p, "supportedOn")
        rec: dict = {"id": f"{stem}/{name}", "file": stem, "name": name, "cls": cls, "title": S(p.get("displayName")) or name, "explain": _tidy(S(p.get("explainText"))),
                     "cat": ref(par.get("ref")) if par is not None else "", "sup": ref(so.get("ref")) if so is not None else "", "key": key, "vn": p.get("valueName"),
                     "on": _value(_kid(p, "enabledValue")), "off": _value(_kid(p, "disabledValue")), "on_list": _items(_kid(p, "enabledList"), key), "off_list": _items(_kid(p, "disabledList"), key),
                     "notes": (pr or {}).get("notes", [])}
        els = []
        for e in list(_kid(p, "elements") if _kid(p, "elements") is not None else []):
            el = _element(e, pr or {}, S)
            if el:
                els.append(el)
        rec["els"] = els
        pols.append(rec)
    return {"cats": cats, "supp": supp, "pols": pols}


# ---- the zip ---------------------------------------------------------------------------------------------------------------------------
def _read_zip(data: bytes) -> tuple[dict, dict]:
    """The files of a PolicyDefinitions folder: ({stem: bytes} of the .admx, {language: {stem: bytes}} of the .adml). Read in memory with every size capped."""
    if len(data) > MAX_ZIP:
        raise TemplateError(f"That file is larger than {MAX_ZIP >> 20} MB. Zip only the PolicyDefinitions folder.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise TemplateError("That is not a zip file. Zip the PolicyDefinitions folder (from C:\\Windows\\PolicyDefinitions) and try again.") from None
    infos = zf.infolist()
    if len(infos) > MAX_MEMBERS:
        raise TemplateError("That zip holds too many files. Zip only the PolicyDefinitions folder.")
    admx, adml, total, spell = {}, {}, 0, {}
    for info in sorted(infos, key=lambda i: i.filename.count("/")):
        name = info.filename.replace("\\", "/")
        low = name.lower()
        if info.is_dir() or not (low.endswith(".admx") or low.endswith(".adml")) or "__macosx" in low:
            continue
        if info.file_size > MAX_XML:
            continue
        with zf.open(info) as f:
            raw = f.read(MAX_XML + 1)
        if len(raw) > MAX_XML:
            continue
        total += len(raw)
        if total > MAX_TOTAL:
            raise TemplateError("That zip is far larger once unpacked than a PolicyDefinitions folder is. Nothing was imported.")
        parts = name.split("/")
        stem = parts[-1].rsplit(".", 1)[0]
        if low.endswith(".admx"):
            admx.setdefault(stem.lower(), (stem, raw))
        else:
            lang = parts[-2].lower() if len(parts) > 1 else ""
            spell.setdefault(lang, parts[-2] if len(parts) > 1 else "")
            adml.setdefault(lang, {}).setdefault(stem.lower(), raw)
    if not admx:
        raise TemplateError("No .admx files were found in that zip. Zip the PolicyDefinitions folder (from C:\\Windows\\PolicyDefinitions), with its language folder such as en-US, and try again.")
    adml["\0spelling"] = spell
    return admx, adml


def build(data: bytes, source: str = "") -> dict:
    """The catalog of a zip: {cats, pols, files, lang, skipped, no_text}."""
    admx, adml = _read_zip(data)
    spell = adml.pop("\0spelling")
    langs = sorted(adml, key=lambda L: (L != "en-us", not L.startswith("en"), -len(adml[L]), L))
    lang = langs[0] if langs else ""
    cats: dict = {}
    supp: dict = {}
    pols: list[dict] = []
    skipped, no_text, seen = [], [], set()
    for low, (stem, raw) in sorted(admx.items()):
        words = next((adml[L][low] for L in langs if low in adml[L]), None)
        try:
            strings, pres = _adml(words) if words else ({}, {})
            if not words:
                no_text.append(stem)
            part = _parse_admx(raw, stem, strings, pres)
        except TemplateError as e:
            skipped.append(f"{stem}.admx: {e}")
            continue
        cats.update(part["cats"])
        supp.update(part["supp"])
        for r in part["pols"]:
            if r["id"] in seen:
                continue
            seen.add(r["id"])
            pols.append(r)
        if len(pols) > MAX_POLICIES:
            raise TemplateError("That zip holds more policies than a Windows PolicyDefinitions folder does. Nothing was imported.")
    if not pols:
        raise TemplateError("The templates in that zip hold no policies.")
    for r in pols:
        r["support"] = supp.get(r.pop("sup"), "")
        if r["cat"] and r["cat"] not in cats:                           # its category lives in a file that is not in the zip
            cats[r["cat"]] = {"t": r["cat"].split(":", 1)[-1], "p": ""}
    lang_name = spell.get(lang, lang)
    return {"v": CATALOG_VERSION, "cats": cats, "pols": pols, "files": len(admx), "lang": lang_name, "skipped": skipped[:20], "no_text": sorted(no_text)[:20], "source": source[:80]}


# ---- the loaded catalog --------------------------------------------------------------------------------------------------------------------
def _scopes(rec) -> tuple[str, ...]:
    return {"machine": ("machine",), "user": ("user",), "both": ("machine", "user")}[rec["cls"]]


SCOPE_CHAR = {"machine": "m", "user": "u"}
CHAR_SCOPE = {"m": "machine", "u": "user"}


def split_id(pid: str) -> tuple[str, str]:
    """"AutoPlay/NoAutoplayfornonVolume@m" -> ("AutoPlay/NoAutoplayfornonVolume", "machine")."""
    base, _, c = str(pid).rpartition("@")
    if c not in CHAR_SCOPE or not base:
        raise TemplateError("That is not a setting of the templates.")
    return base, CHAR_SCOPE[c]


class Catalog:
    def __init__(self, raw: dict):
        self.meta = {k: raw.get(k) for k in ("at", "source", "lang", "files", "sources", "skipped", "no_text")}
        self.cats: dict[str, dict] = raw["cats"]
        self.recs: list[dict] = raw["pols"]
        self.by_base = {r["id"]: r for r in self.recs}
        self._path: dict[str, str] = {}
        self.kids: dict[str, list[str]] = {}
        for cid, c in self.cats.items():
            self.kids.setdefault(c.get("p") or "", []).append(cid)
        self._find: dict[str, tuple] = {}
        self.rev: dict[tuple, tuple] = {}
        for r in self.recs:
            path = self.path(r["cat"])
            keys = [r["key"], r["vn"] or ""] + [x for e in r["els"] for x in (e.get("k") or "", e.get("vn") or "")]
            self._find[r["id"]] = (r["title"].lower(), (r["name"] + " " + path).lower(), " ".join(k.lower() for k in keys if k), r["explain"].lower())
            for sc in _scopes(r):
                pid = f"{r['id']}@{SCOPE_CHAR[sc]}"
                if r["vn"]:
                    self.rev.setdefault((sc, r["key"].lower(), r["vn"].lower()), (pid, r["title"]))
                for li in r["on_list"] + r["off_list"]:
                    self.rev.setdefault((sc, (li["k"] or r["key"]).lower(), li["n"].lower()), (pid, r["title"]))
                for e in r["els"]:
                    k = (e.get("k") or r["key"]).lower()
                    self.rev.setdefault((sc, k, (e.get("vn") or "*").lower() if e["type"] != "list" else "*"), (pid, r["title"]))

    def path(self, cid: str) -> str:
        if cid in self._path:
            return self._path[cid]
        parts, seen, c = [], set(), cid
        while c and c in self.cats and c not in seen and len(parts) < 12:
            seen.add(c)
            parts.append(self.cats[c]["t"])
            c = self.cats[c].get("p") or ""
        self._path[cid] = " / ".join(reversed(parts))
        return self._path[cid]

    def below(self, cid: str) -> set[str]:
        out, todo = set(), [cid]
        while todo:
            c = todo.pop()
            if c in out:
                continue
            out.add(c)
            todo += self.kids.get(c, [])
        return out

    def get(self, pid: str):
        base, scope = split_id(pid)
        r = self.by_base.get(base)
        if not r or scope not in _scopes(r):
            raise TemplateError("That setting is not in the imported templates.")
        return r, scope


# ---- compiling one setting into registry entries ----------------------------------------------------------------------------------------------
def _put(out: list, scope: str, key: str, name: str, val: dict | None):
    if not val or not key:
        return
    t = val["t"]
    if t == "del":
        out.append(("reg", scope, key, DEL + name, "sz", " "))
    elif t == "dword":
        out.append(("reg", scope, key, name, "dword", int(val["v"]) & 0xFFFFFFFF))
    elif t == "qword":
        out.append(("reg", scope, key, name, "qword", int(val["v"]) & 0xFFFFFFFFFFFFFFFF))
    else:
        out.append(("reg", scope, key, name, "sz", str(val["v"])))


def _list_name(el: dict, i: int) -> str:
    return f"{el['prefix']}{i}"


def _show(el: dict, v) -> str:
    t = el["type"]
    if t == "enum":
        return next((i["label"] for i in el["items"] if i["k"] == v), str(v))
    if t == "boolean":
        return "on" if v else "off"
    if t in ("list", "multiText"):
        return f"{len(v)} item" + ("" if len(v) == 1 else "s")
    if t == "text":
        return f"“{v if len(v) <= 40 else v[:37] + '…'}”"
    return str(v)


def compile_setting(rec: dict, scope: str, entry) -> dict:
    """{ok, problems, entry (cleaned), reg: [("reg", scope, key, name, type, data)], label}. Nothing is written anywhere."""
    problems: list[str] = []
    title = rec["title"]
    if not isinstance(entry, dict) or entry.get("state") not in ("enabled", "disabled"):
        return {"ok": False, "problems": [f"{title}: choose Enabled or Disabled."], "entry": None, "reg": [], "label": ""}
    state = entry["state"]
    vals = entry.get("values") if isinstance(entry.get("values"), dict) else {}
    key = rec["key"]
    out: list = []
    clean: dict = {}
    parts: list[str] = []
    if state == "enabled":
        if rec["vn"] and key:
            _put(out, scope, key, rec["vn"], rec["on"] or {"t": "dword", "v": 1})
        for li in rec["on_list"]:
            _put(out, scope, li["k"] or key, li["n"], li["val"])
        for el in rec["els"]:
            v, why = _clean_value(el, vals.get(el["id"], el.get("default")))
            if why:
                problems.append(f"{title}: “{el['label'].rstrip(':')}” {why}")
                continue
            clean[el["id"]] = v
            parts.append(f"{el['label'].rstrip(':')}: {_show(el, v)}")
            ek = (el.get("k") or key)
            t = el["type"]
            if t in ("decimal", "longDecimal"):
                if el["vn"]:
                    _put(out, scope, ek, el["vn"], {"t": "sz", "v": str(v)} if el["text"] else {"t": "dword" if t == "decimal" else "qword", "v": v})
            elif t == "text":
                if el["vn"]:
                    out.append(("reg", scope, ek, el["vn"], "expand" if el["expand"] else "sz", v))
            elif t == "boolean":
                if el["vn"]:
                    _put(out, scope, ek, el["vn"], (el["yes"] or {"t": "dword", "v": 1}) if v else (el["no"] or {"t": "dword", "v": 0}))
                for li in (el["yes_list"] if v else el["no_list"]):
                    _put(out, scope, li["k"] or key, li["n"], li["val"])
            elif t == "enum":
                it = next(i for i in el["items"] if i["k"] == v)
                if el["vn"]:
                    _put(out, scope, ek, el["vn"], it["val"])
                for li in it["more"]:
                    _put(out, scope, li["k"] or key, li["n"], li["val"])
            elif t == "list":
                if not el["additive"]:
                    out.append(("reg", scope, ek, DELVALS, "sz", " "))
                for i, line in enumerate(v, 1):
                    if el["explicit"]:
                        n, _, d = line.partition("=")
                        out.append(("reg", scope, ek, n.strip(), "sz", d.strip()))
                    else:
                        out.append(("reg", scope, ek, _list_name(el, i), "sz", line))
            elif t == "multiText":
                if el["vn"]:
                    out.append(("reg", scope, ek, el["vn"], "multi", list(v)))
    else:
        if rec["vn"] and key:
            _put(out, scope, key, rec["vn"], rec["off"] or {"t": "dword", "v": 0})
        for li in rec["off_list"]:
            _put(out, scope, li["k"] or key, li["n"], li["val"])
        if not rec["off_list"] and not rec["off"] and not rec["vn"]:       # only an enabledList: Disabled is told by removing those values
            for li in rec["on_list"]:
                out.append(("reg", scope, li["k"] or key, DEL + li["n"], "sz", " "))
        for el in rec["els"]:
            ek = el.get("k") or key
            if el["type"] == "list":
                out.append(("reg", scope, ek, DELVALS, "sz", " "))
            elif el.get("vn"):
                out.append(("reg", scope, ek, DEL + el["vn"], "sz", " "))
    if not out and not problems:
        problems.append(f"{title}: " + ("add at least one entry to the list." if any(e["type"] in ("list", "multiText") for e in rec["els"]) else "this template setting has nothing that can be written."))
    label = "Enabled" if state == "enabled" else "Disabled"
    if parts:
        s = "; ".join(parts)
        label += " — " + (s if len(s) <= 160 else s[:157] + "…")
    return {"ok": not problems, "problems": problems, "entry": {"state": state, "values": clean}, "reg": out, "label": label}


def _clean_value(el: dict, v):
    """(value, "") or (None, why)."""
    t = el["type"]
    if t in ("decimal", "longDecimal"):
        if isinstance(v, bool) or v is None or (isinstance(v, str) and not v.strip()):
            return None, "needs a number."
        n = _int(v)
        if n is None:
            return None, "needs a whole number."
        if not el["min"] <= n <= el["max"]:
            return None, f"must be a number from {el['min']} to {el['max']}."
        return n, ""
    if t == "text":
        s = "" if v is None else v
        if not isinstance(s, str) or "\x00" in s:
            return None, "needs text."
        if len(s) > el["maxlen"]:
            return None, f"can have at most {el['maxlen']} characters."
        if el["req"] and not s.strip():
            return None, "needs a value."
        return s, ""
    if t == "boolean":
        return (v is True or v in (1, "1", "true", "True")), ""
    if t == "enum":
        if not any(i["k"] == v for i in el["items"]):
            return None, "needs one of the choices."
        return v, ""
    if t in ("list", "multiText"):
        lines = v if isinstance(v, list) else str(v or "").split("\n")
        out = [str(x).strip() if t == "list" else str(x) for x in lines]
        out = [x for x in out if x != ""]
        if any("\x00" in x or len(x) > 2000 for x in out) or len(out) > 2000:
            return None, "has an entry that is not valid or too long."
        if t == "list" and el["explicit"] and any("=" not in x or not x.partition("=")[0].strip() for x in out):
            return None, "needs every line written as name=value."
        if t == "multiText" and el["maxn"] and len(out) > el["maxn"]:
            return None, f"can have at most {el['maxn']} lines."
        if el["req"] and not out:
            return None, "needs at least one entry."
        return out, ""
    return None, "is not a kind of setting this version knows."


# ---- the store: the catalog file, search, detail ------------------------------------------------------------------------------------------------
class Templates:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.file = self.folder / "admx-catalog.json.gz"
        self.mu = threading.Lock()
        self._cat: Catalog | None = None
        self._sig = None

    # -- the file
    def _signature(self):
        try:
            st = self.file.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def catalog(self) -> Catalog | None:
        sig = self._signature()
        if sig is None:
            self._cat, self._sig = None, None
            return None
        if self._cat is not None and sig == self._sig:
            return self._cat
        with self.mu:
            try:
                with gzip.open(self.file, "rb") as f:
                    raw = json.loads(f.read(MAX_TOTAL))
                if raw.get("v") != CATALOG_VERSION:
                    raise ValueError
                self._cat, self._sig = Catalog(raw), sig
            except (OSError, ValueError, KeyError, TypeError, EOFError):
                self._cat, self._sig = None, None
        return self._cat

    def _save(self, raw: dict):
        self.folder.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.folder, prefix=".catalog-")
        try:
            with os.fdopen(fd, "wb") as f, gzip.GzipFile(fileobj=f, mode="wb", compresslevel=6, mtime=0) as z:
                z.write(json.dumps(raw, separators=(",", ":")).encode())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.file)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        self._cat, self._sig = None, None

    # -- importing
    def import_zip(self, data: bytes, source: str = "", merge: bool = False) -> dict:
        new = build(data, source)
        now = int(time.time())
        info = {"name": source[:80], "at": now, "files": new["files"], "policies": len(new["pols"])}
        old = self.catalog() if merge else None
        if old is not None:
            have = {r["file"] for r in new["pols"]}
            keep = [r for r in old.recs if r["file"] not in have]
            cats = {**old.cats, **new["cats"]}
            pols = keep + new["pols"]
            sources = list((old.meta.get("sources") or [])) + [info]
            files = (old.meta.get("files") or 0) + new["files"]
            new = {**new, "cats": cats, "pols": pols, "files": files}
        else:
            sources = [info]
        raw = {**new, "at": now, "sources": sources[-20:]}
        with self.mu:
            self._save(raw)
        return self.status()

    def forget(self) -> dict:
        with self.mu:
            try:
                self.file.unlink()
            except OSError:
                pass
            self._cat, self._sig = None, None
        return self.status()

    def status(self) -> dict:
        c = self.catalog()
        if c is None:
            return {"imported": False, "count": 0, "files": 0, "lang": "", "at": 0, "sources": [], "skipped": [], "no_text": []}
        return {"imported": True, "count": len(c.recs), "files": c.meta.get("files") or 0, "lang": c.meta.get("lang") or "", "at": c.meta.get("at") or 0,
                "sources": c.meta.get("sources") or [], "skipped": c.meta.get("skipped") or [], "no_text": c.meta.get("no_text") or []}

    # -- browsing
    def _need(self) -> Catalog:
        c = self.catalog()
        if c is None:
            raise TemplateError("The Windows policy templates are not imported yet. Import them first.")
        return c

    def tree(self, scope: str) -> dict:
        c = self._need()
        scope = scope if scope in SCOPE_CHAR else "machine"
        own: dict[str, int] = {}
        for r in c.recs:
            if scope in _scopes(r):
                own[r["cat"]] = own.get(r["cat"], 0) + 1
        total: dict[str, int] = {}
        for cid, n in own.items():
            seen, x = set(), cid
            while x and x not in seen:
                seen.add(x)
                total[x] = total.get(x, 0) + n
                x = (c.cats.get(x) or {}).get("p") or ""
        nodes = [{"id": cid, "title": c.cats[cid]["t"], "parent": c.cats[cid].get("p") if c.cats[cid].get("p") in total else "", "n": n} for cid, n in total.items() if cid in c.cats]
        nodes.sort(key=lambda x: x["title"].lower())
        return {"scope": scope, "nodes": nodes, "total": sum(own.values())}

    def search(self, q: str = "", scope: str = "machine", cat: str = "", offset: int = 0, limit: int = PAGE) -> dict:
        c = self._need()
        scope = scope if scope in SCOPE_CHAR else "machine"
        limit = max(1, min(int(limit or PAGE), 100))
        within = c.below(cat) if cat else None
        toks = [t for t in re.split(r"\s+", (q or "").lower().strip()) if t][:8]
        rows = []
        for r in c.recs:
            if scope not in _scopes(r) or (within is not None and r["cat"] not in within):
                continue
            score = 0
            if toks:
                ti, na, ke, ex = c._find[r["id"]]
                for tok in toks:
                    s = (6 if ti.startswith(tok) else 4 if tok in ti else 0) + (2 if tok in na else 0) + (2 if tok in ke else 0) + (1 if tok in ex else 0)
                    if not s:
                        score = -1
                        break
                    score += s
                if score < 0:
                    continue
            rows.append((-score, r["title"].lower(), r))
        rows.sort(key=lambda x: (x[0], x[1]))
        page = rows[max(0, int(offset or 0)):max(0, int(offset or 0)) + limit]
        items = [{"id": f"{r['id']}@{SCOPE_CHAR[scope]}", "title": r["title"], "path": c.path(r["cat"]), "snippet": (r["explain"].split("\n")[0])[:180], "values": bool(r["els"])} for _, _, r in page]
        return {"total": len(rows), "offset": max(0, int(offset or 0)), "items": items}

    def detail(self, pid: str) -> dict:
        c = self._need()
        r, scope = c.get(pid)
        els = []
        for e in r["els"]:
            d = {k: e[k] for k in ("id", "type", "label", "default", "req") if k in e}
            for k in ("min", "max", "maxlen", "additive", "explicit", "maxn", "expand"):
                if k in e:
                    d[k] = e[k]
            if e["type"] == "enum":
                d["items"] = [{"k": i["k"], "label": i["label"]} for i in e["items"]]
            els.append(d)
        return {"id": f"{r['id']}@{SCOPE_CHAR[scope]}", "scope": scope, "title": r["title"], "explain": r["explain"], "path": c.path(r["cat"]), "support": r["support"], "name": r["name"],
                "file": r["file"], "elements": els, "notes": r["notes"], "key": r["key"]}

    def compile(self, pid: str, entry) -> dict:
        c = self._need()
        r, scope = c.get(pid)
        res = compile_setting(r, scope, entry)
        res.update(id=f"{r['id']}@{SCOPE_CHAR[scope]}", title=r["title"], path=c.path(r["cat"]), scope=scope)
        return res

    def friendly(self, scope: str, key: str, name: str) -> str:
        """The title of the setting that owns a registry value, or "" when the templates are not imported or know nothing of it."""
        c = self.catalog()
        if c is None:
            return ""
        n = name.lower()
        n = n[len(DEL):] if n.startswith(DEL) else n
        hit = c.rev.get((scope, key.lower(), n)) or c.rev.get((scope, key.lower(), "*"))
        if not hit and n == DELVALS:
            hit = c.rev.get((scope, key.lower(), "*"))
        return hit[1] if hit else ""
