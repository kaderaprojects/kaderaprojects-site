#!/usr/bin/env python3
"""Build the TheKader front page from public security feeds.

Standard library only. Reads scripts/sources.json, fetches each feed,
keeps titles, links, source names and dates (never article bodies), and
writes index.html plus data/news.json.

All feed content is treated as untrusted: text is stripped of markup and
HTML-escaped on output, links must be http(s), XML with DOCTYPE or ENTITY
declarations is rejected, and each download is size and time limited.

Usage:
  python3 -I scripts/build_news.py            # fetch and build
  python3 -I scripts/build_news.py --force    # write even if nothing changed
  python3 -I scripts/build_news.py --fixtures DIR   # build from saved files
"""

import hashlib
import html
import json
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = os.path.join(ROOT, "scripts", "sources.json")
DATA = os.path.join(ROOT, "data", "news.json")
INDEX = os.path.join(ROOT, "index.html")
WEEKLY = os.path.join(ROOT, "content", "weekly.html")

USER_AGENT = "TheKaderNewsBot/1.0 (+https://thekader.com/about.html)"
TIMEOUT = 25
MAX_BYTES = 8 * 1024 * 1024
ET_ZONE = ZoneInfo("America/New_York")

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
SENTINEL = "https://cvesentinel.com/report/{}"

NEWS_DAYS = 7
ADVISORY_DAYS = 30
KEV_DAYS = 7
PER_SOURCE = {"news": 12, "advisory": 10}
SHOW = {"news": 40, "advisory": 30}

# "Last 24 hours" box: which advisory sources count, and how many to show.
LAST24_SOURCES = ("Microsoft MSRC", "Cisco", "Palo Alto Networks", "Fortinet PSIRT")
LAST24_PER_SOURCE = 3
LAST24_MAX = 10
RATING_RE = re.compile(
    r"(?:\(Severity:\s*|Security Impact Rating:\s*)(critical|high|medium|moderate|low|informational|none)\b",
    re.IGNORECASE)
CVSS_RE = re.compile(r"CVSS\s*v?3(?:\.\d)?\s*(?:Base\s*)?Score\s*:\s*(\d{1,2}\.\d)", re.IGNORECASE)
RANK = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1}


# ---------------------------------------------------------------- fetching

def fetch(url, fixtures=None):
    if fixtures is not None:
        name = hashlib.sha1(url.encode()).hexdigest()[:12]
        path = os.path.join(fixtures, name)
        with open(path, "rb") as fh:
            return fh.read()
    if urlsplit(url).scheme != "https":
        raise ValueError("only https sources are allowed")
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, application/json;q=0.9, */*;q=0.5",
    })
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        if urlsplit(resp.geturl()).scheme != "https":
            raise ValueError("redirected to a non-https address")
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("response too large")
    return data


# ---------------------------------------------------------------- cleaning

TAG_RE = re.compile(r"<[^>]*>")
WS_RE = re.compile(r"\s+")


def clean_text(value, limit=300):
    if not value:
        return ""
    text = TAG_RE.sub(" ", value)
    text = html.unescape(text)
    text = "".join(ch for ch in text if ch.isprintable() or ch == " ")
    text = WS_RE.sub(" ", text).strip()
    if len(text) > limit:
        text = text[: limit - 1].rsplit(" ", 1)[0] + "…"
    return text


def safe_url(value):
    if not value:
        return None
    value = value.strip()
    if any(ch.isspace() or not ch.isprintable() for ch in value):
        return None
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    return value


def parse_date(value):
    if not value:
        return None
    value = value.strip()
    dt = None
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def find_cves(*texts):
    seen = []
    for text in texts:
        for m in CVE_RE.finditer(text or ""):
            cve = "CVE-%s-%s" % (m.group(1), m.group(2))
            if cve not in seen:
                seen.append(cve)
    return seen[:6]


# ---------------------------------------------------------------- parsing

def local(tag):
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


def child_text(node, *names):
    for child in node:
        if local(child.tag) in names:
            text = "".join(child.itertext())
            if text and text.strip():
                return text
    return ""


def atom_link(node):
    fallback = None
    for child in node:
        if local(child.tag) == "link":
            href = child.get("href")
            rel = child.get("rel", "alternate")
            if href and rel == "alternate":
                return href
            if href and fallback is None:
                fallback = href
            if not href and child.text:
                return child.text
    return fallback


def parse_feed(data):
    head = data[:65536]
    if re.search(rb"<!DOCTYPE|<!ENTITY", head, re.IGNORECASE):
        raise ValueError("feed declares a DOCTYPE or ENTITY, refused")
    root = ET.fromstring(data)
    entries = []
    for node in root.iter():
        name = local(node.tag)
        if name not in ("item", "entry"):
            continue
        title = child_text(node, "title")
        link = atom_link(node) if name == "entry" else (child_text(node, "link") or atom_link(node))
        date = child_text(node, "pubdate", "published", "updated", "date", "issued")
        summary = child_text(node, "description", "summary")
        revision = (node.get("Revision") or node.get("revision") or "").strip()
        entries.append({"title": title, "link": link, "date": date, "summary": summary,
                        "revision": revision})
    return entries


def severity_facts(raw_title, summary_text):
    """Return (rating, cvss) exactly as the advisory states them, or empty strings."""
    rating, cvss = "", ""
    m = RATING_RE.search(raw_title or "") or RATING_RE.search(summary_text or "")
    if m:
        rating = m.group(1).capitalize()
    m = CVSS_RE.search(summary_text or "")
    if m and 0.0 <= float(m.group(1)) <= 10.0:
        cvss = m.group(1)
    return rating, cvss


def is_revision(source, raw):
    """True when the feed marks the entry as an update to an older advisory."""
    if not source.get("revision_attr"):
        return False
    rev = raw.get("revision") or ""
    try:
        if float(rev) >= 1.05:
            return True
    except ValueError:
        pass
    return "informational change only" in (raw.get("summary") or "").lower()


def build_items(source, data, now):
    kind = source["kind"]
    window = now - timedelta(days=NEWS_DAYS if kind == "news" else ADVISORY_DAYS)
    skip = tuple(p.lower() for p in source.get("skip_title_prefix", []))
    skip_re = re.compile(source["skip_title_regex"]) if source.get("skip_title_regex") else None
    max_age = source.get("max_cve_age_years")
    items = []
    for raw in parse_feed(data):
        title = clean_text(raw["title"], 220)
        if skip and title.lower().startswith(skip):
            continue
        if skip_re and skip_re.search(title):
            continue
        if max_age is not None:
            years = [int(m.group(1)) for m in CVE_RE.finditer(title)]
            if years and max(years) < now.year - max_age:
                continue
        url = safe_url(clean_text(raw["link"], 2000))
        published = parse_date(raw["date"])
        if not title or not url or published is None:
            continue
        if published < window or published > now + timedelta(hours=6):
            continue
        summary_text = clean_text(raw["summary"], 5000)
        item = {
            "title": title,
            "url": url,
            "source": source["name"],
            "kind": kind,
            "published": published.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "cves": find_cves(raw["title"], summary_text),
        }
        if kind == "advisory":
            rating, cvss = severity_facts(clean_text(raw["title"], 2000), summary_text)
            item["rating"] = rating
            item["cvss"] = cvss
            item["revision"] = is_revision(source, raw)
            if source.get("product_regex"):
                # product_regex finds the "in <products>" phrase; product_word picks names out of it.
                found = []
                m = re.search(source["product_regex"], summary_text)
                if m:
                    for word in re.findall(source["product_word"], m.group(1)):
                        if word not in found:
                            found.append(word)
                item["products"] = found[:5]
        items.append(item)
    items.sort(key=lambda i: i["published"], reverse=True)
    return items[: PER_SOURCE[kind]]


def build_kev(data, now):
    doc = json.loads(data)
    cutoff = (now - timedelta(days=60)).date().isoformat()
    out = []
    for v in doc.get("vulnerabilities", []):
        cve = (v.get("cveID") or "").upper()
        if not CVE_RE.fullmatch(cve):
            continue
        added = (v.get("dateAdded") or "")[:10]
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", added) or added < cutoff:
            continue
        due = (v.get("dueDate") or "")[:10]
        out.append({
            "cve": cve,
            "vendor": clean_text(v.get("vendorProject"), 80),
            "product": clean_text(v.get("product"), 80),
            "name": clean_text(v.get("vulnerabilityName"), 160),
            "date_added": added,
            "due_date": due if re.fullmatch(r"\d{4}-\d{2}-\d{2}", due) else "",
            "ransomware": (v.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
        })
    out.sort(key=lambda k: (k["date_added"], k["cve"]), reverse=True)
    all_ids = sorted({(v.get("cveID") or "").upper() for v in doc.get("vulnerabilities", [])
                      if CVE_RE.fullmatch((v.get("cveID") or "").upper())})
    return out[:40], all_ids


def build_last24(items, kev, kev_ids, now):
    """Pick what is new in the last 24 hours. Facts only, no wording decisions."""
    since = now - timedelta(hours=24)
    since_day = since.astimezone(ET_ZONE).date().isoformat()
    kev_new = [k for k in kev if k["date_added"] >= since_day]
    kev_set = set(kev_ids)
    since_iso = since.strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh = [dict(i) for i in items
             if i["kind"] == "advisory" and i["source"] in LAST24_SOURCES
             and i["published"] >= since_iso and not i.get("revision")]
    for i in fresh:
        i["kev_cves"] = [c for c in i["cves"] if c in kev_set]

    def score(i):
        rank = RANK.get(i.get("rating", "").lower(), 0)
        if not rank and i.get("cvss"):
            v = float(i["cvss"])
            rank = 4 if v >= 9 else 3 if v >= 7 else 2 if v >= 4 else 1
        return (1 if i["kev_cves"] else 0, rank, i["published"])

    fresh.sort(key=score, reverse=True)
    picked, per = [], {}
    for i in fresh:
        if per.get(i["source"], 0) >= LAST24_PER_SOURCE or len(picked) >= LAST24_MAX:
            continue
        per[i["source"]] = per.get(i["source"], 0) + 1
        picked.append(i)
    return {"since": since_iso, "kev": kev_new, "advisories": picked,
            "more": len(fresh) - len(picked)}


# ---------------------------------------------------------------- rendering

e = lambda s: html.escape(s or "", quote=True)


def fmt_dt(iso):
    dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(ET_ZONE)
    return dt.strftime("%b %-d, %-I:%M %p")


def fmt_day(day):
    return datetime.strptime(day, "%Y-%m-%d").strftime("%b %-d")


def cve_links(cves):
    if not cves:
        return ""
    links = "".join(
        '<a class="cve" href="%s">%s</a>' % (e(SENTINEL.format(c)), e(c)) for c in cves)
    return '<div class="cves">%s</div>' % links


LABEL = {"news": "News", "advisory": "Advisory"}


def render_item(item):
    return (
        '<article class="item">'
        '<div class="meta"><span class="tag tag-%s">%s</span>'
        '<span class="src">%s</span>'
        '<time datetime="%s">%s ET</time></div>'
        '<h3><a href="%s">%s</a></h3>%s</article>'
    ) % (
        e(item["kind"]), e(LABEL.get(item["kind"], "News")), e(item["source"]),
        e(item["published"]), e(fmt_dt(item["published"])),
        e(item["url"]), e(item["title"]), cve_links(item["cves"]),
    )


def kev_label(entry):
    vendor, product = entry["vendor"], entry["product"]
    if product.lower().startswith(vendor.lower()):
        return product
    return ("%s %s" % (vendor, product)).strip()


def render_kev(entry):
    flag = '<span class="flag">Ransomware use known</span>' if entry["ransomware"] else ""
    due = " &middot; Federal due date %s" % e(fmt_day(entry["due_date"])) if entry["due_date"] else ""
    return (
        '<li class="kev">'
        '<a class="cve" href="%s">%s</a>'
        '<p class="kev-name"><strong>%s</strong></p>'
        '<p class="kev-desc">%s</p>'
        '<p class="kev-meta">Added %s%s %s</p></li>'
    ) % (
        e(SENTINEL.format(entry["cve"])), e(entry["cve"]),
        e(kev_label(entry)), e(entry["name"]),
        e(fmt_day(entry["date_added"])), due, flag,
    )


def fmt_long_day(day):
    return datetime.strptime(day, "%Y-%m-%d").strftime("%b %-d, %Y")


SEVERITY_TAG_RE = re.compile(r"\s*\(Severity:\s*[A-Za-z]+\)\s*$")


def fact(text, hot=False):
    return '<span class="fact%s">%s</span>' % (" fact-hot" if hot else "", e(text))


def render_last24_kev(entry):
    facts = [fact("Actively exploited (CISA KEV)", hot=True)]
    if entry["ransomware"]:
        facts.append(fact("Known ransomware use", hot=True))
    if entry["due_date"]:
        facts.append(fact("Federal patch deadline: %s" % fmt_long_day(entry["due_date"])))
    affected = kev_label(entry)
    if affected:
        facts.append(fact("Affected: %s" % affected))
    return (
        '<li class="l24-item">'
        '<div class="meta"><span class="tag tag-kev">CISA KEV</span>'
        '<span class="src">Added %s</span></div>'
        '<h3><a href="%s">%s</a></h3>'
        '<p class="facts">%s</p>%s</li>'
    ) % (
        e(fmt_day(entry["date_added"])),
        e(SENTINEL.format(entry["cve"])), e(entry["name"] or entry["cve"]),
        "".join(facts), cve_links([entry["cve"]]),
    )


def render_last24_advisory(item):
    facts = []
    if item.get("kev_cves"):
        facts.append(fact("Actively exploited (CISA KEV): %s" % ", ".join(item["kev_cves"]), hot=True))
    if item.get("rating"):
        facts.append(fact("Vendor severity: %s" % item["rating"]))
    if item.get("cvss"):
        facts.append(fact("CVSS 3 score: %s" % item["cvss"]))
    if item.get("products"):
        facts.append(fact("Affected: %s" % ", ".join(item["products"])))
    title = SEVERITY_TAG_RE.sub("", item["title"]) or item["title"]
    return (
        '<li class="l24-item">'
        '<div class="meta"><span class="tag tag-advisory">Advisory</span>'
        '<span class="src">%s</span><time datetime="%s">%s ET</time></div>'
        '<h3><a href="%s">%s</a></h3>%s%s</li>'
    ) % (
        e(item["source"]), e(item["published"]), e(fmt_dt(item["published"])),
        e(item["url"]), e(title),
        '<p class="facts">%s</p>' % "".join(facts) if facts else "",
        cve_links(item["cves"]),
    )


def render_last24(doc):
    box = doc.get("last24") or {"since": doc["updated"], "kev": [], "advisories": [], "more": 0}
    as_of = fmt_dt(doc["updated"])
    window = "%s to %s ET" % (fmt_dt(box["since"]), as_of)
    vendors = "Microsoft, Cisco, Palo Alto Networks or Fortinet"
    if not box["kev"] and not box["advisories"]:
        inner = ('<p class="empty">Nothing new in the last 24 hours as of %s ET. '
                 'No additions to the CISA KEV catalog and no new advisories from %s.</p>') % (e(as_of), e(vendors))
    else:
        kev_html = "".join(render_last24_kev(k) for k in box["kev"]) or (
            '<li class="empty">No additions to the CISA KEV catalog in this window.</li>')
        adv_html = "".join(render_last24_advisory(i) for i in box["advisories"]) or (
            '<li class="empty">No new advisories from %s in this window.</li>' % e(vendors))
        more = ""
        if box.get("more"):
            more = '<p class="note">%d more new %s in the advisories list below.</p>' % (
                box["more"], "advisory is" if box["more"] == 1 else "advisories are")
        inner = """<div class="l24-grid">
      <div><h3 class="l24-sub">Newly exploited (CISA KEV)</h3><ul class="l24-list">%s</ul></div>
      <div><h3 class="l24-sub">New vendor advisories</h3><ul class="l24-list">%s</ul>%s</div>
    </div>""" % (kev_html, adv_html, more)
    return """
  <section class="last24" aria-labelledby="last24">
    <h2 id="last24" class="section-title">Last 24 hours</h2>
    <p class="note">%s. What was added to the CISA Known Exploited Vulnerabilities catalog and what Microsoft, Cisco, Palo Alto Networks and Fortinet published, as each source states it.</p>
    %s
  </section>""" % (e(window), inner)


UNSAFE_PARTIAL = re.compile(
    r"<\s*(script|style|iframe|object|embed|form|input|link|meta|base)\b|\son[a-z]+\s*=|\sstyle\s*=|javascript:",
    re.IGNORECASE)


def load_weekly():
    """Read the hand-written weekly write-up. Refuse anything the CSP would block or that runs code."""
    try:
        with open(WEEKLY, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return ""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL).strip()
    if UNSAFE_PARTIAL.search(text):
        raise ValueError("content/weekly.html contains markup that is not allowed")
    for href in re.findall(r'href="([^"]*)"', text):
        if not href.startswith(("https://", "/")):
            raise ValueError("content/weekly.html has a link that is not https or site-relative: %s" % href)
    return text


def render_index(doc, now):
    local_now = now.astimezone(ET_ZONE)
    news = [i for i in doc["items"] if i["kind"] == "news"][: SHOW["news"]]
    advisories = [i for i in doc["items"] if i["kind"] == "advisory"][: SHOW["advisory"]]

    week_cut = (now - timedelta(days=KEV_DAYS)).date().isoformat()
    kev_week = [k for k in doc["kev"] if k["date_added"] >= week_cut]
    if kev_week:
        kev_title = "Known exploited this week"
        kev_note = "%d added to the CISA catalog in the last 7 days." % len(kev_week)
        kev_list = kev_week
    else:
        kev_title = "Known exploited, latest"
        kev_note = "No additions to the CISA catalog in the last 7 days. Most recent entries:"
        kev_list = doc["kev"][:8]

    news_html = "".join(render_item(i) for i in news) or '<p class="empty">No headlines right now.</p>'
    adv_html = "".join(render_item(i) for i in advisories) or '<p class="empty">No advisories in the last 30 days.</p>'
    kev_html = "".join(render_kev(k) for k in kev_list) or '<li class="empty">Catalog unavailable right now.</li>'

    updated = datetime.strptime(doc["updated"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(ET_ZONE)
    weekly = load_weekly()
    weekly_html = ('\n      <article class="weekly" aria-labelledby="weekly-title">%s</article>' % weekly.replace(
        '<h2 class="weekly-title">', '<h2 id="weekly-title" class="weekly-title">', 1)) if weekly else ""

    body = """
<main class="wrap">
  <div class="dateline">
    <span>%(today)s</span>
    <span>Updated %(updated)s ET</span>
  </div>
  <form class="cve-lookup" action="/cve" method="get" role="search" aria-label="Look up a CVE">
    <label for="cve-id">Look up a CVE</label>
    <input id="cve-id" name="id" type="text" required maxlength="20" pattern="[Cc][Vv][Ee]-[0-9]{4}-[0-9]{4,7}" title="A CVE ID, for example CVE-2026-139934" placeholder="CVE-2026-139934" autocomplete="off" spellcheck="false">
    <button type="submit">Open on CVE Sentinel</button>
  </form>
  <div class="layout">
    <div class="col-main">%(weekly)s
      <section class="news-block" aria-labelledby="latest">
        <h2 id="latest" class="section-title">Latest security news</h2>
        %(news)s
      </section>
    </div>
    <div class="col-side">%(last24)s
      <section class="kev-block" aria-labelledby="kev">
        <h2 id="kev" class="section-title">%(kev_title)s</h2>
        <p class="note">%(kev_note)s Source: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV catalog</a>.</p>
        <ul class="kev-list">%(kev)s</ul>
      </section>
    </div>
  </div>
  <section class="advisories" aria-labelledby="adv">
    <h2 id="adv" class="section-title">Vendor and government advisories</h2>
    <div class="adv-grid">%(adv)s</div>
  </section>
</main>
""" % {
        "today": e(local_now.strftime("%A, %B %-d, %Y")),
        "updated": e(updated.strftime("%b %-d, %-I:%M %p")),
        "news": news_html,
        "kev_title": e(kev_title),
        "kev_note": e(kev_note),
        "kev": kev_html,
        "adv": adv_html,
        "last24": render_last24(doc),
        "weekly": weekly_html,
    }
    return page(
        title="TheKader | Cybersecurity news, advisories and exploited vulnerabilities",
        description="Security headlines, vendor advisories and newly exploited vulnerabilities, updated through the day.",
        active="news",
        body=body,
        year=local_now.year,
    )


NAV = [("news", "/", "News"), ("posts", "/posts/welcome.html", "Posts"),
       ("about", "/about.html", "About")]


def page(title, description, active, body, year):
    nav = "".join(
        '<li><a href="%s"%s>%s</a></li>' % (href, ' aria-current="page"' if key == active else "", label)
        for key, href, label in NAV)
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%(title)s</title>
<meta name="description" content="%(description)s">
<link rel="icon" type="image/png" href="/img/favicon-64.png">
<link rel="stylesheet" href="/style.css">
</head>
<body>
<header class="masthead">
  <div class="wrap bar">
    <div class="brand-wrap"><a class="brand" href="/"><img src="/img/mark-96.png" alt="" width="36" height="48"><span>TheKader</span></a><a class="partner" href="https://cvesentinel.com/">CVE intelligence by CVE Sentinel</a></div>
    <nav aria-label="Main"><ul>%(nav)s</ul></nav>
  </div>
</header>
%(body)s
<footer class="site-footer">
  <div class="wrap">
    <p>Headlines link to the original publishers. TheKader shows titles, sources and dates only.</p>
    <p>CVE details by <a href="https://cvesentinel.com/">CVE Sentinel</a>, which Kal also runs.</p>
    <p><a href="/about.html">About</a> &middot; <a href="/privacy.html">Privacy</a> &middot; &copy; %(year)d TheKader</p>
  </div>
</footer>
</body>
</html>
""" % {"title": e(title), "description": e(description), "nav": nav, "body": body, "year": year}


# ---------------------------------------------------------------- main

def load_previous():
    try:
        with open(DATA, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"items": [], "kev": [], "hash": ""}


def main(argv):
    force = "--force" in argv
    fixtures = None
    if "--fixtures" in argv:
        fixtures = argv[argv.index("--fixtures") + 1]

    now = datetime.now(timezone.utc).replace(microsecond=0)
    with open(SOURCES, encoding="utf-8") as fh:
        config = json.load(fh)
    previous = load_previous()

    items, status, ok = [], [], 0
    for source in config["feeds"]:
        try:
            got = build_items(source, fetch(source["url"], fixtures), now)
            items.extend(got)
            ok += 1
            status.append({"name": source["name"], "kind": source["kind"], "status": "ok", "items": len(got)})
        except Exception as exc:  # one bad feed must not stop the page
            kept = [i for i in previous.get("items", []) if i.get("source") == source["name"]]
            items.extend(kept)
            status.append({"name": source["name"], "kind": source["kind"], "status": "failed, kept previous",
                           "items": len(kept), "error": type(exc).__name__})
        print("%-20s %s" % (source["name"], status[-1]["status"] + " (%d)" % status[-1]["items"]))

    try:
        kev, kev_ids = build_kev(fetch(config["kev"]["url"], fixtures), now)
        ok += 1
        print("%-20s ok (%d recent)" % ("CISA KEV", len(kev)))
    except Exception as exc:
        kev = previous.get("kev", [])
        kev_ids = [k["cve"] for k in kev]
        print("%-20s failed, kept previous (%s)" % ("CISA KEV", type(exc).__name__))

    if ok == 0 and not previous.get("items"):
        print("No source could be read and there is no earlier data. Leaving the site unchanged.")
        return 1

    # Drop duplicates (same link, or same headline from two feeds).
    seen_urls, seen_titles, unique = set(), set(), []
    for item in sorted(items, key=lambda i: i["published"], reverse=True):
        key = re.sub(r"[^a-z0-9]", "", item["title"].lower())
        if item["url"] in seen_urls or key in seen_titles:
            continue
        seen_urls.add(item["url"])
        seen_titles.add(key)
        unique.append(item)

    # Include this script in the hash so a layout change also rebuilds the page.
    with open(os.path.abspath(__file__), "rb") as fh:
        script_hash = hashlib.sha256(fh.read()).hexdigest()
    last24 = build_last24(unique, kev, kev_ids, now)
    picked = [[k["cve"] for k in last24["kev"]], [i["url"] for i in last24["advisories"]], last24["more"]]
    # An empty box says "as of <time>", so refresh it on every run while it is empty.
    stamp = now.isoformat() if not (last24["kev"] or last24["advisories"]) else ""
    weekly_hash = hashlib.sha256(load_weekly().encode()).hexdigest()
    content_hash = hashlib.sha256(
        json.dumps([unique, kev, picked, stamp, script_hash, weekly_hash], sort_keys=True).encode()).hexdigest()
    if content_hash == previous.get("hash") and not force and os.path.exists(INDEX):
        print("No new headlines. Nothing written.")
        return 0

    doc = {
        "updated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hash": content_hash,
        "sources": status,
        "items": unique,
        "kev": kev,
        "last24": last24,
    }
    os.makedirs(os.path.dirname(DATA), exist_ok=True)
    with open(DATA, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    with open(INDEX, "w", encoding="utf-8") as fh:
        fh.write(render_index(doc, now))
    print("Wrote %d headlines and %d KEV entries." % (len(unique), len(kev)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
