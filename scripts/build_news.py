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
        entries.append({"title": title, "link": link, "date": date, "summary": summary})
    return entries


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
        items.append({
            "title": title,
            "url": url,
            "source": source["name"],
            "kind": kind,
            "published": published.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "cves": find_cves(raw["title"], clean_text(raw["summary"], 5000)),
        })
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
    return out[:40]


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

    body = """
<main class="wrap">
  <div class="dateline">
    <span>%(today)s</span>
    <span>Updated %(updated)s ET</span>
  </div>
  <div class="layout">
    <section class="col-main" aria-labelledby="latest">
      <h2 id="latest" class="section-title">Latest security news</h2>
      %(news)s
    </section>
    <aside class="col-side" aria-labelledby="kev">
      <h2 id="kev" class="section-title">%(kev_title)s</h2>
      <p class="note">%(kev_note)s Source: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV catalog</a>.</p>
      <ul class="kev-list">%(kev)s</ul>
    </aside>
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
    }
    return page(
        title="TheKader | Cybersecurity news, advisories and exploited vulnerabilities",
        description="Security headlines, vendor advisories and newly exploited vulnerabilities, updated through the day.",
        active="news",
        body=body,
        year=local_now.year,
    )


NAV = [("news", "/", "News"), ("posts", "/posts/welcome.html", "Posts"),
       ("about", "/about.html", "About"), ("security", "/security.html", "Security")]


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
    <a class="brand" href="/"><img src="/img/mark-96.png" alt="" width="36" height="48"><span>TheKader</span></a>
    <nav aria-label="Main"><ul>%(nav)s</ul></nav>
  </div>
</header>
%(body)s
<footer class="site-footer">
  <div class="wrap">
    <p>Headlines link to the original publishers. TheKader shows titles, sources and dates only.</p>
    <p>CVE details by <a href="https://cvesentinel.com/">CVE Sentinel</a>.</p>
    <p><a href="/about.html">About</a> &middot; <a href="/security.html">Security</a> &middot; <a href="/privacy.html">Privacy</a> &middot; &copy; %(year)d TheKader</p>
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
        kev = build_kev(fetch(config["kev"]["url"], fixtures), now)
        ok += 1
        print("%-20s ok (%d recent)" % ("CISA KEV", len(kev)))
    except Exception as exc:
        kev = previous.get("kev", [])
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
    content_hash = hashlib.sha256(json.dumps([unique, kev, script_hash], sort_keys=True).encode()).hexdigest()
    if content_hash == previous.get("hash") and not force and os.path.exists(INDEX):
        print("No new headlines. Nothing written.")
        return 0

    doc = {
        "updated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hash": content_hash,
        "sources": status,
        "items": unique,
        "kev": kev,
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
