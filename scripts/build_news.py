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


def css_version():
    """Short hash of style.css. The stylesheet link carries it so browsers and
    the CDN fetch the new file whenever the styles change."""
    with open(os.path.join(ROOT, "style.css"), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()[:10]


CSS_VERSION = css_version()
SOURCES = os.path.join(ROOT, "scripts", "sources.json")
DATA = os.path.join(ROOT, "data", "news.json")
INDEX = os.path.join(ROOT, "index.html")
WEEKLY = os.path.join(ROOT, "content", "weekly.html")
WEEKLY_ARCHIVE_SRC = os.path.join(ROOT, "content", "weekly")
WEEKLY_DIR = os.path.join(ROOT, "weekly")
PT_DATA = os.path.join(ROOT, "data", "patch-tuesday.json")
PT_DIR = os.path.join(ROOT, "patch-tuesday")
THEMES_FILE = os.path.join(ROOT, "scripts", "themes.json")
THEME_DIR = os.path.join(ROOT, "theme")

USER_AGENT = "TheKaderNewsBot/1.0 (+https://thekader.com/about.html)"
TIMEOUT = 25
MAX_BYTES = 8 * 1024 * 1024
MSRC_MAX_BYTES = 40 * 1024 * 1024  # a month of Microsoft CVRF data can run past 8 MB
ET_ZONE = ZoneInfo("America/New_York")

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
SENTINEL = "https://cvesentinel.com/report/{}"

NEWS_DAYS = 7
ADVISORY_DAYS = 30
KEV_DAYS = 7
PER_SOURCE = {"news": 12, "advisory": 10}
SHOW = {"news": 40, "advisory": 30}
NEWS_MIN = 12        # fewest headlines the front page shows
ADV_MIN = 5          # fewest advisories the front page shows
THEME_DAYS = 30

# "Last 24 hours" box: which advisory sources count, and how many to show.
LAST24_SOURCES = ("Microsoft MSRC", "Cisco", "Palo Alto Networks", "Fortinet PSIRT")
LAST24_PER_SOURCE = 3
LAST24_MAX = 10
RATING_RE = re.compile(
    r"(?:\(Severity:\s*|Security Impact Rating:\s*)(critical|high|medium|moderate|low|informational|none)\b",
    re.IGNORECASE)
CVSS_RE = re.compile(r"CVSS\s*v?3(?:\.\d)?\s*(?:Base\s*)?Score\s*:\s*(\d{1,2}\.\d)", re.IGNORECASE)
RANK = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1}

# EPSS scores from FIRST (public API, no key).
EPSS_API = "https://api.first.org/data/v1/epss?cve={}"
EPSS_BATCH = 50
EPSS_NUM_RE = re.compile(r"(?:0(?:\.\d{1,12})?|1(?:\.0{1,12})?)")

# Trending CVEs: distinct news sources naming a CVE in the last 7 days.
TRENDING_MIN_SOURCES = 2
TRENDING_MAX = 10
MENTION_KEEP_DAYS = 9   # the store keeps a little more than a week so a full Sunday-to-Saturday week fits

# Automatic weekly box: facts only, built from the KEV catalog, vendor advisories and news mentions.
# From this Sunday (Eastern time) on, the front-page box is generated each week and the hand-written
# content/weekly.html is no longer used. Earlier hand-written weeks stay in the archive.
WEEKLY_AUTO_START = "2027-01-03"
WEEK_KEV_MAX = 30
WEEK_ADV_MAX = 10
WEEK_TREND_MAX = 5
ADV_STORE_DAYS = 10
AUTO_MARK = "<!-- auto-weekly: generated from data, do not edit by hand -->"

# Patch Tuesday pages from Microsoft's own CVRF API.
MSRC_UPDATES = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
MSRC_DOC = "https://api.msrc.microsoft.com/cvrf/v3.0/document/{}"
MSRC_NOTES = "https://msrc.microsoft.com/update-guide/releaseNote/{}"
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
MONTH_ID_RE = re.compile(r"(\d{4})-(%s)" % "|".join(MONTHS))
PT_BACKFILL = 3
MS_SEVERITY = {"critical": 4, "important": 3, "moderate": 2, "low": 1}
THIRD_PARTY_TITLE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9 .()-]{1,40}):\s*CVE-\d{4}-\d{4,7}\b")


# ---------------------------------------------------------------- fetching

def fetch(url, fixtures=None, accept=None, max_bytes=MAX_BYTES):
    if fixtures is not None:
        name = hashlib.sha1(url.encode()).hexdigest()[:12]
        path = os.path.join(fixtures, name)
        with open(path, "rb") as fh:
            return fh.read()
    if urlsplit(url).scheme != "https":
        raise ValueError("only https sources are allowed")
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": accept or "application/rss+xml, application/atom+xml, application/xml, text/xml, application/json;q=0.9, */*;q=0.5",
    })
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        if urlsplit(resp.geturl()).scheme != "https":
            raise ValueError("redirected to a non-https address")
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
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
        if kind == "news":
            item["_summary"] = summary_text[:THEME_SUMMARY_CHARS]  # used for tagging, never saved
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
    return items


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
    return out[:40], all_ids, out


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


# ---------------------------------------------------------------- EPSS

def fetch_epss(cves, previous, fixtures):
    """EPSS score and percentile per CVE from FIRST. A failed batch keeps earlier scores."""
    out, failed = {}, 0
    cves = sorted({c for c in cves if CVE_RE.fullmatch(c)})
    for start in range(0, len(cves), EPSS_BATCH):
        batch = cves[start:start + EPSS_BATCH]
        try:
            doc = json.loads(fetch(EPSS_API.format(",".join(batch)), fixtures, accept="application/json"))
            for row in doc.get("data") or []:
                cve = str(row.get("cve") or "").upper()
                score = str(row.get("epss") or "")
                pct = str(row.get("percentile") or "")
                day = str(row.get("date") or "")[:10]
                if cve not in batch or not EPSS_NUM_RE.fullmatch(score) or not EPSS_NUM_RE.fullmatch(pct):
                    continue
                if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
                    continue
                out[cve] = {"epss": round(float(score), 5), "percentile": round(float(pct), 5), "date": day}
        except Exception as exc:  # keep what we had for this batch
            failed += 1
            print("%-20s batch failed, kept previous (%s)" % ("EPSS", type(exc).__name__))
            for cve in batch:
                if cve in previous:
                    out[cve] = previous[cve]
    print("%-20s %d of %d CVEs scored%s" % ("EPSS", len(out), len(cves), ", %d batch(es) failed" % failed if failed else ""))
    return out


# ---------------------------------------------------------------- trending

def news_mentions(items):
    out = []
    for i in items:
        if i["kind"] != "news":
            continue
        for cve in i["cves"]:
            out.append({"cve": cve, "source": i["source"], "url": i["url"],
                        "title": i["title"], "published": i["published"]})
    return out


def merge_mentions(previous, fresh, now):
    """Keep a rolling 7-day record of which news source named which CVE."""
    cutoff = (now - timedelta(days=MENTION_KEEP_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ceiling = (now + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ")
    merged = {}
    for m in list(previous) + list(fresh):
        try:
            if not CVE_RE.fullmatch(m["cve"]) or not safe_url(m["url"]):
                continue
            if not (cutoff <= m["published"] <= ceiling):
                continue
            merged[(m["cve"], m["source"], m["url"])] = {
                "cve": m["cve"], "source": clean_text(m["source"], 60), "url": m["url"],
                "title": clean_text(m["title"], 220), "published": m["published"]}
        except (KeyError, TypeError):
            continue
    return sorted(merged.values(), key=lambda m: (m["published"], m["cve"], m["source"]), reverse=True)


def group_mentions(mentions, kev_ids, limit):
    """CVE IDs named by at least two news sources, most sources first."""
    by_cve = {}
    for m in mentions:  # newest first, so the first one seen per source is its latest
        by_cve.setdefault(m["cve"], {}).setdefault(m["source"], m)
    kev_set = set(kev_ids)
    rows = []
    for cve, per_source in by_cve.items():
        if len(per_source) < TRENDING_MIN_SOURCES:
            continue
        latest = max(per_source.values(), key=lambda m: m["published"])
        rows.append({"cve": cve, "count": len(per_source), "sources": sorted(per_source),
                     "kev": cve in kev_set,
                     "latest": {"title": latest["title"], "url": latest["url"],
                                "source": latest["source"], "published": latest["published"]}})
    rows.sort(key=lambda r: (r["count"], r["latest"]["published"]), reverse=True)
    return rows[:limit]


def build_trending(mentions, kev_ids, now):
    cutoff = (now - timedelta(days=NEWS_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return group_mentions([m for m in mentions if m["published"] >= cutoff], kev_ids, TRENDING_MAX)


# ---------------------------------------------------------------- automatic weekly box

def merge_adv_store(previous, fresh, now):
    """Keep about ten days of vendor advisories, so a full week can be summed up on Sunday."""
    cutoff = (now - timedelta(days=ADV_STORE_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ceiling = (now + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ")
    merged = {}
    for i in list(previous) + list(fresh):
        try:
            if i.get("kind", "advisory") != "advisory" or i["source"] not in LAST24_SOURCES:
                continue
            if not safe_url(i["url"]) or not (cutoff <= i["published"] <= ceiling):
                continue
            merged[i["url"]] = {
                "title": clean_text(i["title"], 300), "url": i["url"], "source": i["source"],
                "kind": "advisory", "published": i["published"],
                "cves": [c for c in (i.get("cves") or []) if CVE_RE.fullmatch(c)][:12],
                "rating": clean_text(i.get("rating") or "", 20), "cvss": clean_text(i.get("cvss") or "", 5),
                "products": [clean_text(x, 60) for x in (i.get("products") or [])][:5],
                "revision": bool(i.get("revision"))}
        except (KeyError, TypeError, AttributeError):
            continue
    return sorted(merged.values(), key=lambda i: (i["published"], i["url"]), reverse=True)


def week_sunday(now):
    """The Sunday (Eastern time) that starts the current week."""
    day = now.astimezone(ET_ZONE).date()
    return day - timedelta(days=(day.weekday() + 1) % 7)


def et_day(iso):
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(ET_ZONE).date().isoformat()


def build_week(sunday, kev_recent, kev_ids, adv_store, mentions):
    """Facts for the seven days before this Sunday, Sunday through Saturday, Eastern time."""
    start = (sunday - timedelta(days=7)).isoformat()
    end = (sunday - timedelta(days=1)).isoformat()
    kev = sorted([k for k in kev_recent if start <= k["date_added"] <= end],
                 key=lambda k: (k["date_added"], k["cve"]), reverse=True)
    kev_set = set(kev_ids)
    adv = [dict(i) for i in adv_store if not i.get("revision") and start <= et_day(i["published"]) <= end]
    for i in adv:
        i["kev_cves"] = [c for c in i["cves"] if c in kev_set]

    def score(i):
        rank = RANK.get(i.get("rating", "").lower(), 0)
        if not rank and i.get("cvss"):
            v = float(i["cvss"])
            rank = 4 if v >= 9 else 3 if v >= 7 else 2 if v >= 4 else 1
        return (1 if i["kev_cves"] else 0, rank, i["published"])

    adv.sort(key=score, reverse=True)
    trend = group_mentions([m for m in mentions if start <= et_day(m["published"]) <= end],
                           kev_ids, WEEK_TREND_MAX)
    return {"sunday": sunday.isoformat(), "start": start, "end": end, "kev": kev,
            "advisories": adv[:WEEK_ADV_MAX], "adv_total": len(adv), "trending": trend}


def plural(n, one, many):
    if n == 0:
        return "no %s" % many
    return "%d %s" % (n, one if n == 1 else many)


def render_week_advisory(item, epss=None):
    facts = []
    if item.get("kev_cves"):
        facts.append(fact("In CISA KEV: %s" % ", ".join(item["kev_cves"]), hot=True))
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
        '<p class="kev-name"><a href="%s">%s</a></p>%s%s</li>'
    ) % (
        e(item["source"]), e(item["published"]), e(fmt_dt(item["published"])),
        e(item["url"]), e(title),
        '<p class="facts">%s</p>' % "".join(facts) if facts else "",
        cve_links(item["cves"], epss),
    )


def render_week_box(week, epss, sample=False):
    """The weekly box from data only. Every sentence is a fixed template filled with counts and dates."""
    sunday = datetime.strptime(week["sunday"], "%Y-%m-%d").date()
    nxt = sunday + timedelta(days=7)
    start = datetime.strptime(week["start"], "%Y-%m-%d")
    end = datetime.strptime(week["end"], "%Y-%m-%d")
    title = "Week of %s to %s, %d" % (sunday.strftime("%b %-d"), nxt.strftime("%b %-d"), nxt.year)
    window = "%s to %s" % (start.strftime("%A, %b %-d, %Y"), end.strftime("%A, %b %-d, %Y"))

    kev, adv, trend = week["kev"], week["advisories"], week["trending"]
    ransom = sum(1 for k in kev if k["ransomware"])
    lede = "From %s (Eastern time), CISA added %s to its Known Exploited Vulnerabilities catalog" % (
        window, plural(len(kev), "vulnerability", "vulnerabilities"))
    lede += ", %d with known ransomware use." % ransom if ransom else "."
    lede += " Microsoft, Cisco, Palo Alto Networks and Fortinet published %s." % plural(
        week["adv_total"], "new advisory", "new advisories")
    if trend:
        lede += " %s named by two or more news sources." % plural(len(trend), "CVE was", "CVEs were")
    else:
        lede += " No CVE was named by more than one news source."

    shown_kev = kev[:WEEK_KEV_MAX]
    kev_html = ('<ul class="kev-list">%s</ul>' % "".join(render_kev(k, epss) for k in shown_kev)) if kev else (
        '<p>No additions to the catalog in this week.</p>')
    if len(kev) > len(shown_kev):
        kev_html += '<p class="weekly-more">%d more added this week are listed in the catalog.</p>' % (len(kev) - len(shown_kev))
    used = [k["cve"] for k in kev] + [c for i in adv for c in i["cves"]] + [r["cve"] for r in trend]
    days = sorted({(epss or {})[c]["date"] for c in used if (epss or {}).get(c)})
    epss_note = " EPSS scores from <a href=\"https://www.first.org/epss/\">FIRST</a>, as of %s." % e(fmt_long_day(days[-1])) if days else ""

    adv_html = ('<ul class="l24-list">%s</ul>' % "".join(render_week_advisory(i, epss) for i in adv)) if adv else (
        '<p>No new advisories from these four vendors in this week.</p>')
    if week["adv_total"] > len(adv):
        adv_html += '<p class="weekly-more">%d more advisories from these vendors are not shown. KEV-listed and higher-severity advisories come first.</p>' % (
            week["adv_total"] - len(adv))

    if trend:
        rows = []
        for r in trend:
            flag = '<span class="flag">In CISA KEV</span>' if r["kev"] else ""
            latest = r["latest"]
            rows.append(
                '<li class="trend"><div class="trend-top">%s<span class="trend-count">%d sources</span>%s</div>'
                '<p class="trend-latest">Latest: <a href="%s">%s</a> <span class="src">%s</span></p></li>' % (
                    cve_link(r["cve"], epss), r["count"], flag,
                    e(latest["url"]), e(latest["title"]), e(latest["source"])))
        trend_html = '<ol class="trend-list">%s</ol>' % "".join(rows)
    else:
        trend_html = "<p>No CVE was named by more than one news source in this week.</p>"

    kicker = "Sample: the week in security, built from data" if sample else "The week in security"
    return "\n".join([
        AUTO_MARK,
        '<p class="weekly-kicker">%s</p>' % e(kicker),
        '<h2 class="weekly-title">%s</h2>' % e(title),
        '<p class="weekly-lede">%s</p>' % e(lede),
        '<p class="weekly-more">Built automatically from the CISA KEV catalog, vendor advisories and news headlines, as each source states it. No commentary.</p>',
        "",
        "<h3>Added to the CISA KEV catalog</h3>",
        kev_html,
        '<p class="weekly-more">Source: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV catalog</a>.%s Each CVE links to its CVE Sentinel page.</p>' % epss_note,
        "",
        "<h3>Vendor advisories</h3>",
        adv_html,
        "",
        "<h3>Most-reported CVEs in the news</h3>",
        trend_html,
    ])


# ---------------------------------------------------------------- themes

THEME_SLUG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
THEME_TAGS = 2
THEME_SUMMARY_CHARS = 400
THEMES = []          # filled by load_themes(); list of dicts with compiled patterns
THEME_BY_SLUG = {}


def load_themes():
    """Read scripts/themes.json. A broken file stops the build, so the live site keeps its last good copy."""
    with open(THEMES_FILE, encoding="utf-8") as fh:
        raw = fh.read()
    cfg = json.loads(raw)
    themes, seen = [], set()
    for t in cfg["themes"]:
        slug = t["slug"]
        if not THEME_SLUG_RE.fullmatch(slug) or slug in seen:
            raise ValueError("bad or repeated theme slug: %r" % slug)
        seen.add(slug)
        pats = []
        for kw in t["keywords"]:
            kw = kw.strip().lower()
            if not kw or len(kw) > 60:
                raise ValueError("bad keyword in theme %s" % slug)
            body = re.escape(kw[:-1]) + r"[a-z0-9-]*" if kw.endswith("*") else re.escape(kw)
            pats.append(re.compile(r"(?<![a-z0-9])" + body + r"(?![a-z0-9])"))
        themes.append({"slug": slug, "name": clean_text(t["name"], 60), "short": clean_text(t["short"], 24),
                       "description": clean_text(t["description"], 200), "patterns": pats,
                       "fills_gap": t.get("fills_gap") is True})
    if not themes:
        raise ValueError("themes.json has no themes")
    THEMES[:] = themes
    THEME_BY_SLUG.clear()
    THEME_BY_SLUG.update({t["slug"]: t for t in themes})
    return hashlib.sha256(raw.encode()).hexdigest()


def theme_hits(text, min_hits=1):
    text = (text or "").lower()
    out = []
    for n, t in enumerate(THEMES):
        hits = sum(1 for p in t["patterns"] if p.search(text))
        if hits >= min_hits:
            # A fills_gap theme only takes a slot the topical themes leave open.
            out.append((t["fills_gap"], -hits, n, t["slug"]))
    return [row[-1] for row in sorted(out)][:THEME_TAGS]


def tag_item(title, summary=""):
    """Title first. The feed summary is a fallback for headlines whose title names no theme,
    and there a theme needs two of its words, so one passing mention does not tag a story."""
    return theme_hits(title) or theme_hits((summary or "")[:THEME_SUMMARY_CHARS], min_hits=2)


def merge_themed(previous, fresh, now, retag):
    """Keep a rolling record of tagged news stories for the theme pages."""
    cutoff = (now - timedelta(days=THEME_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ceiling = (now + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ")
    merged = {}
    for from_prev, s in [(True, s) for s in previous] + [(False, s) for s in fresh]:
        try:
            url = safe_url(s["url"])
            if not url or not (cutoff <= s["published"] <= ceiling):
                continue
            title = clean_text(s["title"], 220)
            themes = tag_item(title) if (from_prev and retag) else [x for x in s["themes"] if x in THEME_BY_SLUG]
            if not themes:
                merged.pop(url, None)
                continue
            merged[url] = {"url": url, "title": title, "source": clean_text(s["source"], 60),
                           "published": s["published"], "themes": themes[:THEME_TAGS]}
        except (KeyError, TypeError):
            continue
    # The same headline from two feeds counts once.
    out, seen_titles = [], set()
    for s in sorted(merged.values(), key=lambda s: (s["published"], s["url"]), reverse=True):
        key = re.sub(r"[^a-z0-9]", "", s["title"].lower())
        if key in seen_titles:
            continue
        seen_titles.add(key)
        out.append(s)
    return out


def theme_counts(themed):
    counts = {t["slug"]: 0 for t in THEMES}
    for s in themed:
        for slug in s["themes"]:
            if slug in counts:
                counts[slug] += 1
    return counts


def theme_tags(slugs):
    links = ['<a class="theme-tag" href="/theme/%s/">%s</a>' % (e(s), e(THEME_BY_SLUG[s]["short"]))
             for s in slugs or [] if s in THEME_BY_SLUG]
    return '<p class="themes">%s</p>' % "".join(links) if links else ""


def render_theme_chips(counts):
    chips = "".join('<a class="chip" href="/theme/%s/">%s <span>%d</span></a>' % (
        e(t["slug"]), e(t["short"]), counts.get(t["slug"], 0)) for t in THEMES)
    return ('<nav class="theme-chips" aria-label="News by theme">%s'
            '<a class="chip chip-all" href="/theme/">All themes</a></nav>') % chips


def story_row(s, show_tags=True):
    tags = s["themes"] if show_tags else []
    return ('<li class="story"><a href="%s">%s</a>'
            '<span class="story-meta"><span class="src">%s</span> <time datetime="%s">%s</time></span>%s</li>') % (
        e(s["url"]), e(s["title"]), e(s["source"]), e(s["published"]), e(fmt_day_short(s["published"])),
        theme_tags(tags))


def fmt_day_short(iso):
    dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(ET_ZONE)
    return dt.strftime("%b %-d")


def n_stories(n):
    return "1 story" if n == 1 else "%d stories" % n


def render_theme_browse(themed, counts):
    cards = []
    for t in THEMES:
        stories = [s for s in themed if t["slug"] in s["themes"]][:3]
        if stories:
            rows = "".join(story_row(s, show_tags=False) for s in stories)
            inner = '<ul class="story-list">%s</ul>' % rows
        else:
            inner = '<p class="empty">No stories in the last %d days.</p>' % THEME_DAYS
        cards.append(
            '<article class="theme-card"><h3><a href="/theme/%s/">%s</a></h3>'
            '<p class="note">%s in the last %d days</p>%s'
            '<p class="more"><a href="/theme/%s/">%s</a></p></article>' % (
                e(t["slug"]), e(t["name"]), n_stories(counts.get(t["slug"], 0)), THEME_DAYS, inner,
                e(t["slug"]), "See it" if counts.get(t["slug"], 0) == 1
                else "All %s" % n_stories(counts.get(t["slug"], 0))))
    return """
  <section class="theme-browse" aria-labelledby="by-theme">
    <h2 id="by-theme" class="section-title">Browse by theme</h2>
    <p class="note">Headlines from the last %d days, sorted into themes by the words in each headline. A story can carry up to two themes.</p>
    <div class="theme-grid">%s</div>
  </section>""" % (THEME_DAYS, "".join(cards))


def render_theme_page(t, themed, counts, year):
    stories = [s for s in themed if t["slug"] in s["themes"]]
    if stories:
        body_list = '<ul class="story-list story-list-full">%s</ul>' % "".join(story_row(s) for s in stories)
    else:
        body_list = '<p class="empty">No stories with this theme in the last %d days.</p>' % THEME_DAYS
    others = " &middot; ".join('<a href="/theme/%s/">%s</a>' % (e(o["slug"]), e(o["short"]))
                               for o in THEMES if o["slug"] != t["slug"])
    body = """
<main class="wrap prose theme-page">
  <h1>%s</h1>
  <p class="lede">%s %s in the last %d days, newest first. Each links to the original publisher.</p>
  %s
  <p class="note">Themes are assigned from the words in each headline, so a few will be off. Other themes: %s</p>
</main>
""" % (e(t["name"]), e(t["description"]), n_stories(counts.get(t["slug"], 0)), THEME_DAYS, body_list, others)
    return page(title="%s | TheKader" % t["name"], description=t["description"], active="news", body=body, year=year)


def render_theme_index(themed, counts, year):
    rows = "".join('<li><a href="/theme/%s/">%s</a><p>%s %s in the last %d days.</p></li>' % (
        e(t["slug"]), e(t["name"]), e(t["description"]), n_stories(counts.get(t["slug"], 0)), THEME_DAYS)
        for t in THEMES)
    body = """
<main class="wrap prose theme-page">
  <h1>News by theme</h1>
  <p class="lede">Security headlines from the last %d days, sorted into themes by the words in each headline. A story can carry up to two themes.</p>
  <ul class="archive-list">%s</ul>
</main>
""" % (THEME_DAYS, rows)
    return page(title="News by theme | TheKader", description="Security headlines sorted by theme.",
                active="news", body=body, year=year)


# ---------------------------------------------------------------- column balance
# The page has no scripts, so the build estimates how tall each column will be on a desktop
# screen and picks how many headlines and advisories to show so the two end close together.

def _lines(text, per_line):
    return max(1, -(-len(text or "") // per_line))


def est_news(item):
    h = 22 + 28 * _lines(item["title"], 74) + 29
    if item.get("themes"):
        h += 30
    if item.get("cves"):
        h += 32 * _lines(" " * 17 * len(item["cves"]), 74)
    return h


def est_side_adv(item):
    h = 22 + 25 * _lines(item["title"], 36) + 29
    if item.get("cves"):
        h += 32 * _lines(" " * 17 * len(item["cves"]), 34)
    return h


def est_weekly(text):
    if not text:
        return 0
    h = 60
    for block in re.split(r"</(?:p|h3|h2|li)>", text):
        plain = WS_RE.sub(" ", TAG_RE.sub("", block)).strip()
        if plain:
            h += 14 + 26 * _lines(plain, 92)
    return h


def est_side_fixed(doc, kev_list):
    h = 0
    l24 = doc.get("last24") or {}
    n24 = len(l24.get("kev") or []) + len(l24.get("advisories") or [])
    h += 200 + 130 * n24
    trending = doc.get("trending") or []
    h += (150 + 95 * len(trending)) if trending else 170
    h += 140 + 150 * len(kev_list)
    if doc.get("_pt"):
        h += 150
    return h


def balance_columns(weekly_h, side_fixed, news, advisories):
    """Return (news_count, advisory_count) for the front page."""
    best = None
    for n in range(NEWS_MIN, min(SHOW["news"], len(news)) + 1):
        main_h = weekly_h + 200 + sum(est_news(i) for i in news[:n])
        side_h = side_fixed + 90
        a = 0
        while a < min(SHOW["advisory"], len(advisories)) and side_h + est_side_adv(advisories[a]) <= main_h + 60:
            side_h += est_side_adv(advisories[a])
            a += 1
        if a < ADV_MIN:
            a = min(ADV_MIN, len(advisories))
            side_h = side_fixed + 90 + sum(est_side_adv(i) for i in advisories[:a])
        gap = abs(main_h - side_h)
        score = (gap, -n)
        if best is None or score < best[0]:
            best = (score, n, a)
    if best is None:
        return min(len(news), SHOW["news"]), min(len(advisories), SHOW["advisory"])
    return best[1], best[2]


# ---------------------------------------------------------------- Patch Tuesday

def month_key(msrc_id):
    m = MONTH_ID_RE.fullmatch(msrc_id or "")
    if not m:
        return None
    return "%s-%02d" % (m.group(1), MONTHS.index(m.group(2)) + 1)


def month_name(key):
    return datetime.strptime(key, "%Y-%m").strftime("%B %Y")


PT_PARSER = 4
PT_KEEP_PARSERS = (2, PT_PARSER)  # older months parsed by v2 stay until Microsoft revises them
MS_VENDOR_FIX = 2  # CVRF Remediation Type for a vendor fix (security update)
# Microsoft releases at 10 AM Pacific (17:00 or 18:00 UTC). Its month document can go up
# hours earlier with a few cloud CVEs, so don't publish the month before this hour.
PT_RELEASE_HOUR_UTC = 18


def second_tuesday(key):
    first = datetime.strptime(key + "-01", "%Y-%m-%d").date()
    return first + timedelta(days=(1 - first.weekday()) % 7 + 7)


def pt_released(key, now):
    day = second_tuesday(key)
    return day < now.date() or (day == now.date() and now.hour >= PT_RELEASE_HOUR_UTC)


def previous_key(key):
    first = datetime.strptime(key + "-01", "%Y-%m-%d")
    last_month = first - timedelta(days=1)
    return last_month.strftime("%Y-%m")


def parse_cvrf(doc, msrc_id, key):
    """Pull per-CVE facts from Microsoft's CVRF JSON, as Microsoft states them.

    A month's CVRF document also carries every older CVE Microsoft revised that month.
    Keep CVEs first published on that month's Patch Tuesday (second Tuesday), plus CVEs
    Microsoft published earlier in the cycle (after the previous Patch Tuesday) whose
    security update ships on this Patch Tuesday, such as a zero-day disclosed with only
    a mitigation. Those carry a revision dated Patch Tuesday and a vendor fix.
    The assigning CNA comes from the note with Type 8.
    """
    pt_day = second_tuesday(key).isoformat()
    prev_pt = second_tuesday(previous_key(key)).isoformat()
    rows, cnas, firsts = [], {}, {}
    for v in doc.get("Vulnerability") or []:
        cve = str(v.get("CVE") or "").upper().strip()
        if not CVE_RE.fullmatch(cve):
            continue
        dates = sorted(str(r.get("Date") or "")[:10] for r in (v.get("RevisionHistory") or [])
                       if re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(r.get("Date") or "")[:10]))
        first = dates[0] if dates else ""
        firsts[first[:7]] = firsts.get(first[:7], 0) + 1
        early = first != pt_day
        if early:
            fixed_now = pt_day in dates and any(
                r.get("Type") == MS_VENDOR_FIX for r in (v.get("Remediations") or []))
            if not (prev_pt < first < pt_day and fixed_now):
                continue
        cna = ""
        for n in v.get("Notes") or []:
            if n.get("Type") == 8:
                cna = clean_text(str(n.get("Title") or ""), 40)
        cnas[cna or "(none)"] = cnas.get(cna or "(none)", 0) + 1
        raw_title = ((v.get("Title") or {}).get("Value")) or ""
        title = clean_text(raw_title, 220)
        severity, sev_rank, impacts = "", 0, []
        exploited = disclosed = False
        for t in v.get("Threats") or []:
            value = str(((t.get("Description") or {}).get("Value")) or "")
            ttype = t.get("Type")
            if ttype == 1:
                if re.search(r"\bExploited:\s*Yes\b", value):
                    exploited = True
                if re.search(r"\bPublicly Disclosed:\s*Yes\b", value):
                    disclosed = True
            elif ttype == 3:
                rank = MS_SEVERITY.get(value.strip().lower(), 0)
                if rank > sev_rank:
                    sev_rank, severity = rank, value.strip().capitalize()
            elif ttype == 0:
                imp = clean_text(value, 60)
                if imp and imp not in impacts:
                    impacts.append(imp)
        vendor = ""
        if cna and cna.lower() != "microsoft":
            vendor = cna
        elif not cna:
            m = THIRD_PARTY_TITLE_RE.match(clean_text(raw_title, 300))
            if m and m.group(1).strip().lower() != "microsoft":
                vendor = m.group(1).strip()
        if early and vendor:
            continue  # the early rule is for Microsoft's own fixes, not third-party CVEs it re-lists
        row = {"cve": cve, "title": title, "severity": severity, "impact": impacts[:2],
               "exploited": exploited, "disclosed": disclosed, "vendor": vendor}
        if early:
            row["first_published"] = first
        rows.append(row)
    rows.sort(key=lambda r: r["cve"])
    revised = str((doc.get("DocumentTracking") or {}).get("CurrentReleaseDate") or "")[:10]
    print("%-20s %s: %d CVEs first published %s, by CNA %s; first-published months %s" % (
        "MSRC CVRF", msrc_id, len(rows), pt_day, sorted(cnas.items(), key=lambda kv: -kv[1])[:10],
        sorted(firsts.items(), key=lambda kv: -kv[1])[:6]))
    return {
        "id": msrc_id,
        "parser": PT_PARSER,
        "released": pt_day,
        "revised": revised if re.fullmatch(r"\d{4}-\d{2}-\d{2}", revised) else "",
        "cves": rows,
    }


def load_patch_tuesday():
    try:
        with open(PT_DATA, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def update_patch_tuesday(stored, fixtures, now):
    """Refresh the latest month and fill in any missing recent months. Failures keep stored data."""
    try:
        listing = json.loads(fetch(MSRC_UPDATES, fixtures, accept="application/json"))
    except Exception as exc:
        print("%-20s failed, kept previous (%s)" % ("MSRC CVRF", type(exc).__name__))
        return {k: v for k, v in stored.items() if pt_released(k, now)}
    releases = []
    for u in listing.get("value") or []:
        key = month_key(str(u.get("ID") or ""))
        released = parse_date(str(u.get("InitialReleaseDate") or ""))
        current = str(u.get("CurrentReleaseDate") or "")[:40]
        if key and released and pt_released(key, now):
            releases.append((released, key, u["ID"], current))
    releases.sort(reverse=True)
    out = {k: v for k, v in stored.items() if v.get("parser") in PT_KEEP_PARSERS and pt_released(k, now)}
    for released, key, msrc_id, current in releases[:PT_BACKFILL]:
        # Only download a month again when Microsoft has revised it since our copy.
        if key in out and out[key].get("listing_current") == current and out[key].get("parser") == PT_PARSER:
            continue
        try:
            doc = json.loads(fetch(MSRC_DOC.format(msrc_id), fixtures, accept="application/json",
                                   max_bytes=MSRC_MAX_BYTES))
            parsed = parse_cvrf(doc, msrc_id, key)
            parsed["listing_current"] = current
            if parsed["cves"]:
                out[key] = parsed
        except Exception as exc:
            print("%-20s %s failed, kept previous (%s)" % ("MSRC CVRF", msrc_id, type(exc).__name__))
    return out


def pt_counts(month):
    ms = [r for r in month["cves"] if not r["vendor"]]
    other = [r for r in month["cves"] if r["vendor"]]
    return {
        "microsoft": len(ms),
        "other": len(other),
        "other_vendors": sorted({r["vendor"] for r in other}),
        "exploited": sum(1 for r in ms if r["exploited"]),
        "disclosed": sum(1 for r in ms if r["disclosed"]),
        "critical": sum(1 for r in ms if r["severity"] == "Critical"),
    }


# ---------------------------------------------------------------- weekly archive

WEEK_END_RE = re.compile(r"to\s+([A-Z][a-z]{2})[a-z]*\.?\s+(\d{1,2}),\s+(\d{4})")
WEEKLY_TITLE_RE = re.compile(r'<h2 class="weekly-title">(.*?)</h2>', re.DOTALL)


def weekly_key(text):
    m = WEEKLY_TITLE_RE.search(text)
    if not m:
        return None
    d = WEEK_END_RE.search(clean_text(m.group(1)))
    if not d or d.group(1) not in MONTHS:
        return None
    try:
        return datetime(int(d.group(3)), MONTHS.index(d.group(1)) + 1, int(d.group(2))).strftime("%Y-%m-%d")
    except ValueError:
        return None


def check_partial(text, name):
    if UNSAFE_PARTIAL.search(text):
        raise ValueError("%s contains markup that is not allowed" % name)
    for href in re.findall(r'href="([^"]*)"', text):
        if not href.startswith(("https://", "/")):
            raise ValueError("%s has a link that is not https or site-relative: %s" % (name, href))


def archive_weekly(current):
    """Keep a frozen copy of each weekly write-up. Only the current week's copy is refreshed."""
    if current:
        key = weekly_key(current)
        if key:
            os.makedirs(WEEKLY_ARCHIVE_SRC, exist_ok=True)
            path = os.path.join(WEEKLY_ARCHIVE_SRC, key + ".html")
            old = None
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    old = fh.read()
            if old != current + "\n":
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(current + "\n")
        else:
            print("Weekly write-up has no 'to Mon D, YYYY' end date in its title, so it was not archived.")
    entries = []
    if os.path.isdir(WEEKLY_ARCHIVE_SRC):
        for name in sorted(os.listdir(WEEKLY_ARCHIVE_SRC), reverse=True):
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}\.html", name):
                continue
            with open(os.path.join(WEEKLY_ARCHIVE_SRC, name), encoding="utf-8") as fh:
                text = fh.read().strip()
            check_partial(text, "content/weekly/" + name)
            entries.append({"key": name[:-5], "html": text})
    return entries


# ---------------------------------------------------------------- rendering

e = lambda s: html.escape(s or "", quote=True)


def fmt_dt(iso):
    dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(ET_ZONE)
    return dt.strftime("%b %-d, %-I:%M %p")


def fmt_day(day):
    return datetime.strptime(day, "%Y-%m-%d").strftime("%b %-d")


def fmt_epss(score):
    pct = score * 100
    if pct >= 10:
        return "%.0f%%" % pct
    if pct >= 1:
        return "%.1f%%" % pct
    if pct >= 0.01:
        return "%.2f%%" % pct
    return "<0.01%"


def cve_link(cve, epss=None):
    """A CVE ID linked to CVE Sentinel, with the EPSS score inside the same link when known."""
    score = (epss or {}).get(cve)
    if not score:
        return '<a class="cve" href="%s">%s</a>' % (e(SENTINEL.format(cve)), e(cve))
    label = fmt_epss(score["epss"])
    hint = "EPSS %s: FIRST's estimate of the chance of exploitation in the next 30 days, as of %s. Opens on CVE Sentinel." % (
        label, fmt_long_day(score["date"]))
    return '<a class="cve" href="%s" title="%s">%s <span class="epss">EPSS %s</span></a>' % (
        e(SENTINEL.format(cve)), e(hint), e(cve), e(label))


def cve_links(cves, epss=None):
    if not cves:
        return ""
    return '<div class="cves">%s</div>' % "".join(cve_link(c, epss) for c in cves)


LABEL = {"news": "News", "advisory": "Advisory"}


def render_item(item):
    return (
        '<article class="item">'
        '<div class="meta"><span class="tag tag-%s">%s</span>'
        '<span class="src">%s</span>'
        '<time datetime="%s">%s ET</time></div>'
        '<h3><a href="%s">%s</a></h3>%s%s</article>'
    ) % (
        e(item["kind"]), e(LABEL.get(item["kind"], "News")), e(item["source"]),
        e(item["published"]), e(fmt_dt(item["published"])),
        e(item["url"]), e(item["title"]),
        theme_tags(item.get("themes")) if item["kind"] == "news" else "", cve_links(item["cves"]),
    )


def kev_label(entry):
    vendor, product = entry["vendor"], entry["product"]
    if product.lower().startswith(vendor.lower()):
        return product
    return ("%s %s" % (vendor, product)).strip()


def render_kev(entry, epss=None):
    flag = '<span class="flag">Known ransomware use</span>' if entry["ransomware"] else ""
    due = " &middot; Federal due date %s" % e(fmt_day(entry["due_date"])) if entry["due_date"] else ""
    return (
        '<li class="kev">'
        '<div class="kev-top">%s%s</div>'
        '<p class="kev-name"><strong>%s</strong></p>'
        '<p class="kev-desc">%s</p>'
        '<p class="kev-meta">Added %s%s</p></li>'
    ) % (
        cve_link(entry["cve"], epss), flag,
        e(kev_label(entry)), e(entry["name"]),
        e(fmt_day(entry["date_added"])), due,
    )


def fmt_long_day(day):
    return datetime.strptime(day, "%Y-%m-%d").strftime("%b %-d, %Y")


SEVERITY_TAG_RE = re.compile(r"\s*\(Severity:\s*[A-Za-z]+\)\s*$")


def fact(text, hot=False):
    return '<span class="fact%s">%s</span>' % (" fact-hot" if hot else "", e(text))


def render_last24_kev(entry, epss=None):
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
        "".join(facts), cve_links([entry["cve"]], epss),
    )


def render_last24_advisory(item, epss=None):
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
        cve_links(item["cves"], epss),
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
        epss = doc.get("epss") or {}
        kev_html = "".join(render_last24_kev(k, epss) for k in box["kev"]) or (
            '<li class="empty">No additions to the CISA KEV catalog in this window.</li>')
        adv_html = "".join(render_last24_advisory(i, epss) for i in box["advisories"]) or (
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
    check_partial(text, "content/weekly.html")
    return text


def render_trending(doc):
    rows = doc.get("trending") or []
    epss = doc.get("epss") or {}
    if rows:
        items = []
        for r in rows:
            kev = '<span class="flag">In CISA KEV</span>' if r["kev"] else ""
            latest = r["latest"]
            items.append(
                '<li class="trend"><div class="trend-top">%s<span class="trend-count">%d sources</span>%s</div>'
                '<p class="trend-latest">Latest: <a href="%s">%s</a> <span class="src">%s</span></p></li>' % (
                    cve_link(r["cve"], epss), r["count"], kev,
                    e(latest["url"]), e(latest["title"]), e(latest["source"])))
        inner = '<ol class="trend-list">%s</ol>' % "".join(items)
    else:
        inner = '<p class="empty">No CVE was named by more than one news source in the last 7 days.</p>'
    return """
      <section class="trending" aria-labelledby="trending">
        <h2 id="trending" class="section-title">Trending CVEs</h2>
        <p class="note">CVE IDs named by the most news sources in the last 7 days, counted from headlines and summaries.</p>
        %s
      </section>""" % inner


def render_pt_teaser(pt):
    if not pt:
        return ""
    key = max(pt)
    c = pt_counts(pt[key])
    return """
      <section class="pt-teaser" aria-labelledby="pt-latest">
        <h2 id="pt-latest" class="section-title">Patch Tuesday</h2>
        <p><a href="/patch-tuesday/%s.html">%s</a>: Microsoft fixed %s CVEs. %d exploited, %d publicly disclosed, %d rated Critical.</p>
      </section>""" % (e(key), e(month_name(key)), "{:,}".format(c["microsoft"]), c["exploited"], c["disclosed"], c["critical"])


def render_index(doc, now):
    local_now = now.astimezone(ET_ZONE)
    all_news = [i for i in doc["items"] if i["kind"] == "news"]
    all_adv = [i for i in doc["items"] if i["kind"] == "advisory"]

    week_cut = (now - timedelta(days=KEV_DAYS)).date().isoformat()
    kev_week = [k for k in doc["kev"] if k["date_added"] >= week_cut]
    if kev_week:
        kev_title = "Known exploited this week"
        kev_note = "%d added to the CISA catalog in the last 7 days." % len(kev_week)
        ransom = sum(1 for k in kev_week if k["ransomware"])
        if ransom:
            kev_note += " %d with known ransomware use." % ransom
        kev_list = kev_week
    else:
        kev_title = "Known exploited, latest"
        kev_note = "No additions to the CISA catalog in the last 7 days. Most recent entries:"
        kev_list = doc["kev"][:8]

    weekly = doc.get("_weekly") or ""
    n_news, n_adv = balance_columns(est_weekly(weekly), est_side_fixed(doc, kev_list), all_news, all_adv)
    news, advisories = all_news[:n_news], all_adv[:n_adv]
    themed = doc.get("themed") or []
    counts = theme_counts(themed)

    news_html = "".join(render_item(i) for i in news) or '<p class="empty">No headlines right now.</p>'
    adv_html = "".join(render_item(i) for i in advisories) or '<p class="empty">No advisories in the last 30 days.</p>'
    epss = doc.get("epss") or {}
    kev_html = "".join(render_kev(k, epss) for k in kev_list) or '<li class="empty">Catalog unavailable right now.</li>'

    updated = datetime.strptime(doc["updated"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(ET_ZONE)
    weekly_html = ('\n      <article class="weekly" aria-labelledby="weekly-title">%s\n<p class="weekly-archive"><a href="/weekly/">All weekly write-ups</a></p></article>' % weekly.replace(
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
        %(chips)s
        %(news)s
        <p class="more"><a href="/theme/">More headlines by theme</a></p>
      </section>
    </div>
    <div class="col-side">%(last24)s%(trending)s
      <section class="kev-block" aria-labelledby="kev">
        <h2 id="kev" class="section-title">%(kev_title)s</h2>
        <p class="note">%(kev_note)s Source: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV catalog</a>. EPSS scores from <a href="https://www.first.org/epss/">FIRST</a>.</p>
        <ul class="kev-list">%(kev)s</ul>
      </section>%(pt)s
      <section class="advisories" aria-labelledby="adv">
        <h2 id="adv" class="section-title">Vendor and government advisories</h2>
        %(adv)s
      </section>
    </div>
  </div>%(browse)s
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
        "trending": render_trending(doc),
        "pt": render_pt_teaser(doc.get("_pt") or {}),
        "chips": render_theme_chips(counts),
        "browse": render_theme_browse(themed, counts),
    }
    return page(
        title="TheKader | Cybersecurity news, advisories and exploited vulnerabilities",
        description="Security headlines, vendor advisories and newly exploited vulnerabilities, updated through the day.",
        active="news",
        body=body,
        year=local_now.year,
    )


NAV = [("news", "/", "News"), ("weekly", "/weekly/", "Weekly"),
       ("patch", "/patch-tuesday/", "Patch Tuesday"), ("posts", "/posts/welcome.html", "Posts"),
       ("about", "/about.html", "About")]


def render_weekly_page(entry, year):
    text = WEEKLY_TITLE_RE.sub(lambda m: '<h1 class="weekly-title">%s</h1>' % m.group(1), entry["html"], count=1)
    title_m = WEEKLY_TITLE_RE.search(entry["html"])
    heading = clean_text(title_m.group(1), 120) if title_m else entry["key"]
    body = """
<main class="wrap prose">
  <article class="weekly weekly-page">%s</article>
  <p class="note"><a href="/weekly/">All weekly write-ups</a></p>
</main>
""" % text
    return page(title="%s | TheKader" % heading,
                description="The week in security: %s." % heading,
                active="weekly", body=body, year=year)


def render_weekly_index(entries, year):
    rows = []
    for entry in entries:
        t = WEEKLY_TITLE_RE.search(entry["html"])
        lede = re.search(r'<p class="weekly-lede">(.*?)</p>', entry["html"], re.DOTALL)
        rows.append('<li><a href="/weekly/%s.html">%s</a>%s</li>' % (
            e(entry["key"]), e(clean_text(t.group(1), 120) if t else entry["key"]),
            '<p class="note">%s</p>' % e(clean_text(lede.group(1), 300)) if lede else ""))
    body = """
<main class="wrap prose">
  <h1>The week in security</h1>
  <p class="lede">Every weekly write-up, newest first, as it appeared on the front page.</p>
  <ul class="archive-list">%s</ul>
</main>
""" % ("".join(rows) or '<li class="empty">No write-ups yet.</li>')
    return page(title="Weekly write-ups | TheKader",
                description="Every weekly security write-up on TheKader, newest first.",
                active="weekly", body=body, year=year)


def primary_impact(r):
    """Microsoft can state a different impact per product. Prefer the one the title names."""
    for imp in r["impact"]:
        if imp.lower() in r["title"].lower():
            return imp
    return r["impact"][0] if r["impact"] else ""


def pt_row(r):
    facts = []
    if r["exploited"]:
        facts.append(fact("Exploited", hot=True))
    if r["disclosed"]:
        facts.append(fact("Publicly disclosed", hot=True))
    if r["severity"]:
        facts.append(fact(r["severity"], hot=r["severity"] == "Critical"))
    if primary_impact(r):
        facts.append(fact(primary_impact(r)))
    if r["vendor"]:
        facts.append(fact("Issued by %s" % r["vendor"]))
    return '<li class="pt-row">%s <span class="pt-title">%s</span><p class="facts">%s</p></li>' % (
        cve_link(r["cve"]), e(r["title"]), "".join(facts))


def pt_section(title, rows, empty):
    if not rows:
        return '\n  <h2>%s</h2>\n  <p class="note">%s</p>' % (e(title), e(empty))
    return '\n  <h2>%s (%d)</h2>\n  <ul class="pt-list">%s</ul>' % (e(title), len(rows), "".join(pt_row(r) for r in rows))


def render_pt_page(key, month, year):
    c = pt_counts(month)
    ms = [r for r in month["cves"] if not r["vendor"]]
    other = [r for r in month["cves"] if r["vendor"]]
    exploited = [r for r in ms if r["exploited"]]
    disclosed = [r for r in ms if r["disclosed"]]
    critical = [r for r in ms if r["severity"] == "Critical"]
    impacts = {}
    for r in ms:
        name = primary_impact(r) or "Not stated"
        impacts[name] = impacts.get(name, 0) + 1
    impact_rows = "".join('<li><span>%s</span><strong>%d</strong></li>' % (e(k), v)
                          for k, v in sorted(impacts.items(), key=lambda kv: (-kv[1], kv[0])))
    released = fmt_long_day(month["released"]) if month.get("released") else "date not stated"
    if other and len(other) <= 40:
        other_html = """
  <h2>Also listed: %d CVEs from other CNAs</h2>
  <p class="note">Microsoft lists these because they affect its products. They are not counted above.</p>
  <ul class="pt-list">%s</ul>""" % (len(other), "".join(pt_row(r) for r in sorted(other, key=lambda r: r["cve"])))
    elif other:
        other_html = """
  <h2>Also listed: %d CVEs from other CNAs</h2>
  <p class="note">Assigned by %s. Microsoft lists these because they affect its products. They are not counted above.</p>""" % (
            len(other), e(", ".join(c["other_vendors"])))
    else:
        other_html = ""
    body = """
<main class="wrap prose pt-page">
  <h1>Patch Tuesday, %(name)s</h1>
  <p class="lede">Microsoft released this update on %(released)s. The counts cover CVEs Microsoft assigned and first published that day. Labels are as Microsoft states them in its update data.</p>
  <div class="pt-stats">
    <div><strong>%(ms_n)s</strong><span>CVEs fixed</span></div>
    <div><strong>%(exploited)d</strong><span>Exploited</span></div>
    <div><strong>%(disclosed)d</strong><span>Publicly disclosed</span></div>
    <div><strong>%(critical)d</strong><span>Rated Critical</span></div>
  </div>%(exploited_list)s%(disclosed_list)s%(critical_list)s
  <h2>All %(ms_n)s by impact</h2>
  <ul class="pt-impact">%(impacts)s</ul>
  <p class="note">The full list, with affected products and KB numbers, is in Microsoft's <a href="%(notes)s">release notes</a>. Each CVE ID above opens on CVE Sentinel.</p>%(other)s
  <p class="note"><a href="/patch-tuesday/">All Patch Tuesday months</a></p>
</main>
""" % {"name": e(month_name(key)), "released": e(released),
       "notes": e(MSRC_NOTES.format(month["id"])), "ms_n": "{:,}".format(c["microsoft"]), "exploited": c["exploited"],
       "disclosed": c["disclosed"], "critical": c["critical"],
       "exploited_list": pt_section("Exploited", exploited, "Microsoft lists none as exploited."),
       "disclosed_list": pt_section("Publicly disclosed", disclosed, "Microsoft lists none as publicly disclosed."),
       "critical_list": pt_section("Rated Critical", critical, "Microsoft rates none as Critical."),
       "impacts": impact_rows, "other": other_html}
    return page(title="Patch Tuesday %s | TheKader" % month_name(key),
                description="Microsoft's %s security update: %s CVEs, %d exploited, %d publicly disclosed, %d Critical." % (
                    month_name(key), "{:,}".format(c["microsoft"]), c["exploited"], c["disclosed"], c["critical"]),
                active="patch", body=body, year=year)


def render_pt_index(pt, year):
    rows = []
    for key in sorted(pt, reverse=True):
        c = pt_counts(pt[key])
        rows.append('<li><a href="/patch-tuesday/%s.html">%s</a><p class="note">%s CVEs fixed, %d exploited, %d publicly disclosed, %d rated Critical.</p></li>' % (
            e(key), e(month_name(key)), "{:,}".format(c["microsoft"]), c["exploited"], c["disclosed"], c["critical"]))
    body = """
<main class="wrap prose">
  <h1>Patch Tuesday</h1>
  <p class="lede">Microsoft's monthly security updates, built from Microsoft's own update data. Counts are as Microsoft states them.</p>
  <ul class="archive-list">%s</ul>
</main>
""" % ("".join(rows) or '<li class="empty">Microsoft data unavailable right now.</li>')
    return page(title="Patch Tuesday | TheKader",
                description="Microsoft's monthly security updates: CVEs fixed, exploited, publicly disclosed and Critical.",
                active="patch", body=body, year=year)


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
<link rel="stylesheet" href="/style.css?v=%(css)s">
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
""" % {"title": e(title), "description": e(description), "nav": nav, "body": body, "year": year,
       "css": CSS_VERSION}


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
    themes_hash = load_themes()
    retag = previous.get("themes_hash") != themes_hash

    items, status, ok, all_news, all_adv = [], [], 0, [], []
    for source in config["feeds"]:
        try:
            got = build_items(source, fetch(source["url"], fixtures), now)
            if source["kind"] == "news":
                all_news.extend(got)
            else:
                all_adv.extend(got)
            got = got[: PER_SOURCE[source["kind"]]]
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
        kev, kev_ids, kev_recent = build_kev(fetch(config["kev"]["url"], fixtures), now)
        ok += 1
        print("%-20s ok (%d recent)" % ("CISA KEV", len(kev)))
    except Exception as exc:
        kev = previous.get("kev", [])
        kev_recent = previous.get("kev_recent") or kev
        kev_ids = [k["cve"] for k in kev_recent]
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

    # Tag news by theme. Kept items from a failed feed have no summary, so they keep their old tags
    # unless the word lists changed.
    for item in unique + all_news:
        if item["kind"] != "news":
            continue
        if "_summary" in item or retag or "themes" not in item:
            item["themes"] = tag_item(item["title"], item.get("_summary", ""))
    for item in unique + all_news:
        item.pop("_summary", None)
    themed = merge_themed(previous.get("themed") or [],
                          [{"url": i["url"], "title": i["title"], "source": i["source"],
                            "published": i["published"], "themes": i["themes"]} for i in all_news + unique
                           if i["kind"] == "news"], now, retag)
    tagged_now = sum(1 for i in unique if i["kind"] == "news" and i["themes"])
    print("Themes: %d of %d headlines tagged, %d stories in the %d-day store." % (
        tagged_now, sum(1 for i in unique if i["kind"] == "news"), len(themed), THEME_DAYS))

    # Include this script in the hash so a layout change also rebuilds the page.
    with open(os.path.abspath(__file__), "rb") as fh:
        script_hash = hashlib.sha256(fh.read()).hexdigest()
    last24 = build_last24(unique, kev, kev_ids, now)
    picked = [[k["cve"] for k in last24["kev"]], [i["url"] for i in last24["advisories"]], last24["more"]]
    # An empty box says "as of <time>", so refresh it on every run while it is empty.
    stamp = now.isoformat() if not (last24["kev"] or last24["advisories"]) else ""
    mentions = merge_mentions(previous.get("mentions") or [], news_mentions(all_news), now)
    trending = build_trending(mentions, kev_ids, now)
    adv_store = merge_adv_store(previous.get("adv_store") or previous.get("items") or [],
                                all_adv + [i for i in unique if i["kind"] == "advisory"], now)

    # Weekly box: hand-written until WEEKLY_AUTO_START, then generated from data each Sunday (ET).
    # A generated week is rebuilt on its Sunday and frozen after that.
    sunday = week_sunday(now)
    auto = sunday.isoformat() >= WEEKLY_AUTO_START
    sample = not auto and os.environ.get("THEKADER_WEEKLY_SAMPLE") == "1"
    week, weekly_text = None, ""
    if auto:
        key = (sunday + timedelta(days=7)).isoformat()
        frozen = os.path.join(WEEKLY_ARCHIVE_SRC, key + ".html")
        if now.astimezone(ET_ZONE).date() != sunday and os.path.exists(frozen):
            with open(frozen, encoding="utf-8") as fh:
                text = fh.read().strip()
            if text.startswith(AUTO_MARK):
                weekly_text = text
        if not weekly_text:
            week = build_week(sunday, kev_recent, kev_ids, adv_store, mentions)
    elif sample:
        week = build_week(sunday, kev_recent, kev_ids, adv_store, mentions)

    wanted = [k["cve"] for k in kev] + [r["cve"] for r in trending]
    for i in last24["advisories"]:
        wanted.extend(i["cves"])
    if week:
        wanted += [k["cve"] for k in week["kev"]] + [r["cve"] for r in week["trending"]]
        for i in week["advisories"]:
            wanted.extend(i["cves"])
    epss = fetch_epss(wanted, previous.get("epss") or {}, fixtures)

    sample_text = ""
    if auto and week:
        weekly_text = render_week_box(week, epss)
        check_partial(weekly_text, "generated weekly box")
    elif sample:
        sample_text = render_week_box(week, epss, sample=True)
        check_partial(sample_text, "sample weekly box")
    if not auto:
        weekly_text = load_weekly()
    weekly_entries = archive_weekly(weekly_text)
    front_weekly = sample_text or weekly_text

    pt = update_patch_tuesday(load_patch_tuesday(), fixtures, now)

    content_hash = hashlib.sha256(
        json.dumps([unique, kev, picked, stamp, script_hash, weekly_entries, trending, epss, pt,
                    themed, themes_hash, CSS_VERSION, front_weekly],
                   sort_keys=True).encode()).hexdigest()
    outputs = [INDEX, os.path.join(WEEKLY_DIR, "index.html"), os.path.join(PT_DIR, "index.html"),
               os.path.join(THEME_DIR, "index.html")]
    if content_hash == previous.get("hash") and not force and all(os.path.exists(o) for o in outputs):
        print("No new headlines. Nothing written.")
        return 0

    doc = {
        "updated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hash": content_hash,
        "sources": status,
        "items": unique,
        "kev": kev,
        "kev_recent": kev_recent,
        "adv_store": adv_store,
        "last24": last24,
        "trending": trending,
        "epss": epss,
        "mentions": mentions,
        "themed": themed,
        "themes_hash": themes_hash,
    }
    year = now.astimezone(ET_ZONE).year
    os.makedirs(os.path.dirname(DATA), exist_ok=True)
    with open(DATA, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    if pt:
        with open(PT_DATA, "w", encoding="utf-8") as fh:
            json.dump(pt, fh, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            fh.write("\n")
    write_page(INDEX, render_index(dict(doc, _pt=pt, _weekly=re.sub(r"<!--.*?-->", "", front_weekly, flags=re.DOTALL).strip()), now))
    sample_page = os.path.join(WEEKLY_DIR, "sample.html")
    if sample_text:
        write_page(sample_page, render_weekly_page({"key": "sample", "html": sample_text}, year))
    elif os.path.exists(sample_page):
        os.remove(sample_page)
    for entry in weekly_entries:
        write_page(os.path.join(WEEKLY_DIR, entry["key"] + ".html"), render_weekly_page(entry, year))
    write_page(os.path.join(WEEKLY_DIR, "index.html"), render_weekly_index(weekly_entries, year))
    for key, month in pt.items():
        write_page(os.path.join(PT_DIR, key + ".html"), render_pt_page(key, month, year))
    if os.path.isdir(PT_DIR):  # drop pages for months no longer in the data
        for name in os.listdir(PT_DIR):
            if re.fullmatch(r"\d{4}-\d{2}\.html", name) and name[:-5] not in pt:
                os.remove(os.path.join(PT_DIR, name))
    write_page(os.path.join(PT_DIR, "index.html"), render_pt_index(pt, year))
    counts = theme_counts(themed)
    for t in THEMES:
        write_page(os.path.join(THEME_DIR, t["slug"], "index.html"), render_theme_page(t, themed, counts, year))
    write_page(os.path.join(THEME_DIR, "index.html"), render_theme_index(themed, counts, year))
    if os.path.isdir(THEME_DIR):  # drop pages for themes taken out of themes.json
        for name in os.listdir(THEME_DIR):
            old = os.path.join(THEME_DIR, name)
            if THEME_SLUG_RE.fullmatch(name) and name not in THEME_BY_SLUG and os.path.isdir(old):
                stale = os.path.join(old, "index.html")
                if os.path.isfile(stale):
                    os.remove(stale)
                if not os.listdir(old):
                    os.rmdir(old)
    print("Wrote %d headlines, %d KEV entries, %d trending CVEs, %d EPSS scores, %d Patch Tuesday months, %d weekly pages." % (
        len(unique), len(kev), len(trending), len(epss), len(pt), len(weekly_entries)))
    return 0


def write_page(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
