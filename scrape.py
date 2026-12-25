"""Build daily-brief: a static page from CISA KEV, FIRST EPSS and RSS feeds.

Everything fetched is untrusted: it is size- and time-limited when read,
validated when parsed, and escaped when rendered.
"""

import base64
import hashlib
import html
import json
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit

from defusedxml.ElementTree import fromstring

ROOT = Path(__file__).parent
MYT = timezone(timedelta(hours=8), "MYT")  # Malaysia has no daylight saving

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
FEEDS = {
    "Security": [
        ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
        ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
        ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ],
    "Tech": [
        ("Ars Technica", "https://feeds.arstechnica.com/arstechnica/index"),
        ("The Verge", "https://www.theverge.com/rss/index.xml"),
    ],
    "Hardware": [("Tom's Hardware", "https://www.tomshardware.com/feeds.xml")],
    "Malaysia": [
        ("Malay Mail", "https://www.malaymail.com/feed/rss/malaysia"),
        ("Free Malaysia Today", "https://www.freemalaysiatoday.com/feed"),
    ],
}

TIMEOUT = 20  # seconds per socket operation
DEADLINE = 60  # seconds for a whole response
MAX_FEED = 5_000_000  # bytes
MAX_KEV = 20_000_000
MAX_EPSS = 1_000_000
EPSS_BATCH = 100
WATCHLIST_DAYS = 30
NEW_DAYS = 7
NEWS_DAYS = 7
MAX_HEADLINES = 5
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def fetch(url, max_bytes):
    """GET url and return its body, or raise. Refuses oversized or slow replies."""
    request = urllib.request.Request(url, headers={"User-Agent": "daily-brief/1.0"})
    start = time.monotonic()
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        if urlsplit(response.geturl()).scheme != "https":
            raise ValueError("redirected away from https")
        body = bytearray()
        while chunk := response.read1(65536):
            body += chunk
            if len(body) > max_bytes:
                raise ValueError("response too large")
            if time.monotonic() - start > DEADLINE:
                raise TimeoutError("response too slow")
    return bytes(body)


def safe_link(url):
    """Return url if it is a plain http(s) link, else None."""
    url = (url or "").strip()
    if any(ord(c) <= 32 for c in url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    return url if parts.scheme in ("http", "https") and parts.netloc else None


# --- Parsing ---------------------------------------------------------------

def local_name(element):
    return element.tag.rsplit("}", 1)[-1]


def parse_date(text):
    text = (text or "").strip()
    for parse in (parsedate_to_datetime, datetime.fromisoformat):
        try:
            when = parse(text)
            return when if when.tzinfo else when.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError, OverflowError):
            pass
    return None


def parse_feed(body):
    """Parse RSS or Atom into [(title, link, date or None)]."""
    root = fromstring(body, forbid_dtd=True)
    if local_name(root) not in ("rss", "feed", "RDF"):
        raise ValueError("not an RSS or Atom feed")
    items = []
    for element in root.iter():
        if local_name(element) not in ("item", "entry"):
            continue
        title, link, dates = "", None, {}
        for child in element:
            name = local_name(child)
            if name == "title":
                title = "".join(child.itertext())
            elif name == "link" and child.get("rel", "alternate") == "alternate":
                link = link or safe_link(child.get("href") or child.text)
            elif name in ("pubDate", "published", "updated", "date"):
                dates[name] = parse_date(child.text)
        # Titles are often entity-encoded twice; render() escapes them again.
        title = " ".join(html.unescape(title).split())[:300]
        when = dates.get("pubDate") or dates.get("published") or dates.get("date") or dates.get("updated")
        if title and link:
            items.append((title, link, when))
    return items


def parse_kev(body):
    entries = []
    for raw in json.loads(body)["vulnerabilities"]:
        cve = str(raw.get("cveID", ""))
        if not CVE_RE.fullmatch(cve):
            continue
        entries.append({
            "cve": cve,
            "vendor": str(raw.get("vendorProject", "")),
            "product": str(raw.get("product", "")),
            "name": str(raw.get("vulnerabilityName", "")),
            "added": datetime.strptime(raw["dateAdded"], "%Y-%m-%d").date(),
        })
    if not entries:
        raise ValueError("KEV feed has no entries")
    return entries


def fetch_epss(cves, get):
    """Return ({cve: score}, ok). A failed batch leaves its CVEs unscored."""
    scores, ok = {}, True
    for i in range(0, len(cves), EPSS_BATCH):
        try:
            body = get(EPSS_URL + ",".join(cves[i:i + EPSS_BATCH]), MAX_EPSS)
            for row in json.loads(body)["data"]:
                score = float(row["epss"])
                if 0 <= score <= 1:
                    scores[row["cve"]] = score
        except Exception as error:
            print(f"EPSS failed: {error!r}", file=sys.stderr)
            ok = False
    return scores, ok


# --- Matching and sorting --------------------------------------------------

def load_watchlist(path=ROOT / "watchlist.json"):
    """Return [(name, pattern)] matching the name or any alias as a whole word."""
    watchlist = []
    for item in json.loads(Path(path).read_text(encoding="utf-8")):
        terms = [item["name"], *item.get("aliases", [])]
        if not all(isinstance(t, str) and t.strip() for t in terms):
            raise ValueError(f"empty watchlist term in {item['name']!r}")
        joined = "|".join(re.escape(t) for t in terms)
        watchlist.append((item["name"], re.compile(rf"(?<!\w)(?:{joined})(?!\w)", re.IGNORECASE)))
    return watchlist


def matches(entry, watchlist):
    """Names of the watchlist items that this KEV entry mentions."""
    fields = (entry["vendor"], entry["product"], entry["name"])
    return [name for name, pattern in watchlist if any(pattern.search(f) for f in fields)]


def recent(entries, today, days):
    cutoff = today - timedelta(days=days)
    return [e for e in entries if e["added"] >= cutoff]


def by_epss(entries, scores):
    """Highest score first; entries without a score last."""
    newest = sorted(entries, key=lambda e: (e["added"], e["cve"]), reverse=True)
    return sorted(newest, key=lambda e: -scores.get(e["cve"], -1.0))


# --- Rendering -------------------------------------------------------------

STYLE = """
:root{color-scheme:light;--ink:#222;--blue:#1b12d6;--edge:#9a9aa2}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);font:15px/1.5 ui-monospace,"Cascadia Mono",Consolas,"Courier New",monospace;background:#63b9ad}
.scene{position:fixed;inset:0;z-index:-1;overflow:hidden;background:linear-gradient(#3f8fd0,#8fd8c8 55%,#63b9ad)}
.scene::after{content:"";position:absolute;left:-100%;right:-100%;bottom:0;height:110%;transform:perspective(500px) rotateX(62deg);transform-origin:bottom;background:repeating-conic-gradient(#e9559b 0 25%,#5fd6d0 0 50%) 50% 100%/160px 160px}
.page{max-width:52rem;margin:0 auto;padding:.8rem}
.box{background:#fff;border:2px solid var(--edge);box-shadow:4px 4px 0 #0005;margin-bottom:1rem;padding:.8rem 1rem}
nav{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;}
nav.box{background:#ececee}
nav span{letter-spacing:.3em;margin-right:auto}
nav a{border:1px solid var(--edge);background:#fff;padding:0 .6rem;font-size:.8rem;text-decoration:none;text-transform:uppercase;box-shadow:2px 2px 0 #0003}
header.box{background:radial-gradient(#8a8a92 28%,transparent 32%) 0 0/6px 6px,#e6e6ea;padding:2rem 1rem}
h1{margin:0 0 1rem}
h1 svg{display:block;width:100%;max-width:34rem;height:auto;fill:var(--blue);filter:drop-shadow(3px 3px 0 #fff)}
header p{display:inline-block;margin:0;padding:.1rem .6rem;background:#fff;border:1px solid var(--edge)}
h2{margin:0 0 .8rem;font-size:1.15rem;letter-spacing:.22em;text-transform:uppercase;border-bottom:3px dotted var(--edge)}
ul{list-style:none;margin:0;padding:0}
li{border:1px solid var(--edge);background:#f7f7fb;margin-bottom:.5rem;padding:.45rem .7rem;overflow-wrap:anywhere}
li:hover{background:#eef0ff;box-shadow:3px 3px 0 var(--blue)}
a{color:var(--blue)}
a:focus-visible{outline:3px solid #e9559b}
small{display:block;color:#555}
.down{border:2px dashed #b45300;background:#fff3df;padding:.4rem .7rem}
"""
STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
CSP = f"default-src 'none'; style-src 'sha256-{STYLE_HASH}'; base-uri 'none'; form-action 'none'"
NONE = "<p>None in this period.</p>"
CAVEAT = "<p><small>Name match only. Check your version.</small></p>\n"


def unavailable(what):
    return f'<p class="down">Source unavailable: {html.escape(what)}.</p>'


def link(url, text):
    return f'<a href="{html.escape(url)}" rel="noopener noreferrer">{html.escape(text)}</a>'


def as_list(rows):
    return "<ul>\n" + "".join(f"<li>{row}</li>\n" for row in rows) + "</ul>" if rows else NONE


def cve_row(entry, scores, tags=()):
    score = scores.get(entry["cve"])
    details = [f"EPSS {score:.1%}" if score is not None else "EPSS: no score",
               f"added {entry['added']:%d %b %Y}"]
    if tags:
        details.append("matches " + ", ".join(tags))
    return (link("https://nvd.nist.gov/vuln/detail/" + entry["cve"], entry["cve"])
            + " " + html.escape(entry["name"])
            + f"<small>{html.escape(' · '.join(details))}</small>")


# 5x7 pixel letters for the masthead: each row is five bits, left to right.
GLYPHS = {
    "D": (30, 17, 17, 17, 17, 17, 30), "A": (14, 17, 17, 31, 17, 17, 17),
    "I": (31, 4, 4, 4, 4, 4, 31), "L": (16, 16, 16, 16, 16, 16, 31),
    "Y": (17, 17, 10, 4, 4, 4, 4), "-": (0, 0, 0, 31, 0, 0, 0),
    "B": (30, 17, 17, 30, 17, 17, 30), "R": (30, 17, 17, 30, 20, 18, 17),
    "E": (31, 16, 16, 30, 16, 16, 31), "F": (31, 16, 16, 30, 16, 16, 16),
}


def pixel_text(word):
    """Draw word as inline SVG, so the page needs no font or image files."""
    path = "".join(f"M{i * 6 + x} {y}h1v1h-1z"
                   for i, letter in enumerate(word)
                   for y, row in enumerate(GLYPHS[letter])
                   for x in range(5) if row & (16 >> x))
    return (f'<svg viewBox="0 0 {len(word) * 6 - 1} 7" role="img" aria-label="{word.lower()}" '
            f'shape-rendering="crispEdges"><path d="{path}"/></svg>')


def render(now, kev, scores, epss_ok, news, watchlist):
    """kev is a list of entries or None; news maps section -> [(source, items or None)]."""
    today = now.astimezone(MYT).date()
    sections = []

    if kev is None:
        watched = newest = unavailable("CISA KEV")
    else:
        note = "" if epss_ok else unavailable("FIRST EPSS, some scores are missing")
        hits = [e for e in recent(kev, today, WATCHLIST_DAYS) if matches(e, watchlist)]
        watched = note + as_list([cve_row(e, scores, matches(e, watchlist)) for e in by_epss(hits, scores)])
        newest = note + as_list([cve_row(e, scores) for e in by_epss(recent(kev, today, NEW_DAYS), scores)])
    sections.append((f"Watchlist (last {WATCHLIST_DAYS} days)", CAVEAT + watched))
    sections.append((f"Newly exploited CVEs (last {NEW_DAYS} days)", newest))

    cutoff = now - timedelta(days=NEWS_DAYS)
    oldest = datetime.min.replace(tzinfo=timezone.utc)
    for section, feeds in news.items():
        down = "".join(unavailable(source) for source, items in feeds if items is None)
        rows, seen = [], set()
        found = [(source, *item) for source, items in feeds if items is not None for item in items]
        found.sort(key=lambda f: f[3] or oldest, reverse=True)
        for source, title, url, when in found:
            if url in seen or (when and when < cutoff):
                continue
            seen.add(url)
            rows.append(link(url, title) + f"<small>{html.escape(source)}</small>")
            if len(rows) == MAX_HEADLINES:
                break
        # With every feed down there is nothing to say "none" about.
        all_down = all(items is None for _, items in feeds)
        sections.append((section, down + ("" if all_down else as_list(rows))))

    ids = [title.split()[0].lower() for title, _ in sections]
    nav = "".join(f'<a href="#{i}">{"New CVEs" if i == "newly" else i.title()}</a>' for i in ids)
    body = "".join(f'<section class="box" id="{i}">\n<h2>{html.escape(t)}</h2>\n{c}\n</section>\n'
                   for i, (t, c) in zip(ids, sections))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>daily-brief</title>
<style>{STYLE}</style>
</head>
<body>
<div class="scene" aria-hidden="true"></div>
<div class="page">
<nav class="box"><span>DAILY-BRIEF</span>{nav}</nav>
<header class="box">
<h1>{pixel_text("DAILY-BRIEF")}</h1>
<p>Last updated {now.astimezone(MYT):%d %b %Y, %H:%M} (Asia/Kuala_Lumpur)</p>
</header>
{body}</div>
</body>
</html>
"""


# --- Build -----------------------------------------------------------------

def attempt(label, url, max_bytes, parse, get):
    """Fetch and parse one source; None if anything about it fails."""
    try:
        return parse(get(url, max_bytes))
    except Exception as error:  # one bad source must never break the build
        print(f"{label} failed: {error!r}", file=sys.stderr)
        return None


def build(watchlist, get=fetch, now=None):
    """Return the page HTML, or None if every source failed."""
    now = now or datetime.now(timezone.utc)
    with ThreadPoolExecutor(8) as pool:
        kev_job = pool.submit(attempt, "CISA KEV", KEV_URL, MAX_KEV, parse_kev, get)
        jobs = {section: [(source, pool.submit(attempt, source, url, MAX_FEED, parse_feed, get))
                          for source, url in feeds]
                for section, feeds in FEEDS.items()}
        kev = kev_job.result()
        news = {section: [(source, job.result()) for source, job in feeds]
                for section, feeds in jobs.items()}

    # EPSS only scores KEV entries, so it does not count as a source of its own.
    if kev is None and all(items is None for feeds in news.values() for _, items in feeds):
        return None

    scores, epss_ok = {}, True
    if kev is not None:
        wanted = recent(kev, now.astimezone(MYT).date(), max(WATCHLIST_DAYS, NEW_DAYS))
        scores, epss_ok = fetch_epss([e["cve"] for e in wanted], get)
    return render(now, kev, scores, epss_ok, news, watchlist)


def main(out=ROOT / "site" / "index.html", get=fetch):
    page = build(load_watchlist(), get)
    if page is None:
        print("Every source failed; leaving the last page in place.", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8", newline="\n")
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
