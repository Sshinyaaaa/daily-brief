"""Build daily-brief: a static page from CISA KEV, FIRST EPSS and RSS feeds.

Everything fetched is untrusted: it is size- and time-limited when read,
validated when parsed, and escaped when rendered.
"""

import argparse
import base64
import hashlib
import html
import json
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit

from defusedxml.ElementTree import fromstring

import archive
import football
import ideas
from news import LIMITS, feed_report, safe_link, select
from theme import STYLE, emblem, pixel_text, strip

ROOT = Path(__file__).parent
# "Refresh" opens this page, where the owner can press "Run workflow".
ARCHIVE_STARTED = date(2026, 12, 25)  # earlier days hold only what feeds still listed then
WORKFLOW_URL = "https://github.com/Sshinyaaaa/daily-brief/actions/workflows/pages.yml"
MYT = timezone(timedelta(hours=8), "MYT")  # Malaysia has no daylight saving

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
FEEDS = {
    "Security": [
        ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
        ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
        ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ],
    "Malaysian cyber": [
        ("PDP", "https://www.pdp.gov.my/feed/"),
    ],
    "Security research": [
        ("Project Zero", "https://projectzero.google/feed.xml"),
        ("PortSwigger Research", "https://portswigger.net/research/rss"),
        ("watchTowr Labs", "https://labs.watchtowr.com/rss/"),
    ],
    "Tech": [
        ("Ars Technica", "https://feeds.arstechnica.com/arstechnica/index"),
        ("The Verge", "https://www.theverge.com/rss/index.xml"),
        ("SoyaCincau", "https://soyacincau.com/feed/"),
    ],
    "Hardware": [("Tom's Hardware", "https://www.tomshardware.com/feeds.xml")],
    "Malaysia": [
        ("Malay Mail", "https://www.malaymail.com/feed/rss/malaysia"),
        ("Free Malaysia Today", "https://www.freemalaysiatoday.com/feed"),
        ("Malaysiakini", "https://www.malaysiakini.com/en/rss/news.rss"),
        ("MalaysiaNow", "https://www.malaysianow.com/feed"),
    ],
    "Football": [
        ("Selangor FC", "https://selangorfc.com/feed/"),
        ("Malay Mail Sports", "https://www.malaymail.com/feed/rss/sports"),
    ],
    "Weekend read": [("Aeon", "https://aeon.co/feed.rss")],
}

TIMEOUT = 20  # seconds per socket operation
DEADLINE = 60  # seconds for a whole response
MAX_FEED = 5_000_000  # bytes
MAX_KEV = 20_000_000
MAX_EPSS = 1_000_000
EPSS_BATCH = 100
WATCHLIST_DAYS = 30
NEW_DAYS = 7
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
    # Some feeds (PDP) send a blank line before the XML declaration.
    root = fromstring(body.lstrip(), forbid_dtd=True)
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


# Malaysia and Football lead; the other headline sections keep their order.
LEADING = ["Malaysia", "Football"]
HEADLINE_ORDER = LEADING + [s for s in LIMITS if s not in LEADING]

# Plain anchor links; theme.py fades them in once the page has been scrolled.
JUMP = ('<nav class="jump" aria-label="Jump">'
        '<a href="#top" aria-label="Top of page">Top</a>'
        '<a href="#bottom" aria-label="Bottom of page">Bottom</a></nav>')


def page(title, body):
    """The HTML around every page; all of them share the same strict policy."""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>{STYLE}</style>
</head>
<body>
<div class="page" id="top">
{body}<div id="bottom"></div>
</div>
{JUMP}
</body>
</html>
"""


def boxes(sections):
    ids = [title.split(" (")[0].lower().replace(" ", "-") for title, _ in sections]
    return ids, "".join(f'<section class="box" id="{i}">\n<h2>{html.escape(t)}</h2>\n{c}\n</section>\n'
                        for i, (t, c) in zip(ids, sections))


def football_groups(picked):
    """The Football groups that have stories, in order; only international ones can be rumours."""
    malaysia = [(source, title, url, when, False) for source, title, url, when in picked["malaysia"]]
    blocks = []
    for name, stories in [("Malaysia", malaysia), *picked["world"].items()]:
        rows = [link(url, title)
                + (' <span class="rumour">Rumour</span>' if rumour else "")
                + f"<small>{html.escape(source)}</small>"
                for source, title, url, _, rumour in stories]
        if rows:
            blocks.append(f"<h3>{name}</h3>\n{as_list(rows)}\n")
    return "".join(blocks) or NONE


def day_link(day, prefix="day/"):
    return f'<a href="{prefix}{day.isoformat()}.html">{day:%a %d %b %Y}</a>'


def actions(today, days):
    """The buttons at the top of the main page. No script: <details> opens the list."""
    earlier = [day for day in sorted(days, reverse=True) if day < today]
    listed = ("<ul>" + "".join(f"<li>{day_link(day)}</li>" for day in earlier) + "</ul>"
              if earlier else "<p>No earlier days saved yet.</p>")
    return (f'<div class="box actions">\n<a class="button" href="ideas.html">Ideas</a>\n<a class="button" href="day/{today.isoformat()}.html">All of today\'s news</a>\n'
            f'<details><summary class="button">Previous days</summary>{listed}</details>\n'
            f'<a class="button" href="{html.escape(WORKFLOW_URL)}" rel="noopener noreferrer">Refresh</a>\n</div>\n')


def render_day(day, records):
    """One saved day, grouped by section, newest first."""
    order = HEADLINE_ORDER + sorted({r["section"] for r in records} - set(LIMITS))
    sections = []
    for section in order:
        rows = [link(r["link"], r["title"])
                + f"<small>{html.escape(r['source'])} · {r['published'].astimezone(MYT):%H:%M}</small>"
                for r in records if r["section"] == section and safe_link(r["link"])]
        if rows:
            sections.append((section, as_list(rows)))
    _, body = boxes(sections)
    partial_note = (f"<p>Partial: archive started {ARCHIVE_STARTED:%d %b %Y}</p>"
                    if day < ARCHIVE_STARTED else "")
    return page(f"daily-brief {day.isoformat()}",
                f'<div class="box actions"><a class="button" href="../index.html">Back to the brief</a></div>\n'
                f'<header class="box"><div class="title"><h1 class="day">{day:%a %d %b %Y}</h1>'
                f"<p>{len(records)} headlines, Malaysia time</p>{partial_note}</div></header>\n"
                + (body or f'<section class="box">{NONE}</section>\n'))


def render(now, kev, scores, epss_ok, news, watchlist, removed=None, days=()):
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

    removed = [] if removed is None else removed
    picked = select(news, now, removed)
    for section in HEADLINE_ORDER:
        feeds = news.get(section, [])
        if section == football.SECTION:
            world = football.group(news, picked[section], now, removed)
            down = "".join(unavailable(source) for source, items in feeds if items is None)
            sections.append((section, down + football_groups({"malaysia": picked[section], "world": world})))
            continue
        down = "".join(unavailable(source) for source, items in feeds if items is None)
        rows = [link(url, title) + f"<small>{html.escape(source)}</small>"
                for source, title, url, _ in picked[section]]
        # With every feed down there is nothing to say "none" about.
        all_down = all(items is None for _, items in feeds)
        sections.append((section, down + ("" if all_down else as_list(rows))))

    # After the Watchlist and the leading sections.
    sections.insert(1 + len(LEADING), (f"Newly exploited CVEs (last {NEW_DAYS} days)", newest))

    ids, body = boxes(sections)
    names = [title.split(" (")[0] for title, _ in sections]
    nav = "".join(f'<a href="#{i}">{"New CVEs" if n == "Newly exploited CVEs" else n}</a>'
                  for i, n in zip(ids, names))
    return page("daily-brief", f"""{actions(today, days)}<nav class="box"><span>DAILY-BRIEF</span>{nav}</nav>
<header class="box">
<div class="title">
<span class="tag">// THREAT FEED</span>
<h1>{pixel_text("DAILY-BRIEF")}</h1>
<p>Last updated {now.astimezone(MYT):%d %b %Y, %H:%M} (Asia/Kuala_Lumpur)</p>
{strip()}
</div>
{emblem()}
</header>
{body}{strip("strip foot")}
""")


# --- Build -----------------------------------------------------------------

def attempt(label, url, max_bytes, parse, get):
    """Fetch and parse one source; None if anything about it fails."""
    try:
        return parse(get(url, max_bytes))
    except Exception as error:  # one bad source must never break the build
        print(f"{label} failed: {error!r}", file=sys.stderr)
        return None


def build(watchlist, get=fetch, now=None, removed=None, history=None):
    """Return the page HTML, or None if every source failed.

    Every dated headline fetched is merged into history, the loaded archive.
    """
    now = now or datetime.now(timezone.utc)
    with ThreadPoolExecutor(8) as pool:
        kev_job = pool.submit(attempt, "CISA KEV", KEV_URL, MAX_KEV, parse_kev, get)
        jobs = {section: [(source, pool.submit(attempt, source, url, MAX_FEED,
                                                parse_feed, get))
                          for source, url in feeds]
                for section, feeds in FEEDS.items()}
        kev = kev_job.result()
        news = {section: [(source, job.result()) for source, job in feeds]
                for section, feeds in jobs.items()}

    # EPSS only scores KEV entries, so it does not count as a source of its own.
    if kev is None and all(items is None for feeds in news.values() for _, items in feeds):
        return None

    for line in feed_report(news):
        print(line, file=sys.stderr)

    scores, epss_ok = {}, True
    if kev is not None:
        wanted = recent(kev, now.astimezone(MYT).date(), max(WATCHLIST_DAYS, NEW_DAYS))
        scores, epss_ok = fetch_epss([e["cve"] for e in wanted], get)
    history = {} if history is None else history
    archive.add(history, news, now)
    return render(now, kev, scores, epss_ok, news, watchlist, removed, archive.by_day(history))


def main(out=ROOT / "site" / "index.html", get=fetch, folder=None, require_archive=False, now=None):
    """Build the site. folder holds the archive; None builds without saving one."""
    now = now or datetime.now(timezone.utc)
    try:
        history = archive.load(folder, require_archive) if folder else {}
    except archive.UnreadableArchive as error:
        print(f"Cannot read the archive, so nothing was written: {error}", file=sys.stderr)
        return 1
    front = build(load_watchlist(), get, now, history=history)
    if front is None:
        print("Every source failed; leaving the last page in place.", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(front, encoding="utf-8", newline="\n")

    days = archive.by_day(history)
    days.setdefault(now.astimezone(MYT).date(), [])  # today's button must always work
    day_folder = out.parent / "day"
    day_folder.mkdir(exist_ok=True)
    for old in day_folder.glob("*.html"):
        old.unlink()
    for day, records in days.items():
        (day_folder / f"{day.isoformat()}.html").write_text(render_day(day, records), encoding="utf-8", newline="\n")
    data = ideas.load()
    if data:  # the Ideas pages; Recent reads stay off the public site
        ideas_folder = out.parent / "ideas"
        ideas_folder.mkdir(exist_ok=True)
        for old in ideas_folder.glob("*.html"):
            old.unlink()
        for name, text in ideas.pages(data, now.astimezone(MYT).date(), [], page).items():
            (out.parent / name).write_text(text, encoding="utf-8", newline="\n")
    if folder:
        archive.save(history, folder)
    print(f"Wrote {out} and {len(days)} day pages; {len(history)} headlines archived")
    return 0


def command_line():
    parser = argparse.ArgumentParser(description="Build daily-brief.")
    parser.add_argument("--archive", type=Path, default=ROOT / "archive-data", help="folder of saved days")
    parser.add_argument("--require-archive", action="store_true", help="stop if that folder holds no archive")
    options = parser.parse_args()
    return main(folder=options.archive, require_archive=options.require_archive)


if __name__ == "__main__":
    sys.exit(command_line())
