"""Which headlines make the page: age limits, topic filters, caps and duplicates."""

import re
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from urllib.parse import urlsplit

MYT = timezone(timedelta(hours=8), "MYT")

# Section -> (most headlines shown, oldest age in days). Page order.
LIMITS = {
    "Security": (5, 7),
    "Malaysian cyber": (3, 60),
    "Security research": (3, 60),
    "Tech": (5, 7),
    "Hardware": (5, 7),
    "Malaysia": (10, 7),
    "Football": (5, 7),
    "Weekend read": (2, 14),
}
PER_SOURCE = 2  # relaxed when other sources cannot fill a section
SECTION_CAPS = {"Malaysia": 3}
NO_CAPS = {"Football"}
SIMILARITY = 0.9  # high on purpose: keep both when unsure

FOOTBALL = re.compile(
    r"\b(harimau malaya|selangor f\.?c\b|selangor football club|liga super"
    r"|super league malaysia|malaysian? super league)", re.IGNORECASE)

# "Selangor" or "Malaysia" count only with one of these in the same title.
CLUB_CLUE = re.compile(
    r"\b(JDT|Johor (Darul Ta'?zim|DT)|Terengganu|Kuching City|KL City|Kuala Lumpur City|Sabah FC|Sri Pahang"
    r"|Perak FC|Kedah|Penang FC|Negeri Sembilan FC|Kelantan|PDRM|Melaka|DPMM|Immigration FC"
    r"|super league|FA Cup|Malaysia Cup|Piala (FA|Malaysia)|coach|striker|midfielder|defender|goalkeeper"
    r"|football(er)?)\b|\b\d{1,2}\s?[-–]\s?\d{1,2}\b", re.IGNORECASE)
MALAYSIA = re.compile(r"\b(malaysian?|national (football )?(team|squad)|FAM)\b", re.IGNORECASE)
NATIONAL_CLUE = re.compile(
    r"\b(football(er)?|striker|midfielder|defender|goalkeeper|FIFA|AFC|AFF Cup|ASEAN (Cup|Championship)"
    r"|Asian Cup|FAM)\b", re.IGNORECASE)
OTHER_SPORT = re.compile(
    r"\b(badminton|hockey|squash|netball|rugby|futsal|cycling|cyclist|athletics|swimming|diving|archery"
    r"|bowling|sepak ?takraw|volleyball|basketball|tennis|golf|esports|sukma|shuttlers?)\b", re.IGNORECASE)

# Matched after the "MA-1234.122026: MyCERT Advisory -" prefix is removed.
MYCERT_LOCAL = re.compile(
    r"scam|phish|smishing|vishing|fraud|\bfake\b|impersonat|malaysia|\bbantuan\b|\bsumbangan\b|\bpercuma\b",
    re.IGNORECASE)
MYCERT_PREFIX = re.compile(r"^\s*MA-[\d.]+\s*:\s*MyCERT\s+(Advisory|Alert)\s*[-–:]\s*", re.IGNORECASE)
MYCERT_DATE = re.compile(r"Published\s+date:\s*(\d{1,2} [A-Za-z]+ \d{4}, \d{1,2}:\d{2} ?[APap][Mm])")

EXPLOITED = re.compile(
    r"actively (being )?(exploited|targeted)|active exploitation|exploited in (the wild|attacks)"
    r"|under (active )?attack|zero[- ]day|\bKEV\b", re.IGNORECASE)

SHOPPING = re.compile(
    r"\bpromos?\b|\bpromo code|\bvouchers?\b|\bdiscount(s|ed)?\b|%\s*off\b|\bpercent off\b"
    r"|(\$|RM|£|€)\s?\d[\d,.]*\s+off\b|\bsave (up to )?(\$|RM|£|€)\s?\d"
    # "deal" alone is often business news, so it needs a shopping cue.
    r"|^deals?\s*:|\b(best|top|today's|black friday|cyber monday|christmas|holiday)\b.*\bdeals?\b"
    r"|\bdeals?\b.*(\bsave\b|\bon sale\b)|(\$|RM)\s?\d[\d,.]*(?![\d,.]|\s?(million|billion|[mb]\b)).*\bdeal\b"
    r"|\bdeal\b.*(\$|RM)\s?\d[\d,.]*(?![\d,.]|\s?(million|billion|[mb]\b))",
    re.IGNORECASE)
SECURITY_NEWS = re.compile(
    r"vulnerab|\bCVE-|patch|breach|exploit|hack|scam|phish|fraud|\bflaws?\b|zero[- ]day|malware|ransomware|security (fix|update)",
    re.IGNORECASE)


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


def mycert_date(description):
    """MyCERT gives no pubDate, only 'Published date: 24 December 2026, 5:35 pm'."""
    match = MYCERT_DATE.search(description or "")
    if not match:
        return None
    text = re.sub(r"\s?([APap][Mm])$", r" \1", match.group(1))
    try:
        return datetime.strptime(text, "%d %B %Y, %I:%M %p").replace(tzinfo=MYT)
    except ValueError:
        return None


def is_local_football(title):
    """Malay Mail Sports covers every sport and league, so ask for clear signs."""
    if FOOTBALL.search(title):
        return True
    if OTHER_SPORT.search(title):
        return False
    if re.search(r"\bselangor\b", title, re.IGNORECASE) and CLUB_CLUE.search(title):
        return True
    return bool(MALAYSIA.search(title) and NATIONAL_CLUE.search(title))


def rejection(section, title, source=None):
    """Why a section's topic filter drops this title, or None to keep it."""
    if section == "Football":
        # Selangor FC's own feed is all about the club; this is applied to the others.
        return None if is_local_football(title) else "not Harimau Malaya, Selangor FC or Super League"
    if source == "MyCERT":
        prefix = MYCERT_PREFIX.match(title)
        if prefix and prefix.group(1).lower() == "alert":
            return None
        if MYCERT_LOCAL.search(MYCERT_PREFIX.sub("", title)):
            return None
        return "not a scam, phishing or Malaysia-specific alert"
    if section in ("Tech", "Hardware") and SHOPPING.search(title) and not SECURITY_NEWS.search(title):
        return "shopping title"
    return None


def near_duplicate(a, b):
    a, b = (" ".join(re.findall(r"\w+", t.lower())) for t in (a, b))
    if re.findall(r"\d+", a) != re.findall(r"\d+", b):
        return False  # different numbers usually mean different stories
    return SequenceMatcher(None, a, b, autojunk=False).ratio() >= SIMILARITY


def select(news, now, removed=None):
    """Pick each section's headlines as (source, title, url, date), newest first.

    news maps section -> [(source, items or None)]. Every headline a filter
    drops is appended to removed as (section, source, title, reason).
    """
    removed = [] if removed is None else removed
    shown, result = [], {}
    for section, (most, days) in LIMITS.items():
        cutoff = now - timedelta(days=days)
        candidates = []
        for source, items in news.get(section, []):
            for title, url, when in items or []:
                if when is None:
                    reason = "no readable date"
                elif when < cutoff:
                    reason = f"older than {days} days"
                elif source == "Free Malaysia Today" and "/category/bahasa/" in url:
                    reason = "Free Malaysia Today Bahasa story"
                elif source == "Selangor FC":
                    reason = None
                else:
                    reason = rejection(section, title, source)
                if reason:
                    removed.append((section, source, title, reason))
                else:
                    candidates.append((source, title, url, when))
        # Security takes each source's active-exploitation stories before its newest.
        def rank(item):
            return (section == "Security" and bool(EXPLOITED.search(item[1])), item[3])

        candidates.sort(key=rank, reverse=True)

        chosen, over_cap, counts = [], [], {}

        def take(item):
            source, title, url, _ = item
            twin = next((s for s in shown if s[2] == url or near_duplicate(s[1], title)), None)
            if twin:
                removed.append((section, source, title, f"duplicate of {twin[0]}: {twin[1]}"))
                return
            chosen.append(item)
            shown.append(item)
            counts[source] = counts.get(source, 0) + 1

        for item in candidates:
            if len(chosen) == most:
                break
            source = item[0]
            cap = None if section in NO_CAPS else SECTION_CAPS.get(section, PER_SOURCE)
            if cap is not None and counts.get(source, 0) >= cap:
                over_cap.append(item)
            else:
                take(item)
        for item in over_cap:
            if len(chosen) < most:
                take(item)
            # Report it only if the cap, not the section being full, kept it out.
            elif len(chosen) < most or rank(item) > min(map(rank, chosen)):
                removed.append((section, item[0], item[1], "source limit"))
        result[section] = sorted(chosen, key=lambda c: c[3], reverse=True)
    return result


def feed_report(news):
    """Build-log lines: each feed's newest date, undated count and staleness."""
    lines = []
    now = datetime.now(timezone.utc)
    for section, feeds in news.items():
        days = LIMITS[section][1]
        for source, items in feeds:
            if items is None:
                lines.append(f"WARNING [{section}] {source}: unavailable")
                continue
            dates = [when for _, _, when in items if when]
            newest = max(dates).astimezone(MYT) if dates else None
            line = (f"[{section}] {source}: {len(items)} items, newest "
                    f"{newest:%Y-%m-%d}" if newest else f"[{section}] {source}: {len(items)} items, newest unknown")
            line += f", {len(items) - len(dates)} skipped without a date"
            if not newest or newest < now - timedelta(days=days):
                line = f"WARNING {line}; nothing within {days} days"
            lines.append(line)
    return lines
