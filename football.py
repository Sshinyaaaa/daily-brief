"""The four Football groups: Malaysia, Man United, Premier League and Europe.

Malaysia is chosen by news.py. This module places every other football story in
the first of the remaining groups it fits. Headlines and links are never changed.
"""

import json
import re
from datetime import timedelta
from pathlib import Path

from news import is_local_football, near_duplicate, OTHER_SPORT

SECTION = "Football"
WORLD = "World football"  # its items are never archived
BBC = "BBC Sport"
MAX_PER_GROUP = 5
MAX_PER_SOURCE = 3  # BBC and ESPN, except in the Man United group
WORLD_DAYS = 3
LOCAL_DAYS = 7  # Malay Mail Sports keeps its own age limit
NOT_LOCAL = "not Harimau Malaya, Selangor FC or Super League"

MAN_UNITED, PREMIER_LEAGUE, EUROPE = GROUPS = ("Man United", "Premier League", "Europe")

# Feed name -> (URL, the group every item of that feed belongs to, or None).
FEEDS = {
    "BBC Man United": ("https://feeds.bbci.co.uk/sport/football/teams/manchester-united/rss.xml", MAN_UNITED),
    "BBC Football": ("https://feeds.bbci.co.uk/sport/football/rss.xml", None),
    "BBC European": ("https://feeds.bbci.co.uk/sport/football/european/rss.xml", EUROPE),
    "ESPN": ("https://www.espn.com/espn/rss/soccer/news", None),
}

CONFIG = json.loads(Path(__file__).with_name("football.json").read_text(encoding="utf-8"))


def words(names):
    """Match any of the names as whole words. Case matters: these are proper nouns."""
    return r"\b(?:" + "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True)) + r")\b"


MAN_UNITED_NAMES = re.compile(r"\b(?:Man(?:chester)? (?:Utd|United)|MUFC)\b")
PL_CLUBS = re.compile(words(CONFIG["premier_league"]) + r"(?! Jets| Knights)")
# Other countries, and cricket or darts, have a Premier League too.
PL_NAME = re.compile(
    "".join(rf"(?<!\b{q} )" for q in (
        "Scottish", "Saudi", "Malaysia", "Malaysian", "Indian", "Russian", "Ukrainian", "Egyptian",
        "Welsh", "Thai", "Singapore", "Darts")) + r"\bPremier League\b")
EUROPE_NAMES = re.compile(
    "".join(rf"(?<!\b{q} )" for q in ("Asian", "AFC", "CAF", "Concacaf", "Women's Asian"))
    + words(CONFIG["europe_competitions"]) + "|" + words(CONFIG["europe_clubs"]) + r"(?! (?:Alegre|Open|Masters|Marathon))")
# Ordinary words and names shared with other teams.
AMBIGUOUS = re.compile(
    words(CONFIG["need_football_context"])
    + r"(?![- ](?:Miami|director|chief|Kansas|state|national))")
NOT_THE_CLUB = re.compile(r"\b(?:Texas|New York|Queens Park) Rangers\b")
CONTEXT = re.compile(
    r"\b(?:football|soccer|league|cup|goals?|striker|winger|midfielder|defender|goalkeeper|keeper"
    r"|manager|head coach|transfer|loan|signs?|signing|extends?|derby|old firm|europa|premiership"
    r"|match|fixture|gossip|celtic|benfica|porto|juventus|milan)\b", re.IGNORECASE)

DROPPED_URLS = [
    ("video", re.compile(r"/videos?/|/av/|/watch/|/video-")),
    ("audio", re.compile(r"/sounds/|/audio/|/iplayer/|/podcasts?/")),
    ("live blog", re.compile(r"/live/|live-updates|live-blog")),
    ("quiz", re.compile(r"/quiz(zes)?/|-quiz\b")),
    ("newsletter sign-up", re.compile(r"newsletter")),
]
DROPPED_TITLES = [
    ("audio", re.compile(r"\bpodcast\b", re.IGNORECASE)),
    ("live blog", re.compile(r"\blive (updates|blog|text)\b|^live\b\s*[:!-]", re.IGNORECASE)),
    ("quiz", re.compile(r"\bquiz(zes)?\b|^who am i\b", re.IGNORECASE)),
    ("newsletter sign-up", re.compile(r"\bnewsletters?\b|\bsign up (to|for) (our|the)\b", re.IGNORECASE)),
    ("how to follow or watch", re.compile(r"\bhow to (follow|watch)\b", re.IGNORECASE)),
    # Score guesses only; season forecasts, previews and analysis stay.
    ("score predictions", re.compile(
        r"\w['\u2019]s predictions\b|\bpredictions v\b|\bscore predictions?\b|\sv\s[^:|-]*\bpredictions\b",
        re.IGNORECASE)),
]
RUMOUR = re.compile(r"\bgossip\b|\brumou?rs?\b|\blinked with\b", re.IGNORECASE)


def dropped_kind(title, url):
    """'video', 'quiz' and so on for content that is not a story, else None."""
    path = url.split("?")[0].lower()
    for kind, pattern in DROPPED_URLS:
        if pattern.search(path):
            return kind
    return next((kind for kind, pattern in DROPPED_TITLES if pattern.search(title)), None)


def is_rumour(title, url):
    return bool(RUMOUR.search(title) or re.search(r"gossip|rumou?r", url.split("?")[0].lower()))


def group_of(title, homes=()):
    """The first group a story fits, or None. homes are the groups its feeds belong to."""
    if MAN_UNITED in homes or MAN_UNITED_NAMES.search(title):
        return MAN_UNITED
    if PL_NAME.search(title) or PL_CLUBS.search(title):
        return PREMIER_LEAGUE
    if EUROPE in homes or EUROPE_NAMES.search(title):
        return EUROPE
    if AMBIGUOUS.search(title) and CONTEXT.search(title) and not NOT_THE_CLUB.search(title):
        return EUROPE
    return None


def story_key(url):
    """The same story arrives from several BBC feeds with different tracking tags."""
    return url.split("?")[0].split("#")[0].rstrip("/")


def group(news, malaysia, now, removed=None):
    """Return {group: [(source, title, url, date, rumour)]}, newest first.

    news is the same mapping news.select takes; malaysia is what it chose for
    Football, which is never repeated here. Drops are appended to removed.
    """
    removed = [] if removed is None else removed
    # The Malaysia rules' rejections are not final: Malay Mail stories get another chance.
    removed[:] = [r for r in removed if not (r[0] == SECTION and r[3] == NOT_LOCAL)]

    def drop(source, title, reason):
        removed.append((SECTION, source, title, reason))

    stories = {}  # key -> [source, title, url, date, homes, is BBC or ESPN]

    def offer(source, title, url, when, days, home, world):
        if when is None:
            return drop(source, title, "no readable date")
        if when < now - timedelta(days=days):
            return drop(source, title, f"older than {days} days")
        kind = dropped_kind(title, url) if world else None
        if kind:
            return drop(source, title, kind)
        story = stories.setdefault(story_key(url), [source, title, url, when, set(), world])
        if home:
            story[4].add(home)

    for name, items in news.get(WORLD, []):
        source = BBC if name.startswith("BBC") else name
        for title, url, when in items or []:
            offer(source, title, url, when, WORLD_DAYS, FEEDS[name][1], True)
    for source, items in news.get(SECTION, []):
        if source == "Selangor FC":
            continue
        for title, url, when in items or []:
            # Local stories stay in Malaysia; other sports never get in.
            if not is_local_football(title) and not OTHER_SPORT.search(title):
                offer(source, title, url, when, LOCAL_DAYS, None, False)
            elif not is_local_football(title):
                drop(source, title, "another sport")

    picked = {name: [] for name in GROUPS}
    shown = [(title, story_key(url)) for _, title, url, _ in malaysia]
    counts = {}
    for source, title, url, when, homes, world in sorted(stories.values(), key=lambda s: s[3], reverse=True):
        name = group_of(title, homes)
        if not name:
            drop(source, title, "fits no group")
        elif any(key == story_key(url) or near_duplicate(other, title) for other, key in shown):
            drop(source, title, "already shown")
        elif len(picked[name]) >= MAX_PER_GROUP:
            drop(source, title, f"{name} already has {MAX_PER_GROUP} newer stories")
        elif world and name != MAN_UNITED and counts.get((name, source), 0) >= MAX_PER_SOURCE:
            drop(source, title, f"{name}: {MAX_PER_SOURCE} per source")
        else:
            picked[name].append((source, title, url, when, is_rumour(title, url)))
            shown.append((title, story_key(url)))
            counts[name, source] = counts.get((name, source), 0) + 1
    return picked
