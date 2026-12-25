"""The headline archive: one JSON file per Malaysia-time day, kept for 90 days.

Saved files are untrusted input like any feed: every record is checked again
when it is read, and escaped when it is rendered. Only the title, link, source,
section and published time are ever stored.
"""

import json
import re
from datetime import datetime, timedelta

from news import MYT, safe_link

KEEP_DAYS = 90
DAY_FILE = re.compile(r"\d{4}-\d{2}-\d{2}\.json")


class UnreadableArchive(Exception):
    """The saved archive cannot be trusted as complete, so do not replace it."""


def day_of(record):
    return record["published"].astimezone(MYT).date()


def clean(raw):
    """A saved record with its values re-checked, or None if it is unusable."""
    try:
        record = {key: " ".join(str(raw[key]).split())[:300] for key in ("title", "source", "section")}
        record["link"] = safe_link(str(raw["link"]))
        record["published"] = datetime.fromisoformat(raw["published"])
        day_of(record)  # rejects dates that cannot be converted
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    if record["published"].tzinfo is None or not record["link"] or not record["title"]:
        return None
    return record


def load(folder, required=False):
    """Return {link: record}. required means an archive is known to exist."""
    try:
        paths = sorted(p for p in folder.iterdir() if DAY_FILE.fullmatch(p.name)) if folder.exists() else []
        if required and not paths:
            raise UnreadableArchive(f"no day files in {folder}")
        history = {}
        for path in paths:
            rows = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise UnreadableArchive(f"{path.name} is not a list of headlines")
            for record in filter(None, map(clean, rows)):
                history.setdefault(record["link"], record)
    except (OSError, ValueError, RecursionError) as error:
        raise UnreadableArchive(str(error)) from error
    return history


def add(history, news, now):
    """Merge fetched headlines into history, then drop days older than KEEP_DAYS.

    news maps section -> [(source, items or None)]. A link already saved keeps
    its first record. Undated items have no day to go under.
    """
    today = now.astimezone(MYT).date()
    for section, feeds in news.items():
        for source, items in feeds:
            for title, url, when in items or []:
                if when is None or url in history:
                    continue
                record = {"title": title, "link": url, "source": source, "section": section, "published": when}
                try:
                    # A date past tomorrow is a feed error, not tomorrow's news.
                    if day_of(record) <= today + timedelta(days=1):
                        history[url] = record
                except OverflowError:
                    pass
    oldest = today - timedelta(days=KEEP_DAYS - 1)
    for url in [url for url, record in history.items() if day_of(record) < oldest]:
        del history[url]


def by_day(history):
    """{date: records, newest first}."""
    days = {}
    for record in sorted(history.values(), key=lambda r: (r["published"], r["link"]), reverse=True):
        days.setdefault(day_of(record), []).append(record)
    return days


def save(history, folder):
    folder.mkdir(parents=True, exist_ok=True)
    written = set()
    for day, records in by_day(history).items():
        path = folder / f"{day.isoformat()}.json"
        rows = [{**r, "published": r["published"].astimezone(MYT).isoformat()} for r in records]
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
        temporary.replace(path)
        written.add(path.name)
    for path in folder.iterdir():
        if DAY_FILE.fullmatch(path.name) and path.name not in written:
            path.unlink()
