"""The private "Ideas" pages, built from ideas.json. Every field is escaped."""
import html
import json
import random
import sys
from datetime import date
from pathlib import Path

from news import safe_link

DATA = Path(__file__).parent / "ideas.json"

# Today's mix takes one entry from each pool, by topic number. None = every other topic.
POOLS = (("Philosophy", (1, 2, 10)), ("Psychology", (3, 4)), ("Wildcard", None))
DARK_TOPIC = 4
DARK_PATH = 1  # "How people get pulled in"
FOOTER = ("<footer class=\"box\"><p>Summaries written with AI help. Check the linked sources. "
          "Not medical, legal or financial advice.</p></footer>\n")
HELPLINES = ('<aside class="box help"><h2>Get help</h2><p>Scams: 997 (24h). Abuse: Talian Kasih 15999, '
             'WhatsApp 019-2615999 (24h). Women: WAO TINA WhatsApp 018-988 8058 (24h). '
             'Emergency: 999.</p></aside>\n')
FIELDS = (("explanation", "Explanation"), ("example", "Example"), ("criticism", "Strongest criticism"),
          ("risk", "Who is at risk"), ("appealing", "What is appealing"), ("question", "Question to try"))
STAGE_FIELDS = (("happens", "What happens"), ("phrases", "Typical phrases"), ("feels", "How it feels"),
                ("why", "Why it works"), ("warning", "Warning sign"), ("respond", "How to respond or leave"))


def load(path=DATA):
    """The entries file, or None so the news still builds without it."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not all(e.get("id") and e.get("title") for e in data["entries"]):
            raise ValueError("an entry has no id or title")
        return data
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"Ideas pages skipped: {error}", file=sys.stderr)
        return None


def esc(value):
    return html.escape(str(value))


def pool(entries, topics):
    named = [t for _, ids in POOLS if ids for t in ids]
    return [e for e in entries if (e.get("topic") in topics if topics else e.get("topic") not in named)]


def pick_for_day(entries, name, day):
    """The same entry all day; a pool is used up before any of it repeats."""
    if not entries:
        return None
    cycle, position = divmod((day - date(2026, 1, 1)).days, len(entries))
    order = list(entries)
    random.Random(f"{name}-{cycle}").shuffle(order)
    return order[position]


def todays_mix(data, day):
    picks = [(name, pick_for_day(pool(data["entries"], topics), name, day)) for name, topics in POOLS]
    return [(name, entry) for name, entry in picks if entry]


def badge(entry):
    label = str(entry.get("evidence") or "not stated")
    level = next((w for w in ("strong", "mixed", "weak", "myth") if label.lower().startswith(w)), "other")
    return f'<p class="badge {level}">Evidence: {esc(label)}</p>'


def entry_href(number, prefix):
    return f"{prefix}entry-{number}.html"


def entry_row(entry, prefix):
    return (f'<li><a href="{esc(entry_href(entry["id"], prefix))}">{esc(entry["title"])}</a>'
            f'<small>{esc(entry.get("idea", ""))}</small></li>\n')


def box(title, content):
    return f'<section class="box">\n<h2>{esc(title)}</h2>\n{content}\n</section>\n'


def back(prefix):
    return (f'<div class="box actions"><a class="button" href="{prefix}ideas.html">Ideas</a>'
            f'<a class="button" href="{prefix}index.html">Back to the brief</a></div>\n')


def heading(title, note=""):
    note = f"<p>{esc(note)}</p>" if note else ""
    return f'<header class="box"><div class="title"><h1 class="day">{esc(title)}</h1>{note}</div></header>\n'


def related(data, entry, most=4):
    """Neighbours in a learning path first, then the rest of the topic."""
    near = []
    for path in data.get("paths", []):
        ids = [s["id"] for s in path["steps"]]
        if entry["id"] in ids:
            at = ids.index(entry["id"])
            near += ids[max(at - 1, 0):at] + ids[at + 1:at + 2]
    near += [e["id"] for e in data["entries"] if e.get("topic") == entry.get("topic")]
    known = {e["id"]: e for e in data["entries"]}
    return [known[i] for i in dict.fromkeys(near) if i != entry["id"] and i in known][:most]


def timeline(stages):
    items = []
    for stage in stages:
        details = "".join(f"<dt>{label}</dt><dd>{esc(stage[key])}</dd>"
                          for key, label in STAGE_FIELDS if stage.get(key))
        items.append(f'<li><h3>{esc(stage.get("stage", ""))}</h3><dl>{details}</dl></li>\n')
    return box("Timeline", f'<ol class="stages timeline">\n{"".join(items)}</ol>')


def sources(entry):
    rows = [f'<li>{esc(l.get("kind", "Read"))}: <a href="{esc(l["url"])}" rel="noopener noreferrer">'
            f'{esc(l.get("title") or l["url"])}</a></li>\n'
            for l in entry.get("links", []) if safe_link(str(l.get("url", "")))]
    if rows:
        return box("Read", f'<ul>\n{"".join(rows)}</ul>')
    if entry.get("research"):
        return box("Study", f'<p class="text">{esc(entry["research"])}</p>')
    return box("Read", "<p>No source link saved.</p>")


def entry_body(data, entry):
    topics = {t["id"]: t["name"] for t in data.get("topics", [])}
    parts = [back("../"), heading(entry["title"], topics.get(entry.get("topic"), ""))]
    if entry.get("topic") == DARK_TOPIC:
        parts.append(HELPLINES)
    idea = f'<p class="idea">{esc(entry["idea"])}</p>' if entry.get("idea") else ""
    parts.append(box("The idea", badge(entry) + idea))
    parts += [box(label, f'<p class="text">{esc(entry[key])}</p>') for key, label in FIELDS if entry.get(key)]
    if entry.get("timeline"):
        parts.append(timeline(entry["timeline"]))
    parts.append(sources(entry))
    near = related(data, entry)
    if near:
        parts.append(box("Related", f'<ul>\n{"".join(entry_row(e, "") for e in near)}</ul>'))
    return "".join(parts)


def index_body(data, day, reads):
    """ideas.html. reads is [(title, ready-made HTML)] for the headline sections."""
    mix = todays_mix(data, day)
    cards = "".join(f'<h3>{name}</h3>\n<ul>\n{entry_row(e, "ideas/")}</ul>\n{badge(e)}\n' for name, e in mix)
    parts = [back("").replace('<a class="button" href="ideas.html">Ideas</a>', ""),
             heading("Ideas", f"{day:%a %d %b %Y}, Malaysia time")]
    parts.append(box("Today's mix", cards or "<p>No entries.</p>"))
    if any(e.get("topic") == DARK_TOPIC for _, e in mix):
        parts.append(HELPLINES)
    parts += [box(title, content) for title, content in reads]
    paths = "".join(f'<li><a href="ideas/path-{p["id"]}.html">{esc(p["name"])}</a>'
                    f'<small>{len(p["steps"])} entries</small></li>\n' for p in data.get("paths", []))
    topics = "".join(f'<li><a href="ideas/topic-{t["id"]}.html">{esc(t["name"])}</a><small>'
                     f'{sum(e.get("topic") == t["id"] for e in data["entries"])} entries</small></li>\n'
                     for t in data.get("topics", []))
    parts += [box("Learning paths", f"<ul>\n{paths}</ul>"), box("Topics", f"<ul>\n{topics}</ul>")]
    return "".join(parts)


def pages(data, day, reads, page):
    """{path under site/: HTML}. page(title, body) wraps each one in the strict policy."""
    def wrap(title, body):
        return page(title, body + FOOTER)

    out = {"ideas.html": wrap("Ideas", index_body(data, day, reads))}
    for entry in data["entries"]:
        out["ideas/" + entry_href(entry["id"], "")] = wrap(entry["title"], entry_body(data, entry))
    for topic in data.get("topics", []):
        rows = "".join(entry_row(e, "") for e in data["entries"] if e.get("topic") == topic["id"])
        help_box = HELPLINES if topic["id"] == DARK_TOPIC else ""
        out[f"ideas/topic-{topic['id']}.html"] = wrap(
            topic["name"], back("../") + heading(topic["name"]) + help_box + box("Entries", f"<ul>\n{rows}</ul>"))
    known = {e["id"]: e for e in data["entries"]}
    for path in data.get("paths", []):
        rows = "".join(entry_row(known[s["id"]], "").replace(
            "</li>", (f'<small>Why here: {esc(s["note"])}</small>' if s.get("note") else "") + "</li>")
            for s in path["steps"] if s["id"] in known)
        help_box = HELPLINES if path["id"] == DARK_PATH else ""
        out[f"ideas/path-{path['id']}.html"] = wrap(
            path["name"], back("../") + heading(path["name"], path.get("intro", "")) + help_box
            + box("In order", f'<ol class="stages">\n{rows}</ol>'))
    return out
