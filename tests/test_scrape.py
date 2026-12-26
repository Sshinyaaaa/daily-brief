"""Offline tests. Run: python -m unittest discover -s tests"""

import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import archive
import football
import news
import scrape

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 25, 6, 0, tzinfo=timezone.utc)
WATCHLIST = scrape.load_watchlist()


def fixture(name):
    return (FIXTURES / name).read_bytes()


def fake_get(overrides=None):
    """A stand-in for scrape.fetch. An override of None makes that URL fail."""
    overrides = overrides or {}

    def get(url, max_bytes):
        key = scrape.EPSS_URL if url.startswith(scrape.EPSS_URL) else url
        default = {scrape.KEV_URL: "kev.json", scrape.EPSS_URL: "epss.json"}.get(key, "rss.xml")
        name = overrides.get(key, default)
        if name is None:
            raise TimeoutError("offline")
        return fixture(name)

    return get


def build(overrides=None):
    with contextlib.redirect_stderr(io.StringIO()):
        return scrape.build(WATCHLIST, fake_get(overrides), NOW)


def section(page, title):
    return page.split(f"<h2>{title}")[1].split("</section>")[0]


def feed_urls(name=None):
    return [u for s, feeds in scrape.FEEDS.items() if name in (None, s) for _, u in feeds]


def entry(vendor="", product="", name=""):
    return {"vendor": vendor, "product": product, "name": name}


class Tags(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.tags = []
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


class MatchingTests(unittest.TestCase):
    def test_aliases(self):
        cases = [
            (entry("Google", "Chromium V8"), "Chrome"),
            (entry(product="Win32k"), "Windows"),
            (entry(name="WordPress Gallery Plugin Vulnerability"), "WordPress"),
            (entry("d-link"), "D-Link"),
            (entry("Android", "Pixel"), "Android"),
        ]
        for item, expected in cases:
            self.assertIn(expected, scrape.matches(item, WATCHLIST), item)

    def test_whole_words_only(self):
        for item in (entry(product="Chromecast"), entry(product="Dockerfile"), entry("AZTEC")):
            self.assertEqual(scrape.matches(item, WATCHLIST), [], item)

    def test_sections(self):
        page = build()
        watched = section(page, "Watchlist")
        for cve in ("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0004"):
            self.assertIn(cve, watched)
        self.assertNotIn("CVE-2026-0003", watched)  # not on the watchlist
        self.assertNotIn("CVE-2026-0005", watched)  # older than 30 days
        self.assertNotIn("CVE-2026-0004", section(page, "Newly exploited"))  # older than 7

    def test_watchlist_sorted_by_epss_with_unscored_last(self):
        watched = section(build(), "Watchlist")
        order = [watched.index(f"CVE-2026-000{n}<") for n in (2, 4, 1, 6)]
        self.assertEqual(order, sorted(order))
        self.assertIn("Name match only. Check your version.", watched)

    def test_equal_or_missing_scores_sort_newest_first(self):
        entries = [{"cve": c, "added": d} for c, d in (("a", 1), ("b", 3), ("c", 2), ("d", 4))]
        ordered = scrape.by_epss(entries, {"a": 0.5, "c": 0.5})
        self.assertEqual([e["cve"] for e in ordered], ["c", "a", "d", "b"])

    def test_sorted_by_epss_with_unscored_last(self):
        newest = section(build(), "Newly exploited")
        order = [newest.index(f"CVE-2026-000{n}<") for n in (2, 1, 3)]
        self.assertEqual(order, sorted(order))
        self.assertIn("EPSS: no score", newest)


class EscapingTests(unittest.TestCase):
    def setUp(self):
        self.page = build({u: "malicious.xml" for u in feed_urls()})

    def test_no_injected_markup(self):
        tags = Tags(self.page).tags
        self.assertFalse({"script", "img", "b"} & {t for t, _ in tags})
        self.assertFalse([a for _, attrs in tags for a in attrs if a.startswith("on")])
        self.assertIn("&lt;script&gt;", self.page)
        self.assertIn("&lt;b&gt;Injection", self.page)  # from the KEV fixture

    def test_only_http_links(self):
        hrefs = [a["href"] for t, a in Tags(self.page).tags if t == "a"]
        self.assertTrue(hrefs)
        # The page's own jump links are the only other kind allowed.
        ids = {"#" + a["id"] for t, a in Tags(self.page).tags if "id" in a}
        own = re.compile(r"day/\d{4}-\d{2}-\d{2}\.html")
        self.assertTrue(all(h in ids or own.fullmatch(h) or h.startswith(("http://", "https://")) for h in hrefs), hrefs)
        self.assertNotIn("Script link", self.page)
        for url in ("javascript:x", "JAVASCRIPT:x", "data:text/html,x", "//host/x", "java\nscript:x", "/x"):
            self.assertIsNone(scrape.safe_link(url), url)

    def test_strict_csp(self):
        self.assertIn("default-src 'none'", self.page)
        self.assertNotIn("unsafe", self.page)


class FailureTests(unittest.TestCase):
    def test_malformed_feed_is_unavailable(self):
        url = feed_urls("Hardware")[0]
        page = build({url: "malformed.xml"})
        self.assertIn("Source unavailable", section(page, "Hardware"))
        self.assertNotIn("None in this period", section(page, "Hardware"))
        self.assertIn("Headline one", section(page, "Security"))

    def test_one_failed_feed_keeps_the_others(self):
        page = build({feed_urls("Tech")[0]: None, feed_urls("Tech")[1]: "atom.xml"})
        self.assertIn("Source unavailable: Ars Technica", section(page, "Tech"))
        self.assertIn("Atom headline", section(page, "Tech"))

    def test_none_in_period_differs_from_unavailable(self):
        with mock.patch.dict(news.LIMITS, {"Security": (5, 0)}):
            text = section(build(), "Security")
        self.assertIn("None in this period", text)
        self.assertNotIn("unavailable", text)

    def test_kev_down(self):
        page = build({scrape.KEV_URL: None})
        self.assertIn("Source unavailable: CISA KEV", section(page, "Watchlist"))
        self.assertIn("Headline one", page)

    def test_epss_down_still_lists_cves(self):
        page = build({scrape.EPSS_URL: None})
        self.assertIn("CVE-2026-0001", page)
        self.assertIn("EPSS: no score", page)
        self.assertIn("Source unavailable: FIRST EPSS", page)

    def test_dtd_is_rejected(self):
        bomb = b'<!DOCTYPE rss [<!ENTITY a "aaaa">]><rss><channel><title>&a;</title></channel></rss>'
        with self.assertRaises(ValueError):
            scrape.parse_feed(bomb)

    def test_html_page_is_not_a_feed(self):
        with self.assertRaises(ValueError):
            scrape.parse_feed(b"<html><body>Not found</body></html>")

    def test_oversized_response_is_rejected(self):
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.geturl.return_value = "https://example.com/"
        response.read1.side_effect = [b"x" * 11, b""]
        with mock.patch("urllib.request.urlopen", return_value=response) as opened:
            with self.assertRaises(ValueError):
                scrape.fetch("https://example.com/", 10)
        self.assertEqual(opened.call_args.kwargs["timeout"], scrape.TIMEOUT)

    def test_all_sources_down_keeps_last_page(self):
        down = {u: None for u in [scrape.KEV_URL, *feed_urls()]}
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stderr(io.StringIO()):
            out = Path(folder) / "index.html"
            out.write_text("last good page")
            self.assertEqual(scrape.main(out, fake_get(down)), 1)
            self.assertEqual(out.read_text(), "last good page")


class RenderTests(unittest.TestCase):
    def test_malaysia_time_and_headlines_only(self):
        page = build()
        self.assertIn("25 Dec 2026, 14:00 (Asia/Kuala_Lumpur)", page)
        self.assertNotIn("ARTICLE BODY TEXT", page)
        self.assertNotIn("Old headline", section(page, "Security"))
        self.assertIn("Headline one \u2019s", page)


def item(title, hours=1, url=None):
    return (title, url or "https://example.com/" + title, NOW - timedelta(hours=hours))


def pick(section, *feeds, removed=None):
    picked = news.select({section: list(feeds)}, NOW, removed)[section]
    return [title for _, title, _, _ in picked]


# Titles too unlike each other to count as duplicates.
WORDS = ["harbour reopens", "rice prices climb", "new museum wing", "rail timetable", "forest survey",
         "school holidays", "satellite launch", "bridge repairs"]


class FootballTests(unittest.TestCase):
    def test_keeps_only_club_national_team_and_league(self):
        keep = ["Harimau Malaya name squad", "Selangor FC win again", "Selangor F.C. sign striker",
                "Super League Malaysia fixtures", "Liga Super: JDT top", "Malaysia Super League restarts"]
        drop = ["Selangor sukan squad announced", "Selangor badminton open", "Super League plans in Europe",
                "Harimau Muda lose"]
        for title in keep:
            self.assertIsNone(news.rejection("Football", title), title)
        for title in drop:
            self.assertIsNotNone(news.rejection("Football", title), title)

    def test_accepts_every_selangor_fc_item_and_has_no_source_cap(self):
        club = [item(w, i) for i, w in enumerate(WORDS[:5])]
        titles = pick("Football", ("Selangor FC", club), ("Malay Mail Sports", [item("Selangor golf")]))
        self.assertEqual(titles, WORDS[:5])


class FootballClueTests(unittest.TestCase):
    def test_selangor_needs_a_football_clue(self):
        for title in ("Selangor edge JDT in thriller", "Selangor coach wants focus", "Selangor sign new striker",
                      "Selangor win 3-1", "Selangor eye FA Cup final", "Terengganu hold Selangor"):
            self.assertIsNone(news.rejection("Football", title), title)
        for title in ("Selangor", "Selangor announce state budget", "Selangor badminton coach quits",
                      "Selangor beat Terengganu to Sukma hockey gold", "JDT win again"):
            self.assertIsNotNone(news.rejection("Football", title), title)

    def test_national_team_only_when_clearly_football(self):
        for title in ("Malaysia striker ruled out of Asian Cup", "FAM names interim chief",
                      "National football team fly to Hanoi"):
            self.assertIsNone(news.rejection("Football", title), title)
        for title in ("Malaysia reach world squash final", "National coach praises shuttlers",
                      "Malaysia hockey goalkeeper retires", "Malaysia win 3-0"):
            self.assertIsNotNone(news.rejection("Football", title), title)


class ExploitationTests(unittest.TestCase):
    def test_exploited_stories_beat_newer_ones_from_the_same_source(self):
        source = [item(w, i) for i, w in enumerate(WORDS[:3])]
        source.append(item("PaperCut warns of active exploitation", 50))
        other = [item(w, 10 + i) for i, w in enumerate(WORDS[3:6])]
        titles = pick("Security", ("A", source), ("B", other), ("C", [item(WORDS[6], 60)]))
        self.assertIn("PaperCut warns of active exploitation", titles)
        self.assertEqual(sum(t in titles for t in WORDS[:3]), 1)  # still two from A

    def test_priority_applies_to_security_only(self):
        source = [item(w, i) for i, w in enumerate(WORDS[:5])] + [item("A zero-day story", 50)]
        self.assertNotIn("A zero-day story", pick("Hardware", ("A", source)))


class WhitespaceAndPdpTests(unittest.TestCase):
    def test_leading_whitespace_before_the_xml_declaration(self):
        self.assertTrue(scrape.parse_feed(b"\n \r\n" + fixture("rss.xml")))
        with self.assertRaises(ValueError):
            scrape.parse_feed(b'\n<!DOCTYPE rss [<!ENTITY a "a">]><rss/>')


class LayoutTests(unittest.TestCase):
    def test_main_page_section_order(self):
        headings = re.findall(r"<h2>([^<(]+)", build())
        self.assertEqual([h.strip() for h in headings],
                         ["Watchlist", "Malaysia", "Football", "Newly exploited CVEs", "Security",
                          "Malaysian cyber", "Security research", "Tech", "Hardware", "Weekend read"])

    def test_day_page_section_order(self):
        rows = [{"title": s, "link": "https://example.com/" + str(i), "source": "A", "section": s,
                 "published": NOW} for i, s in enumerate(["Security", "Football", "Tech", "Malaysia"])]
        headings = re.findall(r"<h2>([^<]+)", scrape.render_day(NOW.date(), rows))
        self.assertEqual(headings, ["Malaysia", "Football", "Security", "Tech"])

    def test_jump_buttons_on_every_page(self):
        for text in (build(), scrape.render_day(NOW.date(), [])):
            tags = Tags(text).tags
            ids = [a["id"] for _, a in tags if "id" in a]
            for name in ("top", "bottom"):
                self.assertEqual(ids.count(name), 1)
                self.assertIn({"href": "#" + name, "aria-label": name.title() + " of page"},
                              [a for t, a in tags if t == "a"])
            self.assertIn("prefers-reduced-motion:no-preference", text)
            self.assertNotIn("<script", text)


def world(**feeds):
    """Football groups for the given feeds, e.g. world(espn=[item(...)])."""
    names = {"mu": "BBC Man United", "bbc": "BBC Football", "europe": "BBC European", "espn": "ESPN"}
    removed = []
    picked = football.group({football.WORLD: [(names[k], v) for k, v in feeds.items()]}, [], NOW, removed)
    return {g: [s[1] for s in v] for g, v in picked.items()}, removed


class FootballGroupTests(unittest.TestCase):
    def test_first_group_that_fits(self):
        cases = {
            "Man Utd consider move for Toney": "Man United",
            "Manchester United beat Real Madrid": "Man United",
            "Liverpool make move for Barcelona's Balde": "Premier League",
            "Spurs host Bournemouth on Boxing Day": "Premier League",
            "The Premier League has a transfer bubble": "Premier League",
            "Real Madrid stretch La Liga lead": "Europe",
            "Ajax appoint new head coach": "Europe",
            "Gassama extends Rangers stay": "Europe",
            "Inter go top after derby goal": "Europe",
            "Sporting striker wanted": "Europe",
        }
        for title, group in cases.items():
            self.assertEqual(football.group_of(title), group, title)

    def test_false_matches(self):
        for title in ("DC United appoint coach", "United Nations backs plan", "Sporting director leaves role",
                      "A sporting gesture wins praise", "Inter Miami sign defender", "Inter-state talks on cup",
                      "Texas Rangers win match", "Park rangers find goal", "Scottish Premier League at 30",
                      "Indian Premier League auction", "Asian Champions League draw", "Villagers celebrate"):
            self.assertIsNone(football.group_of(title), title)
        self.assertEqual(football.group_of("Newcastle United sign keeper"), "Premier League")

    def test_feed_home_groups_and_one_appearance(self):
        story = item("Winners and losers", url="https://bbc.test/a?x=1")
        groups, _ = world(bbc=[item("Winners and losers", url="https://bbc.test/a?x=2")], mu=[story],
                          europe=[item("Raphinha shines"), item("Arsenal eye Raphinha", 2)])
        self.assertEqual(groups, {"Man United": ["Winners and losers"],
                                  "Premier League": ["Arsenal eye Raphinha"], "Europe": ["Raphinha shines"]})

    def test_limits_and_age(self):
        clubs = ["Arsenal", "Chelsea", "Everton", "Fulham", "Leeds", "Brentford"]
        stories = [item(f"{c} news {w}", i) for i, (c, w) in enumerate(zip(clubs, WORDS))]
        groups, removed = world(bbc=stories[:4], espn=stories[4:] + [item("Sunderland stale", 24 * 4)])
        self.assertEqual(groups["Premier League"], [s[0] for s in stories[:3] + stories[4:]])
        self.assertEqual(sorted(r[3] for r in removed), ["Premier League: 3 per source", "older than 3 days"])
        groups, _ = world(mu=[item(f"Man Utd {w}", i) for i, w in enumerate(WORDS[:6])])
        self.assertEqual(len(groups["Man United"]), 5)

    def test_dropped_content(self):
        base = "https://www.bbc.co.uk/sport/football/"
        cases = [("Arsenal goal", base + "videos/abc", "video"),
                 ("Arsenal chat", "https://www.bbc.co.uk/sounds/play/x", "audio"),
                 ("Arsenal v Spurs", base + "live/abc", "live blog"),
                 ("Premier League live updates: Spurs", "https://espn.test/x", "live blog"),
                 ("Quiz: name the Arsenal XI", base + "articles/q", "quiz"),
                 ("Who am I? Arsenal edition", base + "articles/w", "quiz"),
                 ("Sign up to our Arsenal newsletter", base + "articles/n", "newsletter sign-up")]
        for title, url, kind in cases:
            groups, removed = world(bbc=[item(title, url=url)])
            self.assertEqual((groups["Premier League"], [r[3] for r in removed]), ([], [kind]), title)
        self.assertIsNone(football.dropped_kind("Salah set to sign up for new deal", base + "articles/z"))

    def test_real_bbc_video_links(self):
        # Taken from the live feeds. Their fields match an article's; only the path differs.
        for path in ("sport/football/videos/cmvgglvew8j9o", "news/videos/cmp3391y7yygo"):
            url = f"https://www.bbc.co.uk/{path}?at_medium=RSS&at_campaign=rss"
            self.assertEqual(football.dropped_kind("Which striker will Manchester United target?", url), "video")
        article = "https://www.bbc.co.uk/sport/football/articles/cmx2240r5p43o?at_medium=RSS"
        self.assertIsNone(football.dropped_kind("Man Utd consider move for England striker Toney", article))

    def test_filler_is_dropped_but_previews_stay(self):
        url = "https://www.bbc.co.uk/sport/football/articles/a"
        for title in ("How to follow the Premier League on the BBC this weekend",
                      "How to watch Arsenal v Spurs",
                      "Sutton's predictions v Everything Everything drummer Michael Spearman",
                      "'You might think I'm crazy' - Arsenal v Man Utd predictions"):
            self.assertIsNotNone(football.dropped_kind(title, url), title)
        for title in ("Who will be football's winners and losers in 2027? BBC Sport predictions",
                      "Arsenal v Man Utd preview: team news and analysis",
                      "How Arsenal learned to follow the leader"):
            self.assertIsNone(football.dropped_kind(title, url), title)
        # Only BBC and ESPN are filtered this way.
        news_in = {"Football": [("Malay Mail Sports", [item("How to watch Liverpool")])]}
        self.assertEqual(len(football.group(news_in, [], NOW)["Premier League"]), 1)

    def test_madrid_and_depor_are_europe(self):
        for title in ("Mourinho says Madrid had trouble at Depor", "Depor sign winger"):
            self.assertEqual(football.group_of(title), "Europe", title)
        self.assertIsNone(football.group_of("Nadal returns for Madrid Open"))
        removed = []
        news_in = {"Malaysia": [("Malay Mail", [item("Madrid summit ends")])]}
        self.assertEqual(news.select(news_in, NOW, removed)["Football"], [])
        self.assertEqual(football.group(news_in, [], NOW)["Europe"], [])

    def test_rumour_label_keeps_headline_and_link(self):
        url = "https://www.bbc.co.uk/sport/football/articles/g?at_medium=RSS"
        picked = football.group({football.WORLD: [("BBC Football", [
            item("Celtic keen on Doak - gossip", url=url), item("Arsenal win", 2)])]}, [], NOW)
        self.assertEqual(picked["Europe"][0][:3] + picked["Europe"][0][4:],
                         ("BBC Sport", "Celtic keen on Doak - gossip", url, True))
        self.assertFalse(picked["Premier League"][0][4])
        self.assertTrue(football.is_rumour("News", "https://espn.test/transfer-rumors-news-x"))
        page = scrape.football_groups({"malaysia": [], "world": picked})
        self.assertEqual(page.count('class="rumour"'), 1)
        self.assertEqual(re.findall(r"<h3>([^<]+)", page), ["Malaysia", "Man United", "Premier League", "Europe"])

    def test_malay_mail_stories_move_down_only_when_not_local(self):
        removed = []
        news_in = {"Football": [("Malay Mail Sports", [item("Liverpool win again"), item("Harimau Malaya squad", 2),
                                                        item("Liverpool badminton open", 3)])]}
        chosen = news.select(news_in, NOW, removed)["Football"]
        picked = football.group(news_in, chosen, NOW, removed)
        self.assertEqual([s[1] for s in chosen], ["Harimau Malaya squad"])
        self.assertEqual([s[1] for s in picked["Premier League"]], ["Liverpool win again"])
        self.assertEqual([r[3] for r in removed], ["another sport"])

    def test_world_football_is_never_archived(self):
        history = {}
        overrides = {u: None for u in feed_urls()}
        overrides.update({u: "rss.xml" for u in feed_urls(football.WORLD)})
        with contextlib.redirect_stderr(io.StringIO()):
            page = scrape.build(WATCHLIST, fake_get(overrides), NOW, history=history)
        self.assertIn("Headline one", section(page, "Football"))
        self.assertEqual(history, {})

    def test_config_lists_twenty_clubs(self):
        aliases = {"Hull": "Hull City", "Man City": "Manchester City", "Man United": "Manchester United",
                   "Man Utd": "Manchester United", "Nott'm Forest": "Nottingham Forest", "Spurs": "Tottenham"}
        clubs = {aliases.get(c, c) for c in football.CONFIG["premier_league"]}
        self.assertEqual(len(clubs), 20)


class SelectionTests(unittest.TestCase):
    def test_two_per_source_when_others_can_fill(self):
        a = [item(w, i) for i, w in enumerate(WORDS[:4])]
        b = [item(w, 10 + i) for i, w in enumerate(WORDS[4:6])]
        c = [item(WORDS[6], 20)]
        self.assertEqual(pick("Security", ("A", a), ("B", b), ("C", c)), WORDS[:2] + WORDS[4:7])

    def test_cap_relaxes_when_the_section_cannot_fill(self):
        a = [item(w, i) for i, w in enumerate(WORDS[:7])]
        self.assertEqual(pick("Security", ("A", a)), WORDS[:5])

    def test_malaysia_takes_ten_with_three_per_source(self):
        feeds = [(name, [item(f"{word} {name}", n * 10 + i) for i, word in enumerate(WORDS[:5])])
                 for n, name in enumerate(("Alpha", "Bravo", "Charlie", "Delta"))]
        picked = news.select({"Malaysia": feeds}, NOW)["Malaysia"]
        self.assertEqual(len(picked), 10)
        self.assertEqual(sorted(sum(p[0] == n for p in picked) for n, _ in feeds), [1, 3, 3, 3])

    def test_malaysia_goes_over_three_to_reach_ten(self):
        source = [item(w, i) for i, w in enumerate(WORDS)]
        self.assertEqual(len(pick("Malaysia", ("A", source))), len(WORDS))

    def test_free_malaysia_today_bahasa_links_are_dropped(self):
        removed = []
        fmt = [item(WORDS[0], url="https://www.freemalaysiatoday.com/category/bahasa/tempatan/x"),
               item(WORDS[1], url="https://www.freemalaysiatoday.com/category/nation/y")]
        self.assertEqual(pick("Malaysia", ("Free Malaysia Today", fmt), removed=removed), [WORDS[1]])
        self.assertEqual(removed[0][3], "Free Malaysia Today Bahasa story")

    def test_near_duplicates_across_sections(self):
        removed = []
        picked = news.select({
            "Security": [("A", [item("PaperCut warns of active exploitation of flaws", url="https://a.example/1")])],
            "Tech": [("B", [item("PaperCut warns of active exploitation of flaw", url="https://b.example/1"),
                            item("PaperCut releases a new printer dashboard", url="https://b.example/2")])],
        }, NOW, removed)
        self.assertEqual(len(picked["Tech"]), 1)
        self.assertTrue(removed[0][3].startswith("duplicate of A"))
        self.assertFalse(news.near_duplicate("Windows 10 update breaks printing",
                                             "Windows 11 update breaks printing"))

    def test_shopping_titles(self):
        for title in ("Best Black Friday deals on laptops", "Thermostat is 25 percent off", "SSD now 40% off",
                      "Grab this promo voucher", "Deal: a GPU for less", "This $99 router deal is back",
                      "Grab the laptop at $300 off", "Save $750 on this PC"):
            self.assertEqual(news.rejection("Tech", title), "shopping title", title)
            self.assertEqual(news.rejection("Hardware", title), "shopping title", title)
        for title in ("OpenAI signs chip deal with AMD", "Firm closes $2 billion deal",
                      "Discount store breach exposes cards",\
                      "SMS offering 50% discount on your saman? It's a scam", "Patch this router flaw, deals team warned"):
            self.assertIsNone(news.rejection("Tech", title), title)
        self.assertIsNone(news.rejection("Security", "SSD now 40% off"))

    def test_age_limit_per_section(self):
        for name, (_, days) in news.LIMITS.items():
            old = [("Selangor FC", [item("Fake phishing alert", hours=days * 24 + 1)])]
            self.assertEqual(pick(name, *old), [], name)
            new = [("Selangor FC", [item("Fake phishing alert", hours=days * 24 - 1)])]
            self.assertEqual(len(pick(name, *new)), 1, name)

    def test_log_counts_undated_and_warns_when_stale(self):
        stale = datetime(2020, 1, 1, tzinfo=timezone.utc)
        line = news.feed_report({"Tech": [("A", [("x", "u", stale), ("y", "v", None)])]})[0]
        self.assertIn("WARNING", line)
        self.assertIn("newest 2020-01-01", line)
        self.assertIn("1 skipped without a date", line)


def feed(*items, section="Malaysia", source="A"):
    return {section: [(source, list(items))]}


def at(url, when, title="Title"):
    return (title, "https://example.com/" + url, when)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.folder = self.root / "days"

    def saved(self, items, now=NOW):
        history = archive.load(self.folder)
        archive.add(history, items, now)
        archive.save(history, self.folder)
        return archive.load(self.folder)

    def names(self):
        return sorted(p.name for p in self.folder.iterdir())

    def test_merges_and_removes_duplicate_links(self):
        self.saved(feed(at("1", NOW, "First title")))
        history = self.saved(feed(at("1", NOW - timedelta(days=1), "Edited title"), at("2", NOW)))
        self.assertEqual(len(history), 2)
        self.assertEqual(history["https://example.com/1"]["title"], "First title")
        self.assertEqual(self.names(), ["2026-12-25.json"])

    def test_days_break_at_midnight_in_malaysia(self):
        self.saved(feed(at("late", datetime(2026, 12, 24, 15, 59, tzinfo=timezone.utc)),
                        at("early", datetime(2026, 12, 24, 16, 0, tzinfo=timezone.utc))))
        self.assertEqual(self.names(), ["2026-12-24.json", "2026-12-25.json"])
        self.assertIn("/early", (self.folder / "2026-12-25.json").read_text(encoding="utf-8"))

    def test_keeps_ninety_days(self):
        self.saved(feed(at("edge", NOW - timedelta(days=89)), at("old", NOW - timedelta(days=90))))
        self.assertEqual(self.names(), ["2026-09-27.json"])
        self.saved(feed(at("new", NOW + timedelta(days=1))), NOW + timedelta(days=1))
        self.assertEqual(self.names(), ["2026-12-26.json"])

    def test_undated_and_far_future_items_are_not_saved(self):
        history = self.saved(feed(("T", "https://example.com/u", None), at("f", NOW + timedelta(days=30)),
                                  at("ok", NOW)))
        self.assertEqual(list(history), ["https://example.com/ok"])

    def test_stores_only_the_five_fields(self):
        self.saved(feed(at("1", NOW)))
        rows = json.loads((self.folder / "2026-12-25.json").read_text(encoding="utf-8"))
        self.assertEqual(set(rows[0]), {"title", "link", "source", "section", "published"})

    def test_unreadable_archive_stops_the_build_and_is_left_alone(self):
        self.folder.mkdir()
        out = self.root / "site" / "index.html"
        for broken in (b"{not json", b'{"a": 1}', b"[1]", b"\xff\xfe\x00"):
            (self.folder / "2026-12-24.json").write_bytes(broken)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(scrape.main(out, fake_get(), self.folder, True, NOW), 1, broken)
            self.assertEqual((self.folder / "2026-12-24.json").read_bytes(), broken)
            self.assertEqual(self.names(), ["2026-12-24.json"])
            self.assertFalse(out.exists())

    def test_missing_archive_is_allowed_only_on_the_first_run(self):
        with self.assertRaises(archive.UnreadableArchive):
            archive.load(self.folder, required=True)
        self.assertEqual(archive.load(self.folder), {})

    def test_saved_data_is_escaped_and_links_rechecked(self):
        self.folder.mkdir()
        row = {"title": "<script>alert(1)</script>", "source": "<img src=x>", "section": "<b>Odd</b>",
               "published": "2026-12-24T10:00:00+08:00", "link": "https://example.com/ok"}
        rows = [row, {**row, "link": "javascript:alert(1)", "title": "Bad link"},
                {**row, "link": "https://example.com/n", "published": "2026-12-24T10:00:00", "title": "No zone"}]
        (self.folder / "2026-12-24.json").write_text(json.dumps(rows), encoding="utf-8")
        history = archive.load(self.folder)
        self.assertEqual(list(history), ["https://example.com/ok"])
        page = scrape.render_day(*next(iter(archive.by_day(history).items())))
        self.assertFalse({"script", "img", "b"} & {t for t, _ in Tags(page).tags})
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("default-src 'none'", page)

    def test_days_before_the_archive_started_are_marked_partial(self):
        note = "Partial: archive started 25 Dec 2026"
        self.assertIn(note, scrape.render_day(date(2026, 12, 24), []))
        self.assertNotIn(note, scrape.render_day(date(2026, 12, 25), []))

    def test_build_writes_buttons_day_pages_and_archive(self):
        out = self.root / "site" / "index.html"
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(scrape.main(out, fake_get(), self.folder, False, NOW), 0)
        front = out.read_text(encoding="utf-8")
        for text in ("day/2026-12-25.html", "Previous days", "day/2026-12-24.html", scrape.WORKFLOW_URL):
            self.assertIn(text, front)
        self.assertTrue((out.parent / "day" / "2026-12-25.html").exists())
        # Headlines too old for the main page are still archived.
        self.assertIn("Old headline", (out.parent / "day" / "2026-12-01.html").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
