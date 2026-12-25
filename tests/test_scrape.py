"""Offline tests. Run: python -m unittest discover -s tests"""

import contextlib
import io
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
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
        ids = {"#" + a["id"] for t, a in Tags(self.page).tags if t == "section"}
        self.assertTrue(all(h in ids or h.startswith(("http://", "https://")) for h in hrefs), hrefs)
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
        with mock.patch.object(scrape, "NEWS_DAYS", 0):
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
        self.assertNotIn("Old headline", page)
        self.assertIn("Headline one \u2019s", page)


if __name__ == "__main__":
    unittest.main()
