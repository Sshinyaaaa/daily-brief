"""Tests for the public Ideas pages. Offline: built from the saved ideas.json only."""
import json
import re
import sys
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ideas
import scrape

EVIL = '<script>alert(1)</script>"'
FOOTER = "Summaries written with AI help. Check the linked sources. Not medical, legal or financial advice."


class RotationTests(unittest.TestCase):
    def test_a_pool_is_used_up_before_it_repeats(self):
        entries = list(range(7))
        start = date(2026, 1, 1) + timedelta(days=7 * 50)
        picks = [ideas.pick_for_day(entries, "x", start + timedelta(days=i)) for i in range(7)]
        self.assertEqual(sorted(picks), entries)
        self.assertEqual(picks[3], ideas.pick_for_day(entries, "x", start + timedelta(days=3)))
        self.assertIsNone(ideas.pick_for_day([], "x", start))

    def test_the_day_is_malaysias(self):
        late = datetime(2026, 12, 25, 17, 0, tzinfo=timezone.utc)  # already the 26th in Malaysia
        self.assertEqual(late.astimezone(scrape.MYT).date(), date(2026, 12, 26))

    def test_one_from_each_pool(self):
        data = {"entries": [{"id": f"{t}.1", "title": "t", "topic": t} for t in range(1, 11)]}
        topics = [e["topic"] for _, e in ideas.todays_mix(data, date(2026, 12, 29))]
        self.assertIn(topics[0], (1, 2, 10))
        self.assertIn(topics[1], (3, 4))
        self.assertIn(topics[2], (5, 6, 7, 8, 9))


class PageTests(unittest.TestCase):
    def build(self, **entry):
        data = {"topics": [{"id": 4, "name": EVIL}],
                "paths": [{"id": 1, "name": EVIL, "intro": EVIL, "steps": [{"id": "4.1", "note": EVIL}]}],
                "entries": [{"id": "4.1", "title": "Bare", "topic": 4, **entry}]}
        return ideas.pages(data, date(2026, 12, 29), [], scrape.page)

    def test_missing_fields_are_left_out(self):
        page = self.build()["ideas/entry-4.1.html"]
        self.assertIn("Evidence: not stated", page)
        self.assertNotIn("<h2>Timeline</h2>", page)
        self.assertNotIn("<h2>Example</h2>", page)
        self.assertIn("No source link saved.", page)

    def test_study_citation_stands_in_for_a_link(self):
        self.assertIn("A study.", self.build(research="A study.")["ideas/entry-4.1.html"])

    def test_everything_is_escaped_and_only_web_links_kept(self):
        fields = {k: EVIL for k in ("title", "idea", "explanation", "example", "criticism", "evidence",
                                    "question", "risk", "appealing")}
        fields["timeline"] = [dict.fromkeys(("stage", "happens", "respond"), EVIL)]
        fields["links"] = [{"kind": EVIL, "title": EVIL, "url": "javascript:alert(1)"},
                           {"kind": "Short read", "title": EVIL, "url": 'https://example.org/"><script>'}]
        for name, page in self.build(**fields).items():
            self.assertNotIn("<script", page, name)
            self.assertNotIn("javascript:", page, name)
            self.assertIn("Content-Security-Policy", page, name)

    def test_helplines_on_dark_psychology_pages(self):
        pages = self.build()
        for name in ("ideas/entry-4.1.html", "ideas/topic-4.html", "ideas/path-1.html", "ideas.html"):
            self.assertIn("Talian Kasih 15999", pages[name], name)

    def test_bad_data_file_does_not_stop_the_build(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ideas.json"
            path.write_text("[not json", encoding="utf-8")
            self.assertIsNone(ideas.load(path))



class SavedEntriesTests(unittest.TestCase):
    def test_the_saved_entries(self):
        data = ideas.load()
        ids = [e["id"] for e in data["entries"]]
        self.assertEqual((len(ids), len(set(ids))), (56, 56))
        self.assertNotIn("Verification note", json.dumps(data))
        self.assertNotIn("retrieved excerpts", json.dumps(data))
        for path in data["paths"]:
            self.assertTrue(set(s["id"] for s in path["steps"]) <= set(ids))
        self.assertTrue({f"4.5{c}" for c in "abcdef"} <= {s["id"] for s in data["paths"][0]["steps"]})
        for e in data["entries"]:
            for link in e["links"]:
                self.assertTrue(link["url"].startswith(("https://", "http://")), link["url"])
        entries = {e["id"]: e for e in data["entries"]}
        self.assertIn("Zimbardo disputed his critique.", entries["3.4"]["explanation"])
        self.assertIn("NXIVM's leader, Keith Raniere, was convicted in 2019", entries["4.5d"]["explanation"])
        self.assertIn("justice.gov/usao-edny", json.dumps(entries["4.5d"]["links"]))
        self.assertIn("nprillinois.org", json.dumps(entries["4.5d"]["links"]))
        self.assertIn("Adequate RM650,000 and Enhanced RM1.3 million.", entries["7.5b"]["explanation"])
        pages = ideas.pages(data, date(2026, 12, 29), [], scrape.page)
        for name, page in pages.items():  # every link between the pages leads somewhere
            for href in re.findall(r'href="([^"#:]+\.html)"', page):
                target = href.removeprefix("../") if href.startswith("../") or "/" not in name else "ideas/" + href
                self.assertTrue(target == "index.html" or target in pages, f"{name}: {href}")

    def test_every_page_has_the_footer(self):
        data = ideas.load()
        for name, page in ideas.pages(data, date(2026, 12, 29), [], scrape.page).items():
            self.assertIn(FOOTER, page, name)

    def test_no_recent_reads_on_the_public_ideas_page(self):
        page = ideas.pages(ideas.load(), date(2026, 12, 29), [], scrape.page)["ideas.html"]
        self.assertNotIn("Recent reads", page)


class PublicEntryTests(unittest.TestCase):
    def test_4_5e_names_no_company_but_mobe_and_calls_claims_allegations(self):
        entry = next(e for e in ideas.load()["entries"] if e["id"] == "4.5e")
        text = json.dumps(entry, ensure_ascii=False)
        for name in ("Digital Altitude", "Ascend Ecom", "Ecommerce Empire Builders", "FBA Machine",
                     "Click Profit", "Growth Cave", "Air AI"):
            self.assertNotIn(name, text, name)
        self.assertIn("MOBE", text)
        self.assertIn("allegations", entry["explanation"])
        self.assertIn("cbsnews.com", json.dumps(entry["links"]))


if __name__ == "__main__":
    unittest.main()
