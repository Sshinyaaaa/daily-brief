# daily-brief

A static page of newly exploited vulnerabilities and headlines. No backend, no API keys.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python scrape.py
.venv\Scripts\python -m unittest discover -s tests
```

The page is written to `site/index.html`. If every source fails, `scrape.py` exits
with code 1 and leaves the previous page as it was.

- **Deploy:** `.github/workflows/pages.yml` tests, builds and publishes to GitHub Pages
  at 06:43, 12:43, 18:43 and 23:43 Malaysia time, on each push to `main`, and on demand.
- **Watchlist:** edit `watchlist.json`. Names and aliases match whole words, ignoring
  case, in the KEV vendor, product and vulnerability name.
- **Feeds:** edit `FEEDS` in `scrape.py`.
- **Periods:** "Watchlist" covers 30 days, new CVEs 7 days. Headline sections have
  their own limits in `LIMITS` in `news.py`.
- **Football:** four groups. `football.py` holds the BBC and ESPN feeds and rules,
  `football.json` the clubs (update it each season). BBC and ESPN stories are never archived.
- **Headline filters:** topic filters, per-source caps and duplicate removal are in `news.py`.
- **Archive:** every build saves each dated headline (title, link, source, section, time)
  to one JSON file per Malaysia day, kept for 90 days on the `archive` branch. Locally it
  goes to `archive-data/`. If a saved file cannot be read, the build stops; fix or delete
  that file on the `archive` branch.
