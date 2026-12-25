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
  daily at 06:43 Malaysia time, on each push to `main`, and on demand.
- **Watchlist:** edit `watchlist.json`. Names and aliases match whole words, ignoring
  case, in the KEV vendor, product and vulnerability name.
- **Feeds:** edit `FEEDS` in `scrape.py`.
- **Periods:** "Watchlist" covers 30 days, new CVEs 7 days. Headline sections have
  their own limits in `LIMITS` in `news.py`.
- **Headline filters:** topic filters, per-source caps and duplicate removal are in `news.py`.
