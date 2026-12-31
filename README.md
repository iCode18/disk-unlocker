# Disk / File Password Unlocker

Recover a **forgotten password for a file you own**. You give the word/number
pieces you remember; it builds every combination and tries them. Nothing is
uploaded — everything runs locally.

> For files you own. Only you can unlock your own data.

## Two tools

### 1. `index.html` — works everywhere (Windows, Mac, Linux)
A single portable web page for **encrypted PDF and ZIP**. Open it in any browser,
pick your file, enter the pieces you remember, press Start. The file never leaves
your device. (Needs an internet connection the first time, to load the PDF/ZIP
libraries from a CDN.)

**Host it for free:** drop `index.html` on GitHub Pages / Netlify / Cloudflare
Pages, or just open the file locally in a browser.

### 2. `disk_unlocker.py` — macOS only
For **Mac disk images** (`.dmg`, `.sparseimage`, `.sparsebundle`), which a browser
can't open. Requires `python3` (pre-installed on most Macs).
```bash
python3 disk_unlocker.py
```
Then open the link it prints. `keychain_fragments.py` helps you gather candidate
pieces from your own exported passwords.

## Privacy
`unlocker_state.json`, exported CSVs and `keychain_fragments.txt` can contain real
passwords — they are git-ignored. Never commit or share them.

## License
MIT
