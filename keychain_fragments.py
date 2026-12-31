#!/usr/bin/env python3
"""
Password fragments - list the recurring word / number / symbol pieces in YOUR OWN
saved passwords, to jog your memory for forgotten password pieces.

It breaks each saved password into pieces (letters / digits / symbols) and writes
the UNIQUE pieces (most common first) to  keychain_fragments.txt .
It does NOT print or save whole passwords.

TWO WAYS TO RUN (on your own Mac):

  EASIEST - from an exported CSV (no repeated prompts):
     1. Open the "Passwords" app (or System Settings > Passwords).
     2. Menu (...) in the top-right  >  Export Passwords...  >  save a .csv
     3. Run:   python3 keychain_fragments.py ~/Downloads/Passwords.csv

  OR - straight from the login keychain (macOS asks permission PER ITEM):
     Run:   python3 keychain_fragments.py
     macOS will prompt for each item. "Always Allow" only covers that one item,
     so it keeps asking - the CSV way above avoids this entirely.

PRIVACY
  - The output still contains parts of your passwords. Keep it private, do NOT put
    it in a video, and delete keychain_fragments.txt (and the CSV) when done.
"""
import subprocess, re, collections, os, sys, csv

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keychain_fragments.txt")


def from_csv(path):
    pwds = []
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        rows = list(reader)
    if not rows:
        return pwds
    header = [h.strip().lower() for h in rows[0]]
    try:
        col = header.index("password")
    except ValueError:
        print("No 'Password' column found in the CSV header:", rows[0]); return pwds
    for r in rows[1:]:
        if len(r) > col and r[col]:
            pwds.append(r[col])
    return pwds


def from_keychain():
    try:
        input("Press Return to read your login keychain (Ctrl+C to cancel)... ")
    except KeyboardInterrupt:
        print("\ncancelled"); return []
    try:
        p = subprocess.run(["security", "dump-keychain", "-d"], capture_output=True, text=True)
    except FileNotFoundError:
        print("This only runs on macOS (the 'security' tool is missing)."); return []
    return [m.group(1) for m in re.finditer(r'^\s*data:\s*"(.*)"\s*$', p.stdout, re.M)]


def main():
    print(__doc__)
    args = [a for a in sys.argv[1:] if a]
    use_keychain = "--keychain" in args
    csv_args = [a for a in args if a != "--keychain"]
    if csv_args:
        path = os.path.expanduser(csv_args[0].strip().strip("'\""))
        if not os.path.exists(path):
            print("File not found:", path); return
        pwds = from_csv(path)
    elif use_keychain:
        pwds = from_keychain()
    else:
        print(">>> No CSV file given, so nothing was read (the keychain was NOT touched).")
        print(">>> Export your passwords to a CSV, then run:")
        print(">>>     python3 keychain_fragments.py /path/to/Passwords.csv")
        print(">>> (Only if you really want the per-item keychain prompts, add --keychain.)")
        return
    pwds = [pw for pw in pwds if pw and pw != "<NULL>"]
    if not pwds:
        print("No passwords read."); return

    words, nums, syms = collections.Counter(), collections.Counter(), collections.Counter()
    for pw in pwds:
        for t in re.findall(r"[A-Za-z]+", pw):
            words[t] += 1
        for t in re.findall(r"[0-9]+", pw):
            nums[t] += 1
        for t in re.findall(r"[^A-Za-z0-9]+", pw):
            syms[t] += 1

    def block(title, counter, limit=300):
        lines = ["", "## %s (most common first)" % title]
        for tok, n in counter.most_common(limit):
            lines.append("%4d  %s" % (n, tok))
        return "\n".join(lines)

    report = ("Password fragments - PRIVATE, delete when done\n"
              "Read from %d saved passwords. Whole passwords are NOT shown.\n" % len(pwds))
    report += block("WORDS", words) + "\n" + block("NUMBERS", nums) + "\n" + block("SYMBOLS", syms)
    with open(OUT, "w") as f:
        f.write(report + "\n")
    print("\nDone. %d passwords scanned. Fragments written to:\n  %s" % (len(pwds), OUT))
    print("Pick the pieces you recognise, paste them into the Disk Unlocker slots,")
    print("then DELETE this file (and the CSV) when finished.")


if __name__ == "__main__":
    main()
