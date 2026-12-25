"""Password analysis engine: entropy, 17 pattern checks, attack simulation, chart data."""
import hashlib
import math
import re
from pathlib import Path

BASE_DIR = Path(__file__).parent
GPU_RATE = 10_000_000_000      # offline fast hash (guesses per second)
SLOW_RATE = 10_000             # offline slow hash such as bcrypt
ONLINE_RATE = 100              # online guessing with rate limiting
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
                 "1qaz", "2wsx", "3edc", "4rfv", "qazwsx"]
LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o",
                      "$": "s", "5": "s", "7": "t", "+": "t", "8": "b"})
KEYWORDS = ("password", "passwd", "admin", "login", "welcome", "secret", "letmein", "qwerty")


def load_common_passwords():
    path = BASE_DIR / "data" / "common_passwords.txt"
    return {line.strip().lower() for line in path.read_text().splitlines() if line.strip()}


def sha1_hex(text):
    return hashlib.sha1(text.encode("utf-8")).hexdigest().upper()


# ---------- entropy ----------
def pool_size(pw):
    pool = 0
    if re.search(r"[a-z]", pw): pool += 26
    if re.search(r"[A-Z]", pw): pool += 26
    if re.search(r"[0-9]", pw): pool += 10
    if re.search(r"[^a-zA-Z0-9]", pw): pool += 33
    return pool


def entropy_bits(pw):
    pool = pool_size(pw)
    return len(pw) * math.log2(pool) if pool else 0.0


def shannon_per_char(pw):
    if not pw:
        return 0.0
    n = len(pw)
    return -sum((c / n) * math.log2(c / n) for c in (pw.count(ch) for ch in set(pw)))


def composition(pw):
    return {"Lowercase": sum(c.islower() for c in pw), "Uppercase": sum(c.isupper() for c in pw),
            "Digits": sum(c.isdigit() for c in pw),
            "Symbols": sum(not c.isalnum() for c in pw)}


# ---------- pattern engine ----------
def _run(chunk):
    low = chunk.lower()
    steps = {ord(low[i + 1]) - ord(low[i]) for i in range(len(low) - 1)}
    return steps in ({1}, {-1})


def _walk(chunk):
    low = chunk.lower()
    return any(low in row or low[::-1] in row for row in KEYBOARD_ROWS)


def find_patterns(pw, personal_words=(), common_set=frozenset()):
    """Return a list of (name, explanation, penalty_bits)."""
    out, low = [], pw.lower()
    plain = low.translate(LEET)
    if len(pw) < 8:
        out.append(("Too short", "fewer than 8 characters", 10))
    if re.search(r"(.)\1{2,}", pw):
        out.append(("Repeated characters", "the same character repeats (like aaa)", 8))
    if re.search(r"(.{2,4})\1", low):
        out.append(("Repeated block", "a short block repeats (like abcabc)", 10))
    if any(_run(pw[i:i + 4]) for i in range(len(pw) - 3)):
        out.append(("Sequence", "a straight run like abcd or 4321", 10))
    if any(_walk(pw[i:i + 4]) for i in range(len(pw) - 3)):
        out.append(("Keyboard walk", "neighbouring keys like qwer or 1qaz", 12))
    if re.search(r"(19|20)\d{2}", pw):
        out.append(("Year", "contains a year", 6))
    digits = re.sub(r"[./-]", "", pw)
    if re.search(r"(0[1-9]|[12]\d|3[01])(0[1-9]|1[0-2])(\d{2}|\d{4})", digits) and re.search(r"\d{6}", digits):
        out.append(("Date format", "looks like a date such as 01012000", 10))
    if re.fullmatch(r"\d{10}", pw):
        out.append(("Phone number", "looks like a 10-digit phone number", 10))
    if pw.isdigit():
        out.append(("Digits only", "only numbers", 8))
    elif pw.isalpha():
        out.append(("Letters only", "only letters", 4))
    if re.fullmatch(r"[A-Za-z]+\d{1,4}[!@#$%^&*]?", pw):
        out.append(("Word + digits", "a word followed by a few digits", 6))
    if re.fullmatch(r"[A-Z][a-z]+.*", pw) and not re.search(r"[A-Z]", pw[1:]):
        out.append(("Capital first", "only the first letter is capital", 3))
    if re.search(r"[!@#$%^&*?.]+$", pw) and re.match(r"[A-Za-z0-9]+", pw):
        out.append(("Symbol at the end", "symbols placed only at the end", 3))
    if any(k in plain for k in KEYWORDS):
        out.append(("Common keyword", "contains a keyword like password or admin", 15))
    elif plain != low and any(len(w) >= 4 and w in plain for w in common_set):
        out.append(("Leetspeak", "common word with letters swapped for symbols", 15))
    elif any(len(w) >= 5 and w in low for w in common_set if w.isalpha()):
        out.append(("Common word", "contains a very common password", 15))
    for w in personal_words:
        w = w.strip().lower()
        if len(w) >= 3 and w in plain:
            out.append(("Personal word", f"contains '{w}'", 15))
    return out


# ---------- attack simulation ----------
def seconds_to_crack(bits, rate):
    return (2 ** min(bits, 1000)) / 2 / rate


def humanize(seconds):
    if seconds < 1:
        return "instantly"
    years = seconds / 31_536_000
    if years > 1_000_000_000:
        return "more than a billion years"
    for name, size in (("year", 31_536_000), ("day", 86_400), ("hour", 3_600), ("minute", 60)):
        if seconds >= size:
            n = int(seconds / size)
            return f"{n:,} {name}{'s' if n != 1 else ''}"
    return f"{int(seconds)} seconds"


def crack_time(bits):
    return humanize(seconds_to_crack(bits, GPU_RATE)) if bits > 0 else "instantly"


def _log(seconds):
    return round(min(20.0, max(-2.0, math.log10(max(seconds, 0.01)))), 2)


def attack_vectors(raw_bits, eff_bits, listed):
    rows = [("Dictionary / leaked list", 0 if listed else 1e20),
            ("Online guessing", seconds_to_crack(eff_bits, ONLINE_RATE)),
            ("Offline, slow hash", seconds_to_crack(eff_bits, SLOW_RATE)),
            ("Pattern-based (GPU)", seconds_to_crack(eff_bits, GPU_RATE)),
            ("Brute force (GPU)", seconds_to_crack(raw_bits, GPU_RATE))]
    return [{"name": n, "time": "not in any list" if s == 1e20 else humanize(s), "log": _log(s)}
            for n, s in rows]


def forecast(eff_bits):
    """Assume cracking hardware doubles in speed every 2 years."""
    pts = []
    for year in range(0, 11):
        s = seconds_to_crack(eff_bits, GPU_RATE * 2 ** (year / 2))
        pts.append({"year": year, "log": _log(s), "time": humanize(s)})
    return pts


def radar(pw, bits, patterns, listed):
    classes = sum(1 for v in composition(pw).values() if v)
    return {"Length": round(min(len(pw) / 16, 1) * 100), "Variety": classes * 25,
            "Unpredictable": max(0, 100 - 20 * len(patterns)),
            "Not leaked": 0 if listed else 100, "Entropy": round(min(bits / 80, 1) * 100)}


def label_for(score):
    return "Weak" if score < 40 else "Medium" if score < 70 else "Strong"


def suggestions(pw, patterns, listed):
    tips = []
    if listed:
        tips.append("This password appears in a leaked or common list. Never use it again.")
    if len(pw) < 12: tips.append("Make it at least 12 characters long.")
    if not re.search(r"[A-Z]", pw): tips.append("Add an uppercase letter.")
    if not re.search(r"[a-z]", pw): tips.append("Add a lowercase letter.")
    if not re.search(r"[0-9]", pw): tips.append("Add a number.")
    if not re.search(r"[^a-zA-Z0-9]", pw): tips.append("Add a symbol such as ! @ # or $.")
    for name, why, _ in patterns:
        if name not in ("Too short", "Capital first", "Symbol at the end"):
            tips.append(f"Fix this pattern: {why}.")
    return tips or ["Good password. Use it for one account only and never reuse it."]


def analyze(pw, common_set, personal_words=(), leaked=False, model=None):
    if not pw:
        return None
    patterns = find_patterns(pw, personal_words, common_set)
    raw_bits = entropy_bits(pw)
    penalty = sum(p for _, _, p in patterns)
    ai = model.assess(pw) if model else None
    if ai and ai["flag"]:
        penalty += 10
    eff = max(0.0, raw_bits - penalty)
    listed = pw.lower() in common_set or leaked
    score = min(100, int(eff))
    if listed:
        score = min(score, 10)
        eff = min(eff, 5)
    return {
        "length": len(pw), "entropy": round(raw_bits, 1), "effective_entropy": round(eff, 1),
        "shannon": round(shannon_per_char(pw), 2), "score": score, "label": label_for(score),
        "crack_time": humanize(seconds_to_crack(eff, GPU_RATE)) if eff else "instantly",
        "is_common": pw.lower() in common_set, "leaked": leaked, "listed": listed,
        "patterns": [{"name": n, "why": w} for n, w, _ in patterns],
        "tips": suggestions(pw, patterns, listed), "ai": ai,
        "vectors": attack_vectors(raw_bits, eff, listed), "composition": composition(pw),
        "radar": radar(pw, raw_bits, patterns, listed), "forecast": forecast(eff),
    }
