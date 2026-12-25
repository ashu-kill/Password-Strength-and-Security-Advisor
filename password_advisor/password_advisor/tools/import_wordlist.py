"""Load a leaked-password list (for example rockyou.txt) into the database.

Usage:  python tools/import_wordlist.py path/to/rockyou.txt
Passwords are stored only as SHA-1 hashes. The first 300,000 are also saved to
data/training_sample.txt so the pattern model can learn from them.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import analyzer, database  # noqa: E402

TRAIN_LIMIT = 300_000


def main(path):
    database.init_db()
    batch, total = [], 0
    sample = open(Path(analyzer.BASE_DIR) / "data" / "training_sample.txt", "w", encoding="utf-8")
    with database.connect() as db, open(path, encoding="latin-1") as f:
        for line in f:
            word = line.rstrip("\r\n")
            if not word:
                continue
            if total < TRAIN_LIMIT:
                sample.write(word + "\n")
            batch.append((analyzer.sha1_hex(word),))
            total += 1
            if len(batch) >= 100_000:
                db.executemany("INSERT OR IGNORE INTO leaked_password (sha1) VALUES (?)", batch)
                db.commit()
                batch = []
                print(f"{total:,} read...")
        if batch:
            db.executemany("INSERT OR IGNORE INTO leaked_password (sha1) VALUES (?)", batch)
    sample.close()
    print(f"Done. {total:,} passwords imported.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python tools/import_wordlist.py path/to/rockyou.txt")
    main(sys.argv[1])
