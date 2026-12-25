# Password Strength and Security Advisor (Major Project)

A Flask web application with five parts:
1. **Advanced password analysis** - entropy, Shannon entropy, 17 pattern checks, attack simulation.
2. **Visual dashboard** - four Chart.js charts (attack types, characters, security profile, 10-year forecast).
3. **Leaked-password check** - compares against an imported wordlist such as RockYou (stored as SHA-1 hashes).
4. **Zero-knowledge vault** - passwords are encrypted in the browser with AES-256-GCM. The server never sees the master password.
5. **Password generator** - random or passphrase, made in the browser with a secure random source.
6. **My vault health** - weak, medium, strong and reused counts, calculated in the browser after unlocking.
7. **Our team page** - team photos and details, managed by the admin (Dashboard > Manage team).
8. **Admin dashboard** and a **secret message** tool (AES-256-GCM).

## Run
    pip install -r requirements.txt
    python app.py          # open http://127.0.0.1:5000 (use localhost, the vault needs it)

Default admin: `admin` / `Admin@12345`. Set `ADMIN_USER` and `ADMIN_PASS` before the first run to change it
(delete `advisor.db` to reset). The charts load Chart.js from the internet.

## Import the RockYou list (optional but recommended)
    python tools/import_wordlist.py path/to/rockyou.txt
This fills the leaked-password table and trains the pattern model on the first 300,000 passwords.
Restart the app afterwards. Without it, the check uses only the small built-in list.

## Add team photos and details
1. Log in as admin, open **Dashboard > Manage team**.
2. Fill in role, enrollment number, email, GitHub, LinkedIn and bio. Upload a PNG, JPG or WEBP photo (max 2 MB).
3. Open **Our team** in the menu to see the result. Members without a photo show their initials.

## Test
    python -m pytest tests

## Files
| File | Job |
|---|---|
| `analyzer.py` | Entropy, 17 pattern checks, attack simulation, forecast, chart data |
| `ngram_model.py` | Character trigram model trained on leaked passwords (machine learning) |
| `recommend.py` | Makes stronger, memorable password suggestions |
| `secret_box.py` | AES-256-GCM for the secret message tool |
| `database.py` | SQLite tables: admin, common_password, dataset_update, usage_log, user_account, vault_item, leaked_password |
| `static/strength.js` | Browser-side strength estimate and secure password generator |
| `app.py` | Routes, admin login, vault API, CSRF check, login rate limit |
| `tools/import_wordlist.py` | Loads a wordlist into the database |
| `templates/`, `static/` | Pages and styling |

## How the zero-knowledge vault works
1. In the browser, PBKDF2-SHA256 (250,000 rounds) turns the master password plus a random salt into two keys.
2. One key encrypts each item with AES-256-GCM. The other becomes a login token.
3. The server stores only a hash of the token and the encrypted items.
4. Strength checks inside the vault run in the browser, so saved passwords never reach the server in plain text.
5. A forgotten master password cannot be recovered.

Note: the main **Check password** page sends the typed password to the server for analysis. It is not saved, only the strength result and length are logged.

## How scoring works
- Entropy = length x log2(character pool size). Each pattern found removes 3 to 15 bits.
- Score = remaining entropy, capped at 100. Weak < 40, Medium 40-69, Strong >= 70.
- A listed (common or leaked) password is capped at a score of 10.
- Attack speeds: online 100/s, slow hash 10,000/s, fast hash on GPU 10 billion/s.
- Forecast assumes cracking hardware doubles in speed every 2 years.
