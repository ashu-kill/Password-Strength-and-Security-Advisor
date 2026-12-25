"""Suggest stronger passwords that are still easy to remember."""
import secrets

WORDS = ("river lamp tiger cloud maple orbit piano ember coral harbor falcon quartz meadow "
         "lantern glacier copper velvet thunder cactus pebble saffron comet willow anchor "
         "marble sparrow ginger harvest jungle kettle mango nebula oyster pepper rocket "
         "summit timber violet walnut yonder zephyr bamboo candle dragon forest island").split()
SYMBOLS = "!@#$%&*?"


def passphrase():
    words = [secrets.choice(WORDS).capitalize() for _ in range(3)]
    return "-".join(words) + str(secrets.randbelow(90) + 10) + secrets.choice(SYMBOLS)


def word_mix():
    return (secrets.choice(WORDS) + secrets.choice(SYMBOLS) + secrets.choice(WORDS).upper()
            + str(secrets.randbelow(900) + 100))


def hardened(pw):
    base = "".join(c for c in pw if c.isalpha())[:6] or secrets.choice(WORDS)
    base = "".join(c.upper() if secrets.randbelow(2) else c.lower() for c in base)
    return (base + secrets.choice(SYMBOLS) + secrets.choice(WORDS)[:4] + str(secrets.randbelow(9000) + 1000)
            + secrets.choice(SYMBOLS))


def suggest(pw):
    return [("Passphrase of three words", passphrase()),
            ("Two words with a symbol", word_mix()),
            ("Your letters, hardened", hardened(pw))]
