"""A small machine-learning model: a character trigram language model.

It learns which character sequences are common in real leaked passwords. A password
that the model finds very predictable is flagged. It is a trained statistical model,
not a deep neural network, and it only becomes useful after training on a big wordlist.
"""
import math
from collections import defaultdict

ALPHABET = 96          # approx. printable characters
MIN_TRAINING = 10_000  # below this the model is not trusted


class NGramModel:
    def __init__(self):
        self.tri, self.ctx, self.size = defaultdict(int), defaultdict(int), 0

    def train(self, words):
        for w in words:
            s = "^^" + w.lower() + "$"
            for i in range(len(s) - 2):
                self.tri[s[i:i + 3]] += 1
                self.ctx[s[i:i + 2]] += 1
            self.size += 1

    @property
    def ready(self):
        return self.size >= MIN_TRAINING

    def bits_per_char(self, pw):
        s = "^^" + pw.lower() + "$"
        total = 0.0
        for i in range(len(s) - 2):
            p = (self.tri.get(s[i:i + 3], 0) + 0.1) / (self.ctx.get(s[i:i + 2], 0) + 0.1 * ALPHABET)
            total -= math.log2(p)
        return total / (len(s) - 2)

    def assess(self, pw):
        if not self.ready:
            return {"trained": False, "flag": False,
                    "note": f"Model not trained yet ({self.size} words). Import a large wordlist to enable it."}
        ratio = self.bits_per_char(pw) / math.log2(ALPHABET)
        flag = ratio < 0.65
        return {"trained": True, "flag": flag, "predictability": round((1 - ratio) * 100),
                "note": "Follows letter patterns common in leaked passwords." if flag
                else "Letter patterns look unusual compared with leaked passwords."}
