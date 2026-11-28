"""Small byte-measurement helpers."""

import math
from collections import Counter


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = -sum((count / total) * math.log2(count / total) for count in counts.values())
    return round(entropy, 4)
