"""Printable ASCII run summary."""

import re
from collections import Counter


def string_summary(data, min_length=6, limit=25):
    if min_length < 3:
        raise ValueError("min_length must be at least 3")
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_length).encode("ascii") + rb",}")
    runs = pattern.findall(data)
    counts = Counter(run.decode("ascii", "replace") for run in runs)
    ranked = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
    return {
        "min_length": min_length,
        "total_runs": len(runs),
        "unique_runs": len(counts),
        "top": [
            {"value": value[:160], "count": count}
            for value, count in ranked[:limit]
        ],
    }
