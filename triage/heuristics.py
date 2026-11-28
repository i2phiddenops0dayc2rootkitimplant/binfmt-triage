"""Conservative static heuristics; findings are observations, not verdicts."""

from .entropy import shannon_entropy


def _section_size(section):
    return section.get("size", section.get("size_raw", 0))


def assess(info, file_info, strings):
    findings = []
    seen = set()

    def add(identifier, severity, detail):
        key = (identifier, detail)
        if key in seen:
            return
        seen.add(key)
        findings.append({"id": identifier, "severity": severity, "detail": detail})

    sections = info.get("sections", [])
    names = [str(section.get("name", "")).upper() for section in sections]
    packer_names = sorted({name for name in names if name.startswith("UPX")})
    if packer_names:
        add(
            "PACKER_SECTION_NAME",
            "high",
            "section names resemble a known packer: %s" % ", ".join(packer_names),
        )

    dense = [
        section for section in sections
        if section.get("entropy", 0.0) >= 7.2 and _section_size(section) >= 256
    ]
    if dense:
        listed = ", ".join(section["name"] for section in dense[:6])
        add(
            "HIGH_ENTROPY_SECTION",
            "medium",
            "entropy at or above 7.2 bits per byte in: %s" % listed,
        )

    if info.get("format") == "pe" and len(sections) <= 2:
        add(
            "LOW_SECTION_COUNT",
            "info",
            "PE declares %d section(s); unpacked builds usually expose more" % len(sections),
        )

    if info.get("format") == "elf" and not info.get("symbols") and file_info.get("entropy", 0.0) >= 7.0:
        add(
            "SYMBOL_TABLE_ABSENT_WITH_HIGH_ENTROPY",
            "medium",
            "no symbol table was parsed and whole-file entropy is high",
        )

    if strings.get("total_runs", 0) < 3 and file_info.get("size_bytes", 0) >= 8192:
        add(
            "FEW_PRINTABLE_STRINGS",
            "info",
            "fewer than three printable runs were found in a file of this size",
        )

    if not findings:
        add("NO_STRONG_HEURISTICS", "info", "no configured heuristic fired")
    return findings
