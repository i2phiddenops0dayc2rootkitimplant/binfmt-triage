"""JSON and Markdown rendering for triage reports."""

import json


def _cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def to_json(report):
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def to_markdown(report):
    file_info = report["file"]
    lines = [
        "# Static triage report",
        "",
        "- File: %s" % file_info["name"],
        "- SHA-256: %s" % file_info["sha256"],
        "- Size: %d bytes" % file_info["size_bytes"],
        "- Format: %s" % report["format"],
        "- Architecture: %s (%s-bit, %s endian)" % (
            report["architecture"], report["bitness"], report["byte_order"]
        ),
        "- Type: %s" % report["file_type"],
        "- Entry point: %s" % report["entry_point"],
        "- Whole-file entropy: %s" % file_info["entropy"],
        "",
        "## Sections",
        "",
        "| Index | Name | Type | Offset | Size | Entropy |",
        "| ---: | --- | --- | ---: | ---: | ---: |",
    ]
    for section in report["sections"]:
        lines.append(
            "| %d | %s | %s | %d | %d | %s |"
            % (
                section["index"],
                _cell(section["name"]),
                _cell(section["type"]),
                section["offset"],
                section["size"],
                section["entropy"],
            )
        )

    lines.extend(["", "## Symbols", ""])
    if report["symbols"]:
        for group in report["symbols"]:
            lines.append(
                "- %s: %d entries, %d undefined" % (
                    group["section"], group["entries"], group["undefined"]
                )
            )
            for symbol in group["sample"]:
                lines.append(
                    "  - %s (%s %s%s)"
                    % (
                        symbol["name"],
                        symbol["binding"],
                        symbol["type"],
                        ", undefined" if symbol["undefined"] else "",
                    )
                )
    else:
        lines.append("- No ELF symbol table was parsed.")

    lines.extend(["", "## Imports", ""])
    if report["imports"]:
        for group in report["imports"]:
            lines.append("- %s: %d imported symbols" % (group["dll"], group["symbol_count"]))
            for symbol in group["symbols"]:
                lines.append("  - %s" % symbol)
    else:
        lines.append("- No PE import directory was parsed.")

    lines.extend(["", "## Printable strings", ""])
    lines.append("- Runs found: %d (unique: %d, minimum length: %d)" % (
        report["strings"]["total_runs"],
        report["strings"]["unique_runs"],
        report["strings"]["min_length"],
    ))
    for item in report["strings"]["top"]:
        lines.append("- %s x%d" % (json.dumps(item["value"]), item["count"]))

    lines.extend(["", "## Heuristics", ""])
    for finding in report["heuristics"]:
        lines.append("- [%s] %s: %s" % (
            finding["severity"].upper(), finding["id"], finding["detail"]
        ))

    if report["notes"]:
        lines.extend(["", "## Parser notes", ""])
        for note in report["notes"]:
            lines.append("- %s" % note)

    lines.extend(["", "## Limitations", ""])
    for limitation in report["limitations"]:
        lines.append("- %s" % limitation)
    return "\n".join(lines) + "\n"
