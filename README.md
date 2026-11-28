# binfmt-triage

`binfmt-triage` is a read-only static triage CLI for ELF and PE files. It computes a SHA-256 digest, identifies format and architecture, walks section tables, extracts symbol or import names when the relevant tables are present, summarizes printable ASCII runs, and measures entropy per section. A small heuristic layer reports observations that often appear in packed or stripped files.

The tool reads bytes and never executes the analyzed file. Every input and output path must resolve inside the directory supplied with `--root`; this includes paths reached through symlinks.

## Features

- ELF32 and ELF64 parsing, little or big endian, with extended section count support
- PE32 and PE32+ parsing with section table and import directory walking
- SHA-256, whole-file entropy, and Shannon entropy for each populated section
- Printable ASCII run counts with bounded samples
- ELF symbol and PE import extraction without loading the file
- Heuristics for packer-style section names, dense sections, and missing symbols
- JSON and Markdown reports on stdout or to a bounded output path

## Install

Python 3.8 or newer is the only requirement. No third-party packages are used.

```
git clone <repository-url> binfmt-triage
cd binfmt-triage
python3 triage.py --help
```

## Usage

```
python3 triage.py FILE --root DIR [--format json|markdown] [--output PATH]
```

Bound the command to the directory that holds the sample:

```
python3 examples/build_fixture.py
python3 triage.py examples/minimal.elf --root examples --format markdown
```

A short JSON invocation:

```
python3 triage.py examples/minimal.elf --root examples --format json --max-items 10
```

Exit codes are `0` for a successful report, `1` for a parse or input failure, and `2` for usage or path containment errors.

## Report shape

JSON reports include `schema_version`, `tool`, `version`, `file`, `format`, architecture fields, `sections`, `symbols`, `imports`, `strings`, `heuristics`, `notes`, and `limitations`. Markdown reports render the same information in a compact human-readable layout.

## Tests

```
python3 -m unittest discover -s tests
```

The tests construct small ELF and PE byte sequences in a temporary directory, then call the parser functions and the CLI. No external files are fetched.

## Limitations

- No disassembly, decompilation, control-flow analysis, emulation, or sandbox run.
- Import and symbol extraction covers common layouts only; unusual linkers or heavy obfuscation may yield no names.
- Entropy and packer findings are heuristic observations, not proof of malicious intent.
- Packed sections may hide code that cannot be described from section bytes alone.
- Inputs larger than 128 MiB are rejected before parsing.
- Resource and relocation tables are reported by section metadata only, not fully decoded.

## License

MIT. See `LICENSE`.
