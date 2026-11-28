# Examples

The sample ELF file is a small hand-built fixture. It is not executable on every host and is only meant to exercise the parser.

Write the sample:

```
python3 examples/build_fixture.py
python3 examples/build_fixture.py --force
```

Inspect it as JSON:

```
python3 triage.py examples/minimal.elf --root examples --format json
```

Inspect it as Markdown:

```
python3 triage.py examples/minimal.elf --root examples --format markdown
```

Write a report inside the bounded directory:

```
python3 triage.py examples/minimal.elf --root examples --output examples/report.md --format markdown
```

The `--root` flag is mandatory. Any input or output path that resolves outside that directory is rejected before parsing or writing.
