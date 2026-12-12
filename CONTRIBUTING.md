# Contributing

Thanks for looking. memscan is small on purpose: one package, standard library only, no network in the scanner.

## Before you start

- **A security problem?** Do not open an issue. See [SECURITY.md](SECURITY.md).
- **A prompt-injection phrasing the rules miss, or a false positive?** Open an issue with the smallest file that shows it. These are welcome.
- **A new feature?** Open an issue first, so we can agree on the shape before you write it.

## Working on the code

```bash
python3 -m pip install --require-hashes -r requirements-dev.txt   # pinned, hash-checked tooling
python3 -m unittest discover -s tests
ruff check src tests examples site team && ruff format --check src tests examples site team
mypy && MYPYPATH=src mypy --strict site/build.py site/server.py && MYPYPATH=src:team mypy --strict team/memscan_team
```

CI runs the same commands on Linux, macOS and Windows with Python 3.11 to 3.14.

## What a change needs

- **A test that fails without it.** Bug fixes get a regression test; new rules get a positive and a negative case.
- **No dependencies.** The package installs nothing but itself.
- **Bounded patterns.** Every regular expression must run in linear time on hostile input; `tests/test_performance.py` checks each detector.
- **No hidden characters or real-looking secrets in source.** Write invisible characters as `\u` escapes and build fake credentials at runtime, as the existing tests do.
- **Stable rule IDs.** A rule's meaning does not change within a major version. Add a new ID instead.
- **Docs that match.** If you change a command, a flag, a message people will see or a file memscan reads, update the README and `site/src/pages/docs.html`. The command and rules pages are generated.
- **A changelog line** under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).

## The demo files

`examples/make_demo.py` generates deliberately poisoned agent files into a temp directory. They are never committed, because coding agents load `CLAUDE.md` and rules files automatically. Please keep it that way in tests and examples.
