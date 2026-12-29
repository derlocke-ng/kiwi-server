# Development

## Tests

CI runs on every push:

- every rendered script is shellchecked
- every Butane config is validated with `butane --strict`
- every preset's compose file is checked with `docker compose config`
- the Debian ISO rebuild runs against a mock netinst
- `apply`, `status` and `enroll` run against fake SSH runners
- the version agrees in `kiwi.manifest`, `lib/kiwiserver/__init__.py` and
  the top of the CHANGELOG (`tests/check-version.sh`)

The app is started and every place in it opened (`tests/test_app_starts.py`)
for every change of `main`. A pull request runs that walk only when it
changes `gui/`, `lib/kiwiserver/ui*.py` or the walk itself. For a pull request
that changes what the app calls and not the app, start it by hand; its result
shows with the pull request's other checks:

```bash
gh workflow run app.yml --ref BRANCH
```

Locally:

```bash
python3 tests/run-parallel.py              # every test, one process per core
python3 -m unittest discover -s tests -v   # one after the other, each test named
bash tests/cli.sh
```

A pull request that changes only `docs/` and top-level `*.md` files runs the
tests that read them (`python3 tests/run-parallel.py --docs`) and the version
check, not the whole suite. So does one that also changes the version's number,
a release, when the code it stands on passed the whole suite already
(`tools/ci-docs-only.sh`). A test that reads the documentation is named in
`DOCS_TESTS` in `tests/run-parallel.py`; a run of every test fails when one is
missing there. To run every check for such a pull request, give it the label
`full-ci` or put `[full ci]` into its title, and start its checks again.

CI runs the suite in parts, each on a runner of its own
(`KIWI_TEST_PART=2/3`), and deals the tests out by the seconds they took.
When the parts end far apart, measure anew from finished runs:
`python3 tools/ci-times.py RUN` writes `tests/times.json`.

What the suite cannot prove is a machine that boots, installs and runs a
stack. [Testing on real hardware](testing-hardware.md) is the checklist for
that; the drills are in
[tests/drills/](https://github.com/derlocke-ng/kiwi-server/tree/main/tests/drills).

## kiwi-modules and kiwi-stack

The renderer and the machine side are repositories of their own:

- [kiwi-modules](https://github.com/derlocke-ng/kiwi-modules) renders one
  machine's stack from a machine file without a fleet file.
- [kiwi-stack](https://github.com/derlocke-ng/kiwi-stack) applies such a
  bundle (`sudo kiwi-stack apply DIR`).

This tree carries both as vendored copies pinned by release in `VENDORED`
(`tools/vendor.sh`, `--check` in CI). The stacks they produce are this
tree's, byte for byte (`tests/golden`). A change to them is made there,
released by tag, and vendored here with `tools/vendor.sh`.

Kiwi Server, the desktop app, uses the kit of
[kiwi-template](https://github.com/derlocke-ng/kiwi-template) (the window,
header and job strip that the GTK apps of Kiwi Network share) the same way: a
copy in `gui/kit/`, pinned as `kiwi-template=vX.Y.Z` in `VENDORED`. It is never
edited here.

The hosting providers besides netcup are the plug-ins of
[kiwi-providers](https://github.com/derlocke-ng/kiwi-providers): a copy in
`providers/`, pinned as `kiwi-providers=` with a tag or a whole commit.
`lib/kiwiserver/providers.py` loads them. Each request runs the plug-in's
program once, with the question and its login on standard input.

## Releases

Release notes:
[CHANGELOG.md](https://github.com/derlocke-ng/kiwi-server/blob/main/CHANGELOG.md).
