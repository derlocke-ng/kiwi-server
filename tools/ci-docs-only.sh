#!/usr/bin/env bash
# ci-docs-only.sh: does this pull request change only documentation (docs/, a top-level *.md)? Says "true" or "false",
# for ci.yml: for "true" only the documentation's tests run (tests/run-parallel.py --docs). It says "false" whenever
# that is not sure: GitHub gave no answer, no file is changed, or the pull request asks for every check with the
# label full-ci or with "[full ci]" in its title.
#   PR=123 GITHUB_REPOSITORY=owner/name GH_TOKEN=... tools/ci-docs-only.sh
#   tools/ci-docs-only.sh --paths < FILE      the same for paths given one per line (tests/test_ci_docs_only.py)
set -uo pipefail

only_docs() {       # paths on stdin: 0 when there is one at least and each is documentation
    awk 'NF { n++; if ($0 !~ /^(docs\/.|[^\/]+\.md$)/) other++ } END { exit !(n > 0 && other == 0) }'
}

if [[ ${1:-} == --paths ]]; then
    if only_docs; then echo true; else echo false; fi
    exit 0
fi
# asked now, not read from the event: a label put on later counts when the run is started again
asked=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$PR" -q '.title, .labels[].name' 2>/dev/null) || { echo false; exit 0; }
if grep -qixF 'full-ci' <<<"$asked" || grep -qiF '[full ci]' <<<"$asked"; then echo false; exit 0; fi
# (a renamed file counts under both names: one moved into docs/ left another place)
paths=$(gh api --paginate "repos/$GITHUB_REPOSITORY/pulls/$PR/files" -q '.[] | .filename, (.previous_filename // empty)' 2>/dev/null) \
    || { echo false; exit 0; }
if only_docs <<<"$paths"; then echo true; else echo false; fi
