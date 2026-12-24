#!/usr/bin/env bash
# ci-docs-only.sh: is the short round enough for this pull request? Says "true" or "false", for ci.yml: for "true" only the
# documentation's tests run (tests/run-parallel.py --docs), and the check that the version agrees everywhere. Enough it is when
# - it changes only documentation (docs/, a top-level *.md), or
# - beside that only the version's number (a release), and the code it stands on had every test already: main at that commit, or
#   the pull request that main took last, when main had nothing that this one did not have. Two changes that met on main for the
#   first time are not that: the release's own round is then the first one that has both.
# It says "false" whenever that is not sure: GitHub gave no answer, no file is changed, or the pull request asks for every check
# with the label full-ci or with "[full ci]" in its title.
#   PR=123 GITHUB_REPOSITORY=owner/name GITHUB_SHA=... GH_TOKEN=... tools/ci-docs-only.sh
#   tools/ci-docs-only.sh --files < FILE      what is changed: "docs", "version" or "code" (tests/test_ci_docs_only.py), from
#                                             lines "F PATH" and, for a file that is no documentation, "P" and each changed line
set -uo pipefail

changed() {
    awk '/^F / { n++; f = substr($0, 3)
                 if (f ~ /^(docs\/.|[^\/]+\.md$)/) next
                 if (f == "kiwi.manifest" || f == "lib/kiwiserver/__init__.py") version++; else code++
                 next }
         /^P / { if ($0 !~ /^P [-+]VERSION(=[0-9.]+| = "[0-9.]+")$/) code++; next }
         NF { code++ }
         END { print (!n || code) ? "code" : version ? "version" : "docs" }'
}

if [[ ${1:-} == --files ]]; then changed; exit 0; fi

repo=repos/$GITHUB_REPOSITORY
all_tests_passed() {        # COMMIT: a run of ci.yml for it is green, and each of its jobs ran the unit tests (a short round ran none)
    local run
    for run in $(gh api "$repo/actions/workflows/ci.yml/runs?head_sha=$1&status=success" -q '.workflow_runs[].id' 2>/dev/null); do
        [[ $(gh api "$repo/actions/runs/$run/jobs?per_page=100" -q '[.jobs[] | any(.steps[]; (.name | startswith("unit tests")) and
            .conclusion == "success")] | length > 0 and all' 2>/dev/null) == true ]] && return 0
    done
    return 1
}
base_is_tested() {          # the commit of main that this pull request was merged with, for its checks
    local main before last
    main=$(gh api "$repo/commits/$GITHUB_SHA" -q '.parents[0].sha' 2>/dev/null) && [[ -n $main ]] || return 1
    all_tests_passed "$main" && return 0
    read -r before last < <(gh api "$repo/commits/$main" -q 'select(.parents | length == 2) | [.parents[].sha] | join(" ")' 2>/dev/null)
    [[ -n ${last:-} ]] || return 1
    # (all of main was in it: what its checks ran is what main is now)
    [[ $(gh api "$repo/compare/$before...$last" -q .behind_by 2>/dev/null) == 0 ]] && all_tests_passed "$last"
}

# asked now, not read from the event: a label put on later counts when the run is started again
asked=$(gh api "$repo/pulls/$PR" -q '.title, .labels[].name' 2>/dev/null) || { echo false; exit 0; }
if grep -qixF 'full-ci' <<<"$asked" || grep -qiF '[full ci]' <<<"$asked"; then echo false; exit 0; fi
# (a renamed file counts under both names: one moved into docs/ left another place. A patch that GitHub leaves out is code)
files=$(gh api --paginate "$repo/pulls/$PR/files" -q '.[] | "F \(.filename)", (.previous_filename // empty | "F \(.)"),
    (select(.filename | test("^docs/.|^[^/]+\\.md$") | not) | .patch // "-?" | split("\n")[] | select(test("^[-+]")) | "P \(.)")' 2>/dev/null) \
    || { echo false; exit 0; }
case $(changed <<<"$files") in
    docs) echo true ;;
    version) if base_is_tested; then echo true; else echo false; fi ;;
    *) echo false ;;
esac
