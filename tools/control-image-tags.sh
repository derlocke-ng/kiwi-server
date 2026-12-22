#!/usr/bin/env bash
# control-image-tags.sh: which tags the control image of this commit gets (.github/workflows/control-image.yml), as
# lines for $GITHUB_OUTPUT: version, revision, tags (one line, with commas). EVENT: the workflow's event; IMAGE: the image.
#   a commit of main that brings a new VERSION (a release)   :VERSION, :MAJOR and :main
#   any other commit of main                                  :main
#   the weekly run, which stands on the newest release's tag  :MAJOR (that release with this week's Debian packages)
# Control nodes follow :MAJOR: it holds a release's code, always.
set -euo pipefail
v=$(sed -n 's/^VERSION=//p' kiwi.manifest)
[[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "no VERSION in kiwi.manifest" >&2; exit 1; }
before=$(git show 'HEAD^1:kiwi.manifest' 2>/dev/null | sed -n 's/^VERSION=//p' || true)
case ${EVENT:-push} in
    schedule) tags=$IMAGE:${v%%.*} ;;
    push) if [[ -n $before && $before != "$v" ]]; then tags=$IMAGE:$v,$IMAGE:${v%%.*},$IMAGE:main; else tags=$IMAGE:main; fi ;;
    *) tags=$IMAGE:main ;;
esac
printf 'version=%s\nrevision=%s\ntags=%s\n' "$v" "$(git rev-parse HEAD)" "$tags"
