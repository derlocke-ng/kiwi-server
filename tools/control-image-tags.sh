#!/usr/bin/env bash
# control-image-tags.sh: which tags the control image of this commit gets (.github/workflows/control-image.yml), as
# lines for $GITHUB_OUTPUT: version, revision, tags (one line, with commas). EVENT: the workflow's event; IMAGE: the image.
#   a commit of main that brings a new VERSION (a release)   :VERSION, :MAJOR and :main
#   any other commit of main                                  :main
#   the weekly run, which stands on the newest release's tag  :VERSION and :MAJOR (that release on this week's packages)
# A control node's unit names :VERSION, always (cli.py, Renderer.bundle); :MAJOR is for whoever starts one by hand. Both
# hold a release's code only, and both are pushed together: the two names of a release are one image at any time. Until
# 22 Dec 2026 the weekly run pushed :MAJOR alone: a second image of the release, and a control node whose unit named
# :MAJOR after its own update and :VERSION after every other apply went from one to the other, restarting each time.
set -euo pipefail
v=$(sed -n 's/^VERSION=//p' kiwi.manifest)
[[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "no VERSION in kiwi.manifest" >&2; exit 1; }
before=$(git show 'HEAD^1:kiwi.manifest' 2>/dev/null | sed -n 's/^VERSION=//p' || true)
case ${EVENT:-push} in
    schedule) tags=$IMAGE:$v,$IMAGE:${v%%.*} ;;
    push) if [[ -n $before && $before != "$v" ]]; then tags=$IMAGE:$v,$IMAGE:${v%%.*},$IMAGE:main; else tags=$IMAGE:main; fi ;;
    *) tags=$IMAGE:main ;;
esac
printf 'version=%s\nrevision=%s\ntags=%s\n' "$v" "$(git rev-parse HEAD)" "$tags"
