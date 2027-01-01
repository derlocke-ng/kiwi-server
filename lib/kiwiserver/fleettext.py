"""One value of the fleet file changed in its text, so that the comments around it stay.

A command that changes one thing (who may reach what, a hidden service) should not write the
whole file anew: a fleet file kept by hand is full of comments. `put` replaces or inserts the
lines of one key under a path and proves the result by reading it back: when the text is
laid out in a way this does not follow, it returns None and the caller writes the file from
its data (`form.Doc.dump`, comments lost).
"""
import copy

import yaml

from .access import _block


def _flow(value):
    # a plain word comes with YAML's end-of-document mark on a line of its own
    return yaml.safe_dump(value, default_flow_style=True, width=1000, sort_keys=False).replace("\n...", "").strip()


def _one(key, value, pad):
    """One key: a text of several lines as a block of its own (`|`), indented below the key, so that
    the lines stay inside the key's block; anything else on one line."""
    if isinstance(value, str) and "\n" in value.rstrip("\n") and all(l == l.rstrip() for l in value.splitlines()):
        style = "|" if value.endswith("\n") and not value.endswith("\n\n") else "|-" if not value.endswith("\n") else None
        if style:
            return ["%s%s: %s" % (pad, key, style)] + [(pad + "  " + l) if l else "" for l in value.rstrip("\n").split("\n")]
    return ["%s%s: %s" % (pad, key, _flow(value))]


def _lines(key, value, pad):
    """A key and its value: a mapping one level deep as a block, the rest on one line."""
    if isinstance(value, dict) and value:
        return [pad + "%s:" % key] + [x for k, v in value.items() for x in _one(k, v, pad + "  ")]
    return _one(key, value, pad)


def put(text, path, value):
    """`text` with the key at `path` (a list of keys) set to `value`, or None when this
    cannot be done in the text. The parent of the key must be a block that is there."""
    try:
        want = copy.deepcopy(yaml.safe_load(text))
        d = want
        for k in path[:-1]:
            d = d[k]
        if not isinstance(d, dict):
            return None
        d[path[-1]] = value
    except (yaml.YAMLError, KeyError, TypeError):
        return None
    lines = text.split("\n")
    at = _block(lines, list(path))
    if at:
        start, end, indent = at
        while end < len(lines) and lines[end].startswith(" " * indent + "- "):
            end += 1            # a list written as `- item` lines at the key's own indent belongs to it
        new = _lines(path[-1], value, " " * indent)
        head = lines[start]
        if "#" in head and len(new) == 1 and end == start + 1:      # a comment on its line stays there
            new[0] += "   " + head[head.index("#"):]
        out = lines[:start] + new + lines[end:]
    elif len(path) == 1:            # a new key at the top (clients:): at the end of the file
        body = text.rstrip("\n").split("\n") if text.strip() else []
        out = body + _lines(path[-1], value, "") + [""]
    else:
        parent = _block(lines, list(path[:-1]))
        if not parent or lines[parent[0]].split("#")[0].rstrip().split(":", 1)[1].strip():
            return None             # no such block, or the parent is written on one line
        start, end, indent = parent
        child = next((len(x) - len(x.lstrip()) for x in lines[start + 1:end] if x.strip() and not x.lstrip().startswith("#")),
                     indent + 2)
        out = lines[:end] + _lines(path[-1], value, " " * child) + lines[end:]
    out = "\n".join(out)
    try:
        return out if yaml.safe_load(out) == want else None
    except yaml.YAMLError:
        return None


def drop(text, path, *, keep_comment=False):
    """`text` without the key at `path` and its lines, or None when this cannot be done in the text
    (the last client gone: no `clients: {}` left behind)."""
    try:
        want = copy.deepcopy(yaml.safe_load(text))
        d = want
        for k in path[:-1]:
            d = d[k]
        if not isinstance(d, dict) or path[-1] not in d:
            return None
        del d[path[-1]]
    except (yaml.YAMLError, KeyError, TypeError):
        return None
    lines = text.split("\n")
    at = _block(lines, list(path))
    if not at:
        return None
    start, end, indent = at
    while end < len(lines) and lines[end].startswith(" " * indent + "- "):
        end += 1
    kept = []
    if keep_comment and "#" in lines[start]:
        kept.append(" " * indent + lines[start][lines[start].index("#"):])
    out = "\n".join(lines[:start] + kept + lines[end:])
    try:
        return out if yaml.safe_load(out) == want else None
    except yaml.YAMLError:
        return None


def change(text, path, value):
    """Keep comments when adding a setting or dropping a switch."""
    out = drop(text, path, keep_comment=True) if value is None else put(text, path, value)
    if out is not None:
        return out
    # A block without anything in it yet (`node:`) is written with its first setting.
    at = yaml.safe_load(text)
    for i, key in enumerate(path[:-1], 1):
        if not isinstance(at, dict) or key not in at:
            break
        at = at[key]
        if at is None and value is not None:
            for child in reversed(path[i:]):
                value = {child: value}
            return put(text, path[:i], value)
    # Missing blocks, quoted names and inline mappings can defeat the indentation lookup.
    # Locate the single entry in the original text so even comments inside braces stay.
    node = yaml.compose(text, Loader=yaml.SafeLoader)
    block = want = yaml.safe_load(text)
    for i, key in enumerate(path):
        if not isinstance(node, yaml.MappingNode):
            return None
        pair = next(((k, v) for k, v in node.value if k.value == key), None)
        if pair is None:
            if value is None:
                return None
            for child in reversed(path[i + 1:]):
                value = {child: value}
            block[key] = value
            at = node.start_mark
            if node.flow_style:
                pos = at.index + 1
                entry = _flow({key: value})[1:-1] + (", " if node.value else "")
            else:
                pos = at.index - at.column
                entry = "\n".join(_lines(key, value, " " * at.column)) + "\n"
            out = text[:pos] + entry + text[pos:]
            break
        if i == len(path) - 1 and value is None:
            del block[key]
            start, end = pair[0].start_mark.index, pair[1].end_mark.index
            rest = text[end:].lstrip()
            if node.flow_style and rest.startswith(","):
                end = len(text) - len(rest) + 1
            out = text[:start] + ("{}" if not block and not node.flow_style else "") + text[end:]
            break
        node, block = pair[1], block[key]
    try:
        return out if out is not None and yaml.safe_load(out) == want else None
    except yaml.YAMLError:
        return None
