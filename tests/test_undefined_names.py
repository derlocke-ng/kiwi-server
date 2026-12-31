"""A name that no import and no line gives: Python says so only when somebody runs that line. `rotate --porcelain` (Rotate keys in Kiwi
Server) and `control join --login` ended so, with a NameError (29 Dec 2026)."""
import ast
import builtins
import glob
import os
import symtable
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KNOWN = set(dir(builtins)) | {"__file__", "__path__", "__spec__"}


def inner(table):
    for t in table.get_children():
        yield t
        yield from inner(t)


def undefined(text, name="x"):
    """[(function, line, name)]: read as a global and given nowhere in the file."""
    module = symtable.symtable(text, name, "exec")
    given = KNOWN | {s.get_name() for s in module.get_symbols() if s.is_assigned() or s.is_imported() or s.is_namespace()}
    given |= {s.get_name() for t in inner(module) for s in t.get_symbols() if s.is_declared_global() and s.is_assigned()}
    return [(t.get_name(), t.get_lineno(), s.get_name()) for t in inner(module) for s in t.get_symbols()
            if s.is_global() and s.is_referenced() and s.get_name() not in given]


def twice(text):
    """[(function or class, line)]: given a second time in one file or class, so the first is never called again."""
    out = []

    def scope(body):
        seen = set()
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if n.name in seen and not n.decorator_list:
                    out.append((n.name, n.lineno))
                seen.add(n.name)
                if isinstance(n, ast.ClassDef):
                    scope(n.body)
    scope(ast.parse(text).body)
    return out


def covered(text):
    """[(class, name, line)]: self.NAME is set where the class has a method NAME, so that method cannot be called any more."""
    return [(c.name, n.attr, n.lineno) for c in ast.walk(ast.parse(text)) if isinstance(c, ast.ClassDef) for n in ast.walk(c)
            if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store) and getattr(n.value, "id", "") == "self"
            and n.attr in {f.name for f in c.body if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and not f.decorator_list}]


class TestUndefinedNames(unittest.TestCase):
    def test_no_method_is_covered_by_a_value(self):
        """The app's new banner had the name of a method: every machine's Settings ended in "'Banner' object is not callable"; only the walk
        through the app found it (31 Dec 2026)."""
        for path in [*glob.glob(os.path.join(ROOT, "lib", "**", "*.py"), recursive=True), os.path.join(ROOT, "gui", "kiwi-server-gui")]:
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(covered(fh.read()), [], path)
        self.assertEqual(covered("class A:\n    def __init__(self):\n        self.b = 1\n    def b(self): pass\n"), [("A", "b", 3)])

    def test_no_name_is_given_twice(self):
        """Two branches gave providers.py a function `called` each: git merged them without a word, and every install question broke
        (29 Dec 2026)."""
        for path in [*glob.glob(os.path.join(ROOT, "lib", "**", "*.py"), recursive=True), os.path.join(ROOT, "gui", "kiwi-server-gui"),
                     *glob.glob(os.path.join(ROOT, "tests", "test_*.py"))]:
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(twice(fh.read()), [], path)
        self.assertEqual(twice("def a(): pass\nclass B:\n    def c(self): pass\n    def c(self): pass\ndef a(): pass\n"), [("c", 4), ("a", 5)])

    def test_every_name_is_given(self):
        for path in [*glob.glob(os.path.join(ROOT, "lib", "**", "*.py"), recursive=True), os.path.join(ROOT, "gui", "kiwi-server-gui")]:
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(undefined(fh.read()), [], path)

    def test_it_sees_one(self):
        self.assertEqual(undefined("def a():\n    import os\n\ndef b():\n    return os.path\n"), [("b", 4, "os")])


if __name__ == "__main__":
    unittest.main()
