"""No module uses a name that nothing defines: what a merge without a conflict leaves behind (22 Dec 2026: Kiwi Server's
act "invites" still opened InvitesDialog, a class another branch had removed; Python says so only when it is pressed)."""
import ast
import builtins
import glob
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def lost(text):
    """[(line, name)] of the names a module reads and binds nowhere, in no scope of it."""
    tree = ast.parse(text)
    have = set(dir(builtins)) | {"__file__", "__name__", "__path__"}
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            have.add(n.name)
        elif isinstance(n, ast.arg):
            have.add(n.arg)
        elif isinstance(n, ast.alias):
            have.add((n.asname or n.name).split(".")[0])
        elif isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            have.add(n.id)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            have.add(n.name)
    return sorted((n.lineno, n.id) for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id not in have)


class TestLostNames(unittest.TestCase):
    def test_every_name_is_defined(self):
        files = sorted(glob.glob(os.path.join(ROOT, "lib", "kiwiserver", "**", "*.py"), recursive=True))
        self.assertGreater(len(files), 50)
        for path in files + [os.path.join(ROOT, "gui", "kiwi-server-gui")]:
            with self.subTest(os.path.relpath(path, ROOT)), open(path, encoding="utf-8") as fh:
                self.assertEqual(lost(fh.read()), [])

    def test_it_sees_one(self):
        self.assertEqual(lost("import os.path as p\ndef f(a):\n    try:\n        return p, a, Gone(a)\n    except OSError as e:\n        return e\n"),
                         [(4, "Gone")])


if __name__ == "__main__":
    unittest.main()
