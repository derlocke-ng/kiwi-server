"""What the page's routes do on the event loop, read from the code (backlog 547, 26 Dec 2026). The control node has one event
loop: a route that waits there for the network's lock, or for a long command, holds every request until it ends (/healthz,
the agents' reports, the page). A walk that only looked at `control.NAME(...)` in the routes themselves missed the helpers in
between (desk_install_put, accounts_act). This one follows every call it can name, through web.py's own functions, Control's
methods, the Store, and the functions of every module of kiwiserver, and says for each route what it reaches.

What counts:
  lock     waits for the network's lock (Control.lock: `with self.lock`, acquire/anyway/machines, not blocking=False)
  command  runs a command (subprocess.run/call/check_call/check_output/Popen, os.system)
A route on the loop (async def, a middleware, an exception handler) reaches neither, except in a thread. A thread of the
shared pool (run_in_threadpool, every plain `def` route) never reaches `lock`: those wait in the pool of their own
(web.py `in_turn`), so that the shared one is always there for /healthz, the reports and the reads."""
import ast
import os

LIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib", "kiwiserver")
HTTP = {"get", "post", "put", "delete", "patch", "api_route", "middleware", "exception_handler", "websocket"}
COMMANDS = {("subprocess", "run"), ("subprocess", "call"), ("subprocess", "check_call"), ("subprocess", "check_output"),
            ("subprocess", "Popen"), ("os", "system")}
THREADS = {"run_in_threadpool"}         # what runs its first argument in a thread
IN_A_THREAD = "in_a_thread"             # web.py's decorator: the whole route runs in a thread
CONTROLS = {"control", "c", "ctl"}        # names a Control goes by outside its class
LOCK_WAITS = {"acquire", "anyway", "machines"}


class Walk:
    def __init__(self, lib=LIB, sources=None):
        """`sources`: {module: text} instead of the files (the walk's own tests)."""
        if sources is None:
            sources = {f[:-3]: open(os.path.join(lib, f)).read() for f in sorted(os.listdir(lib)) if f.endswith(".py")}
        self.fns = {}           # (scope, name) -> [function nodes]; scope: "mod" or "mod.Class"
        self.where = {}         # node -> (module, class name or None)
        self.aliases = {}       # module -> {local name: module or (module, name)}
        self.routes = []        # (node, how): the page's routes, middlewares and handlers in web.py
        for mod, text in sources.items():
            tree = ast.parse(text)
            self.aliases[mod] = self._imports(tree)
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self._add(mod, None, node)
                    if mod == "web" and node.name == "make_app":
                        for inner in ast.walk(node):
                            if inner is not node and isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef)):
                                self._add(mod, None, inner)
                                if any(self._is_route(d) for d in inner.decorator_list):
                                    self.routes.append(inner)
                elif isinstance(node, ast.ClassDef):
                    for m in node.body:
                        if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            self._add(mod, node.name, m)
        self._memo = {}

    @staticmethod
    def _imports(tree):
        out = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    out[a.asname or a.name] = a.name
            elif isinstance(n, ast.ImportFrom):
                for a in n.names:
                    if n.level and not n.module:            # from . import cli as climod
                        out[a.asname or a.name] = a.name
                    elif n.level:                           # from .control import Control
                        out[a.asname or a.name] = (n.module, a.name)
        return out

    @staticmethod
    def _is_route(d):
        f = d.func if isinstance(d, ast.Call) else d
        return isinstance(f, ast.Attribute) and f.attr in HTTP and isinstance(f.value, ast.Name) and f.value.id == "app"

    def _add(self, mod, cls, node):
        self.fns.setdefault(mod + "." + cls if cls else mod, {}).setdefault(node.name, []).append(node)
        self.where[node] = (mod, cls)

    # ---- which functions a call names --------------------------------------------------------------------------------
    def callees(self, ref, mod, cls):
        """The function nodes an expression that names a function (a call's func, or what a thread is given) can be."""
        al = self.aliases.get(mod, {})
        if isinstance(ref, ast.Name):
            got = self.fns.get(mod, {}).get(ref.id, [])
            if not got and isinstance(al.get(ref.id), tuple):
                m, n = al[ref.id]
                got = self.fns.get(m, {}).get(n, [])
            return got
        if not isinstance(ref, ast.Attribute):
            return []
        v = ref.value
        if isinstance(v, ast.Name):
            if v.id == "self" and cls:
                return self.fns.get(mod + "." + cls, {}).get(ref.attr, [])
            if v.id in CONTROLS:
                return self.fns.get("control.Control", {}).get(ref.attr, [])
            target = al.get(v.id)
            if isinstance(target, str):
                return self.fns.get(target, {}).get(ref.attr, [])
            if isinstance(target, tuple):       # a class imported by name: its method
                return self.fns.get("%s.%s" % target, {}).get(ref.attr, [])
        if isinstance(v, ast.Attribute) and v.attr == "store" and isinstance(v.value, ast.Name) and \
                (v.value.id in CONTROLS or v.value.id == "self"):
            return self.fns.get("store.Store", {}).get(ref.attr, [])
        return []

    @staticmethod
    def _is_lock(e, cls):
        """Control's lock: self.lock in Control, control.lock elsewhere (other classes' own `lock`s are short and their own)."""
        return isinstance(e, ast.Attribute) and e.attr == "lock" and isinstance(e.value, ast.Name) and \
            ((e.value.id == "self" and cls == "Control") or e.value.id in CONTROLS)

    def primitive(self, node, mod, cls):
        """'lock', 'command' or None: what this node does itself."""
        if isinstance(node, ast.withitem) and self._is_lock(node.context_expr, cls):
            return "lock"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            f = node.func
            if self._is_lock(f.value, cls) and f.attr in LOCK_WAITS and not any(
                    k.arg == "blocking" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords):
                return "lock"
            if isinstance(f.value, ast.Name):
                real = self.aliases.get(mod, {}).get(f.value.id, f.value.id)
                if (real, f.attr) in COMMANDS:
                    return "command"
        return None

    # ---- what a function reaches, wherever it runs ----------------------------------------------------------------
    def reaches(self, fn):
        """{"lock": path, "command": path}: what calling `fn` can do, each with one way there (a list of names)."""
        if not self._memo:
            self._settle()
        return self._memo.get(fn, {})

    def _settle(self):
        """What every function reaches: what it does itself, then what its callees reach, until nothing more is found."""
        edges = {}
        for fn, (mod, cls) in self.where.items():
            got, calls = {}, []
            for node in self._own(fn):
                p = self.primitive(node, mod, cls)
                if p and p not in got:
                    got[p] = ["%s:%d" % (mod, getattr(node, "lineno", 0) or node.context_expr.lineno)]
                if isinstance(node, ast.Call):
                    calls.extend(self.callees(node.func, mod, cls))
                    f = node.func
                    if (f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else "") in THREADS and node.args:
                        calls.extend(self.callees(node.args[0], mod, cls))     # (what it gives a thread: it waits for that)
            self._memo[fn], edges[fn] = got, calls
        more = True
        while more:
            more = False
            for fn, calls in edges.items():
                got = self._memo[fn]
                for g in calls:
                    for k, path in self._memo[g].items():
                        if k not in got:
                            got[k] = [g.name] + path
                            more = True

    @staticmethod
    def _own(fn):
        """The nodes of a function's body, without the functions and lambdas defined in it (they run when called)."""
        todo = list(fn.body)
        while todo:
            n = todo.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                continue
            yield n
            todo.extend(ast.iter_child_nodes(n))

    # ---- the routes ------------------------------------------------------------------------------------------------
    def on_the_loop(self, fn, seen=None):
        """[(line, what, path)]: what an async function does on the event loop itself (what it gives a thread is not)."""
        seen = set() if seen is None else seen
        if fn in seen:
            return []
        seen.add(fn)
        mod, cls = self.where[fn]
        out = []

        def walk(node):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                return
            p = self.primitive(node, mod, cls)
            if p:
                out.append((getattr(node, "lineno", 0) or node.context_expr.lineno, p, ["(itself)"]))
            if isinstance(node, ast.Call):
                f = node.func
                if (f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else "") in THREADS:
                    for a in list(node.args[1:]) + [k.value for k in node.keywords]:
                        walk(a)             # (its arguments are worked out here; the function itself runs in the thread)
                    return
                for g in self.callees(f, mod, cls):
                    if isinstance(g, ast.AsyncFunctionDef):
                        out.extend(self.on_the_loop(g, seen))
                    else:
                        for k, path in self.reaches(g).items():
                            out.append((node.lineno, k, [g.name] + path))
            for c in ast.iter_child_nodes(node):
                walk(c)
        for s in fn.body:
            walk(s)
        return out

    @staticmethod
    def threaded(fn):
        """Whether a route runs in one of the page's threads: a plain def, or an async one marked in_a_thread."""
        return not isinstance(fn, ast.AsyncFunctionDef) or any(isinstance(d, ast.Name) and d.id == IN_A_THREAD
                                                               for d in fn.decorator_list)

    def faults(self):
        """['web.py:LINE ROUTE: WHAT via a -> b -> ...']: every route, middleware and handler that waits on the event loop."""
        out = []
        for fn in self.routes:
            if self.threaded(fn):
                continue
            for line, what, path in self.on_the_loop(fn):
                out.append("web.py:%d %s: %s via %s" % (line, fn.name, what, " -> ".join(path)))
        return sorted(set(out))

    def waiting(self):
        """The routes that may wait for the network's lock (in a thread, in line: control.Gate.WAITERS), by name."""
        return sorted({fn.name for fn in self.routes if self.reaches(fn).get("lock")})

    def route(self, name):
        return next(fn for fn in self.routes if fn.name == name)
