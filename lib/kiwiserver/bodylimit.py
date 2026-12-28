"""What a request may send the control page, counted while it arrives.

The page's handlers read a body whole (`request.json()`, `form()`, `body()`) and look at who sent it afterwards, and the
size a request declares is only what it says: without the header, or with a small number in it, a stranger filled the
control node's memory before any check (the security scan of 20 Dec 2026, backlog 241). So every body is counted here, in
front of every route, and refused with 413 at the first byte over the route's limit; nothing past it is kept.
"""
import json
import urllib.parse

from starlette.exceptions import HTTPException
from starlette.responses import PlainTextResponse

DEFAULT = 1024 * 1024


class BodyLimit:
    """ASGI: `limits` is [(path or path prefix ending in "/", bytes or None)], the first that fits counts; None: the route
    counts for itself."""

    def __init__(self, app, limits=(), default=DEFAULT):
        self.app, self.limits, self.default = app, list(limits), default

    def limit_of(self, path):
        path = "/api/" + path[8:] if path.startswith("/api/v1/") else path
        for p, n in self.limits:
            if path == p or (p.endswith("/") and path.startswith(p)):
                return n
        return self.default

    async def __call__(self, scope, receive, send):
        limit = self.limit_of(scope.get("path") or "/") if scope["type"] == "http" else None
        if limit is None:
            return await self.app(scope, receive, send)
        declared = next((v for k, v in scope.get("headers") or () if k == b"content-length"), b"")
        if declared.isdigit() and int(declared) > limit:        # said so itself: nothing is read
            body = json.dumps({"error": "too big"}).encode()
            await send({"type": "http.response.start", "status": 413, "headers": [
                (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), (b"connection", b"close")]})
            return await send({"type": "http.response.body", "body": body})
        seen = 0

        async def counted():
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body") or b"")
                if seen > limit:
                    raise HTTPException(413, "too big")
            return message
        await self.app(scope, counted, send)


class HostReadable:
    """A Host header no address can be made of ("[bad]") is the visitor's fault, 400: every look at the request's address
    raises for it, in some versions of Python and Starlette, and the answer was a server error."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            host = next((v for k, v in scope["headers"] if k == b"host"), b"").decode("latin-1")
            try:
                urllib.parse.urlsplit("http://%s/" % host)
            except ValueError:
                return await PlainTextResponse("The address in the request cannot be read.", status_code=400)(scope, receive, send)
        await self.app(scope, receive, send)
