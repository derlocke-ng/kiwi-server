#!/usr/bin/env python3
"""Long lists on the control page in a real browser, with the large made-up network (backlog 396): the search and Show 50 more without
the page anew; what was switched or ticked and is not saved stays, and the form of Access rules sends the same as before.

Two containers, the browser in the first one's network (no other network):

    podman run -d --name ll --network none -v "$PWD":/src:ro,z -w /src --entrypoint python3 -e PYTHONPATH=/src/lib -e KIWI_UI=shared \\
        -e KIWI_PREVIEW_MANY=300 ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/long-lists-page.py
    podman run --rm --network container:ll mcr.microsoft.com/playwright/python:v1.55.0-noble bash -c 'for p in "" access accounts machines devices; do \\
        timeout 20 /ms-playwright/chromium_headless_shell-*/chrome-linux/headless_shell --no-sandbox --disable-gpu \\
        --remote-debugging-port=9222 http://127.0.0.1:8742/$p; done'
    podman logs ll | grep long-lists; podman rm -f ll

This file is the first one's part: the page as page-preview.py starts it, and before it, on port 8742, the same page logged in and with
the walk's script in it, which writes a line `long-lists: PAGE: OK` or what was not as it should be.
"""
import http.server
import os
import runpy
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
WALK = r"""<script>(async function(){var P=location.pathname.slice(1),bad=[],said=[];
function ok(what,is,more){said.push(what+(more!==undefined?' '+more:''));if(!is)bad.push(what+(more!==undefined?' ('+more+')':''))}
var nap=function(n){return new Promise(function(r){setTimeout(r,n)})},q=function(s,e){return (e||document).querySelector(s)},qa=function(s,e){return [].slice.call((e||document).querySelectorAll(s))};
async function until(f){for(var i=0;i<100;i++){if(f())return true;await nap(100)}return false}
function sent(){var f=q('form.adw-sheet');return f?Array.from(new FormData(f).entries()).filter(function(x){return x[0]!='csrf'}).map(function(x){return x.join('=')}).sort():[]}
function type(i,t){i.focus();i.value=t;i.dispatchEvent(new Event('input',{bubbles:true}))}
function diff(a,b){return a.filter(function(x){return b.indexOf(x)<0}).concat(b.filter(function(x){return a.indexOf(x)<0}))}
try{
if(P=='access'){var L='[data-list="who-guests"]',l=q(L),i=q('input[name="q-who-guests"]'),was=sent();qa('details').forEach(function(d){d.open=true});
ok('settings sent',was.length>5,was.length);
var on=q(L+' input[type=checkbox]:checked[name^="s.guests."]'),off=qa(L+' input[type=checkbox][name^="m.guests."]:not(:checked)').slice(-1)[0];on.click();off.click();
var one=on.name,two=off.name,want=sent();ok('two changes',diff(was,want).length==2,diff(was,want).join(' '));
type(i,'zuri');ok('searched',await until(function(){return !document.getElementsByName(two).length||document.getElementsByName(two)[0].type=='hidden'}));await nap(600);
ok('found',qa(L+' details.adw-exp').length>0&&qa(L+' details.adw-exp').every(function(d){return d.textContent.indexOf('zuri')>=0}),qa(L+' details.adw-exp').length);
ok('the form while searched',!diff(want,sent()).length,diff(want,sent()).join(' '));ok('focus',document.activeElement===i);
ok('foot',/^2 changes/.test(q('[data-note]').textContent),q('[data-note]').textContent);
type(i,'');ok('all again',await until(function(){return qa(L+' details.adw-exp').length>=50}));await nap(600);ok('the form after it',!diff(want,sent()).length,diff(want,sent()).join(' '));
ok('switches',!document.getElementsByName(one)[0].checked&&document.getElementsByName(two)[0].checked);
q(L+' a[data-more]').click();ok('more',await until(function(){return qa(L+' details.adw-exp').length>=100}),qa(L+' details.adw-exp').length);ok('the form after more',!diff(want,sent()).length,diff(want,sent()).join(' '));
var k=q('[data-list="tor"] a[data-more]');k.click();await until(function(){return qa('[data-list="tor"] details.adw-exp').length>=100});
ok('buttons have their forms',qa('form.adw-sheet button[form]').every(function(b){return b.form&&b.form.id==b.getAttribute('form')}),qa('form.adw-sheet button[form]').length);
var b=qa('[data-list="tor"] button[form]')[0];ok('and the right one',!!b&&/onion|access/.test(b.form.getAttribute('action')),b&&b.form.getAttribute('action'));
}else if(P==''){var boxes=async function(u){var d=u?new DOMParser().parseFromString(await (await fetch(u)).text(),'text/html'):document;
return [].slice.call(d.querySelectorAll('.pic .wide g[data-k=site]')).map(function(g){var r=g.querySelector('rect');return [g.querySelector('text').textContent,+r.getAttribute('x'),+r.getAttribute('y')]})};
var shut=await boxes(),berlin=q('.pic .wide a[href^="/?map=Berlin"]');ok('sites',shut.length>30&&!!berlin,shut.length);var open=await boxes(berlin.getAttribute('href')),again=await boxes('/?auto=1');
var names=function(l){return l.map(function(b){return b[0]}).join()};ok('same order opened',names(shut)==names(open));ok('same at the refresh',names(shut)==names(again));
ok('none past another',open.every(function(b,i){return b[2]==shut[i][2]&&b[1]-shut[i][1]==open[0][1]-shut[0][1]}),(open[0][1]-shut[0][1])+' aside');
}else if(P=='accounts'){var out=qa('.adw-row').filter(function(r){var e=r.querySelector('.adw-rs');return e&&e.getBoundingClientRect().right>r.getBoundingClientRect().right+1||r.scrollWidth>r.clientWidth+1});
ok('nothing past the edge at '+innerWidth+' px',!out.length,out.slice(0,3).map(function(r){return r.textContent.slice(0,40)}).join(' / '));var pp=qa('.adw-pills'),pa=pp.length&&pp[0].getBoundingClientRect(),
pb=pp.length&&pp[0].nextElementSibling.getBoundingClientRect();ok('role pill',pp.length>0&&(innerWidth>760?Math.abs(pa.top+pa.height/2-pb.top-pb.height/2)<2:pa.bottom<=pb.top+1));var A='[data-list="accounts"]',s=q('input[name="q-accounts"]');ok('first',qa(A+' details.adw-exp').length==50,qa(A+' details.adw-exp').length);
q(A+' a[data-more]').click();ok('more',await until(function(){return qa(A+' details.adw-exp').length==100}),qa(A+' details.adw-exp').length);ok('address',/n-accounts=100/.test(location.search),location.search);
type(s,'zoe thiel');ok('searched',await until(function(){return qa(A+' details.adw-exp').length<20}),qa(A+' details.adw-exp').length);ok('found',/zoe\.thiel/.test(q(A).textContent));ok('address',/q-accounts=zoe/.test(location.search)&&!/n-accounts/.test(location.search),location.search);
type(s,'nobody at all');ok('nothing',await until(function(){return /No match/.test(q(A).textContent)}));
}else if(P=='machines'){var t=q('#mt input[name=host]'),n=t.value,c=function(){return qa('#mt input[name=host]').length+qa('#mt input[name=desk]').length};ok('first',c()==50,c());t.click();
q('a[data-more]').click();ok('more',await until(function(){return c()==100}),c());ok('tick kept',q('#mt input[name=host][value="'+n+'"]').checked&&!q('.adw-mbar').hidden);
}else{var D='[data-list="devices"]';ok('first',qa(D+' .adw-tr:not(.adw-thead)').length==50,qa(D+' .adw-tr:not(.adw-thead)').length);q(D+' a[data-more]').click();
ok('more',await until(function(){return qa(D+' .adw-tr:not(.adw-thead)').length==100}));}
}catch(e){bad.push(String(e))}
fetch('/walked',{method:'POST',body:'long-lists: /'+P+': '+(bad.length?'WRONG: '+bad.join('; '):'OK')+' | '+said.join(', ')})})()</script>"""


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a, **_kw):
        return None


def main():
    sys.argv = [os.path.join(HERE, "page-preview.py"), "8741"]
    page, cookie = "http://127.0.0.1:8741", []
    ask = urllib.request.build_opener(Stay)

    class Front(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            r = ask.open(urllib.request.Request(page + self.path, headers={"Cookie": cookie[0], "Accept": "text/html"}))
            body = r.read()
            if "?" not in self.path and b"</body>" in body:         # (what a walk asks for itself has parameters)
                body = body.replace(b"</body>", WALK.encode() + b"</body>", 1)
            self.send_response(r.status)
            self.send_header("Content-Type", r.headers.get("Content-Type") or "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):                  # (what the walk says at its end)
            print(self.rfile.read(int(self.headers["Content-Length"])).decode(), flush=True)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_a):
            pass

    def front():
        import test_kiwiserver as t
        while not cookie:
            time.sleep(1)
            try:
                ask.open(page + "/login", urllib.parse.urlencode({"password": t.TestWeb.PW}).encode())
            except urllib.error.HTTPError as e:
                got = e.headers.get("Set-Cookie")
                if got:
                    cookie.append(got.split(";")[0])
            except OSError:
                pass
        http.server.ThreadingHTTPServer(("127.0.0.1", 8742), Front).serve_forever()
    sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, ".."), HERE]
    threading.Thread(target=front, daemon=True).start()
    runpy.run_path(sys.argv[0], run_name="__main__")


if __name__ == "__main__":
    main()
