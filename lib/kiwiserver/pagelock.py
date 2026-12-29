"""The control page locks itself (docs/design/page-lock.md).

    defaults:
      security:
        lock_after: 5     # minutes without a click or a key: 5, 15, 30, 60 or never

The server decides: a login has the time of its last use (Control._state), and a locked one gets `423 locked` for everything
but the lock screen, unlocking and logging out (web.py, page_lock). The script here covers the page in time and keeps what was
typed. Never leaves the login to end after 30 minutes unused (control.SESSION_IDLE_MINUTES).
"""
AFTER = ("5", "15", "30", "60", "never")
LABELS = {"5": "5 minutes", "15": "15 minutes", "30": "30 minutes", "60": "1 hour", "never": "Never"}
DEFAULT = 5
HEAD = "X-Kiwi-Locked"          # on every 423 of a locked page: the script tells it from the others by it
MARK = "kiwi_page"              # the cookie a script may read: which login this browser has (never the login itself)


def minutes(defaults):
    """security.lock_after of the network's defaults, in minutes; 0: never. What is not one of AFTER counts as not set."""
    if not isinstance(defaults, dict) or not isinstance(defaults.get("security"), (dict, type(None))):
        raise ValueError("defaults and security must be mappings")
    block = defaults.get("security")
    v = str(block.get("lock_after")) if isinstance(block, dict) and block.get("lock_after") is not None else ""
    return 0 if v == "never" else int(v) if v in AFTER else DEFAULT


def problems(block, machine=False):
    """What is wrong with a security: block as written: the defaults', or a machine's own (`machine`)."""
    p = (block or {}).get("security")
    if not isinstance(p, dict) or p.get("lock_after") is None:
        return []
    if machine:
        return ["security.lock_after is for the whole network: set it in Network settings"]
    return [] if not isinstance(p["lock_after"], bool) and str(p["lock_after"]) in AFTER else [
        "security.lock_after is 5, 15, 30 or 60 (minutes) or never (got %r)" % (p["lock_after"],)]


LOCK_ICON = ('<svg width="40" height="40" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 1a3.5 3.5 0 0 0-3.5 3.5V7H4a1.5 1.5 0 '
             '0 0-1.5 1.5v5A1.5 1.5 0 0 0 4 15h8a1.5 1.5 0 0 0 1.5-1.5v-5A1.5 1.5 0 0 0 12 7h-.5V4.5A3.5 3.5 0 0 0 8 1zm0 1.8c.95 0 1.7.75 1.7 '
             '1.7V7H6.3V4.5c0-.95.75-1.7 1.7-1.7z"/></svg>')
PERSON_ICON = ('<svg width="40" height="40" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 1.5a3.2 3.2 0 1 0 0 6.4 3.2 3.2 0 0 0 '
               '0-6.4zM8 9.2c-3.3 0-5.8 1.7-5.8 3.9 0 .8.6 1.4 1.4 1.4h8.8c.8 0 1.4-.6 1.4-1.4 0-2.2-2.5-3.9-5.8-3.9z"/></svg>')

# the lock screen and the login page look alike: a sign, a title, one line, a card
CSS = """<style>.lk{min-height:92vh;display:flex;flex-direction:column;justify-content:center;max-width:420px;margin:0 auto;padding:12px 16px}
.lk-h{text-align:center}.lk-h h1{margin:.4em 0 .1em}.lk-h p{margin:0 0 1.2em}.lk-h p b{color:var(--fg)}
.lk .actions.ends{justify-content:space-between;align-items:center}.lk button.link{border:0;background:none;padding:0;font-weight:400;color:var(--accent);text-decoration:underline}
.lk details{text-align:center;margin-top:.6em}.lk details .card{text-align:left}.lk .wide{width:100%;text-align:center}
.lk .adw-group{margin:0}.lk .adw-row,.lk details.adw-help{text-align:left}.lk .adw-gh{margin:.2em 0 6px}.lk.up{min-height:80vh}</style>"""

HELP_LINK = """<p class="lk-h small"><a href="/login/help">Can't log in?</a></p>"""

# `lock`: {name, account, help, mark, back, js: {after, left, csrf}}. The page itself (423, nothing underneath), or in a <template> of every
# page for the script. The forms work without a script as well.
SCREEN = """{% macro screen(lock, tok, error="") %}<div class="lk" id="kiwi-lock"><div class="lk-h">""" + LOCK_ICON + """<h1>Locked</h1>
<p class="muted">Logged in as <b>{{ lock.name }}</b></p></div>
{% if lock.account %}<div class="card"><strong>Account</strong><p style="margin:.2em 0 .6em">{% if lock.switch %}Log in with your own account.{% else %}{{ lock.name }} · password and second factor{% endif %}</p>
<p class="muted" data-kept hidden>{{ "Unsaved input will be lost." if lock.switch else "Unsaved input is kept" }}</p><p class="bad" role="alert"{% if not error %} hidden{% endif %}>{{ error }}</p>
<div class="actions ends"><form class="inline" method="post" action="/logout">{{ tok }}<button class="link">Switch user</button></form>
<a class="btn primary" {% if not lock.switch %}data-account {% endif %}href="/login/account?unlock=1&amp;back={{ (lock.back or "/") | urlencode }}">Unlock with account</a></div></div>
{% else %}<div class="card"><form method="post" action="/unlock-page" id="kiwi-unlock">{{ tok }}<input type="hidden" name="back" value="{{ lock.back or "/" }}">
<label for="kiwi-pw">Network password</label><input id="kiwi-pw" type="password" name="password" autocomplete="current-password" required autofocus></form>
<p class="muted" data-kept hidden>Unsaved input is kept</p><p class="bad" role="alert"{% if not error %} hidden{% endif %}>{{ error }}</p>
<div class="actions ends"><form class="inline" method="post" action="/logout">{{ tok }}<button class="link">Switch user</button></form>
<button class="primary" form="kiwi-unlock">Unlock</button></div></div>{% endif %}
{% if lock.help %}""" + HELP_LINK + """{% endif %}</div>{% endmacro %}"""

# before anything of the page is shown: a page out of the browser's history (Back) that belongs to another login, to a locked one or to
# none is asked for anew. And every fetch of the page's scripts waits while the page is locked, and goes on after it.
HEAD_JS = """<script>(function(){var L=window.kiwiLock={mark:{{ lock.mark | tojson }},on:false,held:{},wait:[]},raw=L.fetch=window.fetch.bind(window);
try{sessionStorage.removeItem('kiwi-closed')}catch(e){}
L.other=function(){var m=document.cookie.match(/(?:^|; )""" + MARK + """=([^;]*)/);return !m||m[1]!==L.mark};
function gone(){if(L.on||!L.other())return;document.documentElement.style.display='none';kiwiReload()}
var n=performance.getEntriesByType&&performance.getEntriesByType('navigation')[0];L.back=n&&n.type==='back_forward';if(L.back)gone();
addEventListener('pageshow',function(e){if(e.persisted)gone()});
function later(x){return L.on?new Promise(function(ok){L.wait.push(function(){ok(x)})}):x}
window.fetch=function(what,how){var url=String(what&&what.url||what),get=!how||!how.method||/^(get|head)$/i.test(how.method);
if(!/^\\/(?!\\/)/.test(url)&&url.indexOf(location.origin+'/')!==0||/\\/healthz/.test(url))return raw(what,how);
if(L.on&&get){if(L.held[url])return new Promise(function(){});L.held[url]=1;return later(1).then(function(){return raw(what,how)})}
return raw(what,how).then(function(r){if(r.status===423&&r.headers.get('""" + HEAD + """')){if(L.cover)L.cover();if(get)return later(1).then(function(){return raw(what,how)})}
return later(r)})}})()</script>"""

# the page's own part: covers it after `after` seconds without a click or a key, in every tab of the browser at once. What it covers is
# taken out of the page and put back as it was. The server's word counts (GET /page-lock): it is asked when the time is up.
JS = """<script>(function(){var L=window.kiwiLock,C={{ lock.js | tojson }},T=document.getElementById('kiwi-lock-t');if(!L||!T)return;
var EACH=15000,until=Date.now()+C.left*1000,sent=Date.now(),timer=0,kept=null,y=0,at=[],mod=[],focus=null,title='';
var bc=window.BroadcastChannel?new BroadcastChannel('kiwi-page'):null;
function tell(t){if(bc)bc.postMessage({t:t,mark:L.mark,until:until})}
function post(to,more){var b=new URLSearchParams(more||{});b.set('csrf',C.csrf);return L.fetch(to,{method:'POST',body:b,headers:{Accept:'application/json'},credentials:'same-origin',cache:'no-store'})}
function leave(){L.on=true;kept=null;document.documentElement.style.display='none';location.replace('/?auto=1')}
function mark(v,s){document.cookie='""" + MARK + """='+v+';path=/;max-age='+Math.ceil(s||43200)+';samesite=strict'+(location.protocol==='https:'?';secure':'')}
/* a click or a key: the server hears of it at once, then every 15 seconds at most, and once after the last one */
function used(){if(L.on||!C.after||timer)return;var d=EACH-(Date.now()-sent);if(d<=0)say();else timer=setTimeout(say,d)}
function say(){clearTimeout(timer);timer=0;if(L.on)return;sent=Date.now();var next=sent+C.after*1000;
post('/page-used').then(function(r){if(r.status===423)return L.cover();if(r.status===401)return leave();
if(r.status===204&&!L.on){until=Math.max(until,next);tell('used')}}).catch(function(){})}
if(C.used&&!L.back)tell('used');
['pointerdown','keydown'].forEach(function(t){addEventListener(t,used,{capture:true,passive:true})});
function dirty(root){return [].some.call(root.querySelectorAll('form input,form textarea,form select'),function(i){
if(/^(hidden|search|submit|button)$/.test(i.type)||i.disabled)return false;if(i.type==='checkbox'||i.type==='radio')return i.checked!==i.defaultChecked;
if(i.tagName==='SELECT')return [].some.call(i.options,function(o){return o.selected!==o.defaultSelected})&&[].some.call(i.options,function(o){return o.defaultSelected});
return i.value!==i.defaultValue})}
function hide(){document.querySelectorAll('.showpw[data-on]').forEach(function(b){b.click()});
document.querySelectorAll('[data-password],[id^="luks-"],code.jc').forEach(function(e){e.textContent='••••••••'})}
function cover(){if(L.on)return;L.on=true;clearTimeout(timer);timer=0;hide();mark('locked');dispatchEvent(new Event('kiwi-locked'));
var b=document.body,un=dirty(b);y=scrollY;at=[].filter.call(b.querySelectorAll('*'),function(e){return e.scrollTop>0||e.scrollLeft>0}).map(function(e){return [e,e.scrollTop,e.scrollLeft]});
focus=document.activeElement;mod=[].filter.call(b.querySelectorAll('dialog[open]'),function(d){return d.matches(':modal')});title=document.title;kept=document.createDocumentFragment();while(b.firstChild)kept.appendChild(b.firstChild);
b.appendChild(T.content.cloneNode(true));document.title='Locked · Kiwi';scrollTo(0,0);var s=document.getElementById('kiwi-lock');
s.querySelector('[data-kept]').hidden=!un;var f=document.getElementById('kiwi-unlock'),pw=document.getElementById('kiwi-pw'),a=s.querySelector('[data-account]');
if(a){a.target='_blank';a.href='/login/account?unlock=tab'}if(pw)pw.focus();
if(f)f.addEventListener('submit',function(e){e.preventDefault();var v=pw.value;pw.value='';post('/unlock-page',{password:v}).then(function(r){
return r.json().then(function(j){if(r.ok)open_(j.left,true);else if(r.status===401)leave();else wrong(j.error)})}).catch(function(){wrong('The control node does not answer.')})})}
function wrong(t){var p=document.querySelector('#kiwi-lock .bad');if(p){p.textContent=t;p.hidden=false}var i=document.getElementById('kiwi-pw');if(i)i.focus()}
function open_(left,own){if(!L.on||!kept)return;var s=document.getElementById('kiwi-lock');if(s)s.remove();document.body.insertBefore(kept,document.body.firstChild);kept=null;
document.title=title;L.on=false;mark(L.mark,left);mod.forEach(function(d){d.removeAttribute('open');d.showModal()});scrollTo(0,y);at.forEach(function(a){a[0].scrollTop=a[1];a[0].scrollLeft=a[2]});if(focus&&focus.focus)focus.focus({preventScroll:true});
sent=Date.now();until=sent+left*1000;if(own)tell('unlocked');L.held={};L.wait.splice(0).forEach(function(f){f()});dispatchEvent(new Event('kiwi-unlocked'))}
/* what the server says: this login is open, locked, or no more this one */
function ask(active){L.fetch('/page-lock?auto=1',{headers:{Accept:'application/json'},credentials:'same-origin',cache:'no-store'}).then(function(r){return r.json()}).then(function(j){
if(!j.state)return L.on?leave():0;if(j.mark!==L.mark)return leave();if(j.state!=='open'||j.left<=1)return cover();
/* A longer server timeout alone is no evidence of use in this browser. */
if(active){if(L.on)open_(j.left);else until=Date.now()+j.left*1000}
else until=Math.min(until,Date.now()+j.left*1000)}).catch(function(){})}
if(C.after)setInterval(function(){if(!L.on&&Date.now()>=until){cover();ask()}},1000);
document.addEventListener('visibilitychange',function(){if(document.hidden)return;if(C.after&&!L.on&&Date.now()>=until)cover();
/* Another tab can restore our mark after cover(), even when the broadcast was missed. */
ask(L.on&&!L.other())});if(L.back)ask();
if(bc)bc.onmessage=function(e){var m=e.data;if(m.t==='account')return ask(true);if(m.t==='out')return L.other()?leave():0;if(m.mark!==L.mark)return;
if(m.t==='unlocked')return ask(true);
if(m.t==='used'&&m.until>Date.now()){if(L.on)return ask(true);until=Math.max(until,m.until)}else if(m.t==='locked')cover()};
L.cover=function(){cover();tell('locked')};
document.addEventListener('submit',function(e){var f=e.target,to=f.getAttribute&&f.getAttribute('action');
if(to==='/lock-page'){e.preventDefault();L.cover();post('/lock-page').catch(function(){})}},true)})()</script>"""

# the account's own tab, after its login: the page that waits hears of it, and this tab is done
UNLOCKED = """{% extends "base.html" %}{% block main %}<div class="lk"><div class="lk-h">""" + PERSON_ICON + """<h1>Unlocked</h1><p class="muted">Close this tab</p></div></div>
<script>(function(){if(window.BroadcastChannel)new BroadcastChannel('kiwi-page').postMessage({t:'account'});setTimeout(function(){window.close()},300)})()</script>{% endblock %}"""


# Only this tab knows its destination, including the fragment. Clear it on arrival or an authenticated page.
CLOSED = """{% extends "base.html" %}{% block main %}<div class="lk"><div class="lk-h">""" + LOCK_ICON + """
<h1>The secret store is closed</h1><p class="muted">Kiwi{% if domain %} · .{{ domain }}{% endif %}</p></div>
{% if keys_wait %}<p class="warn">{{ keys_wait }}</p>{% endif %}
{{ parts }}
<div class="lk-h small" style="margin-top:1.2em"><p class="muted">This page goes on once it is open.</p>
<a id="use-key" href="/login/recovery">Use recovery key</a></div></div>
<noscript><meta http-equiv="refresh" content="5"></noscript>
<script>(function(){
function remember(){try{
  if({{ resume | tojson }})sessionStorage.setItem('kiwi-closed',JSON.stringify({url:location.href,at:Date.now()}))
}catch(e){}}
document.getElementById('use-key').addEventListener('click',remember);
async function check(){
  try{var r=await fetch('/healthz',{cache:'no-store'});
    if(r.ok&&(await r.json()).locked===false){remember();location.reload();return}
  }catch(e){}
  setTimeout(check,5000)
}
setTimeout(check,5000)
})()</script>{% endblock %}"""

# from the accounts' page into this one: a redirect from another site brings no login along (its cookie is SameSite=Strict), and "/" then
# answered with the login page (tried in Chromium, 28 Dec 2026). A page of our own that goes on does.
ARRIVED = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Kiwi</title><script>
{% if resume %}try{
  var saved=JSON.parse(sessionStorage.getItem('kiwi-closed'));sessionStorage.removeItem('kiwi-closed');
  if(saved&&Date.now()-saved.at<600000&&new URL(saved.url).origin===location.origin)location.replace(saved.url);
  else location.replace("/");
}catch(e){location.replace("/")}
{% else %}location.replace({{ to | tojson }}){% endif %}</script>
<noscript><meta http-equiv="refresh" content="0;url={{ to }}"></noscript></head><body></body></html>"""

# the login page, in the same look. What it shows of the network password: Control.password_shown
LOGIN = """{% extends "base.html" %}{% block main %}<div class="lk"><div class="lk-h">""" + PERSON_ICON + """<h1>Log in</h1><p class="muted">Kiwi{% if domain %} · .{{ domain }}{% endif %}</p></div>
{% if damaged %}<div class="banner bad">This machine's network data is damaged: {{ damaged | join(", ") }}
{% if damaged[0].endswith(".json") %}cannot be read.{% else %}{{ "is" if damaged|length == 1 else "are" }} empty{{ info("Left by a power cut during a change, on older versions. No password opens it.") }}{% endif %}</div>
<div class="card"><p><strong>Restore it.</strong> From a controller: the Kiwi Server app offers
<em>Send this controller's data</em> at its next sync.</p>
<p>Without a controller: start the control page anew, <em>Restore network…</em>, recovery key.</p></div>{% endif %}
{% if keys_wait %}<p class="warn">{{ keys_wait }}</p>{% endif %}
{% set folded = account_login and (accounts or not locked or not password) %}{% set ask_out = out and accounts_out and not same_site %}
{% set other_account %}<p class="muted">Asked for another account? <a href="{{ accounts_out }}" target="_blank" rel="noopener">Log out there</a>.</p>{% endset %}
{% set closed %}{% if locked %}<p class="warn"><strong>Secret store closed.</strong>{{ info("After a restart. No automation until it is open.") }}</p>
{% if auto and auto.disk %}<p class="muted">Locked by hand, or the key is an older password's.</p>{% elif auto %}<p class="muted">Waiting for the Tang server on {{ auto.server }}.</p>{% endif %}{% endif %}{% endset %}
{% set forgot %}<details><summary>{{ "Forgot the password?" if password else "Trouble logging in?" }}</summary>
{% if folded and accounts_out and not ask_out %}{{ other_account }}{% endif %}
{% if not password %}<p class="muted">Network password: for an emergency only.</p>{% endif %}
<p><a href="/recover">Reset with the recovery key</a>.</p>
<p class="muted">Or in Kiwi Server: <em>Controllers</em>, <em>Network password</em>.</p>
<p class="muted">Recovery key lost too: <em>Controllers</em>, <em>Credential reset</em>, in Kiwi Server.</p></details>{% endset %}
{% if joining %}<div class="card"><p>The login for <b>{{ joining.name }}</b> did not finish.</p>
<a class="btn primary wide" href="/join/{{ joining.id }}">Continue</a></div>{% endif %}
{% if folded %}<div class="card">
{% if locked %}{{ closed }}<p>Open the store to log in with your account.</p>
{% else %}{% if names %}<p class="lk-h muted">{% for name in names %}<b>{{ name }}</b>{% if not loop.last %} · {% endif %}{% endfor %}</p>{% endif %}
<a class="btn {% if not joining %}primary {% endif %}wide" href="/login/account">Log in with account</a>{% endif %}
{% if error %}<p class="bad">{{ error }}</p>{% endif %}{% if ask_out %}{{ other_account }}{% endif %}</div>
{% if not accounts %}{% if password %}<details{% if typed %} open{% endif %}><summary>Network password</summary>
<form method="post" action="/login" class="card">
{% if emergency %}<p class="muted">Emergency only: while the accounts are down.</p>{% endif %}
<label for="pw">Network password</label><input id="pw" type="password" name="password" autocomplete="current-password"{% if typed %} autofocus{% endif %}>
<div class="actions"><button>Log in</button></div></form></details>{% endif %}
{{ forgot }}{% endif %}
""" + HELP_LINK + """{% else %}
<form method="post" action="/login" class="card">{{ closed }}
<label for="pw">Network password</label><input id="pw" type="password" name="password" autocomplete="current-password" autofocus>
{% if error %}<p class="bad">{{ error }}</p>{% endif %}
<div class="actions"><button class="primary">{{ "Open and log in" if locked else "Log in" }}</button></div></form>
{{ forgot }}{% if help or account_login %}""" + HELP_LINK + """{% endif %}{% endif %}
{% if reset %}<p class="warn"><strong>Credential reset under way.</strong> Any controller can stop it.</p>{% endif %}</div>
{% if out %}<script>(function(){if(window.BroadcastChannel)new BroadcastChannel('kiwi-page').postMessage({t:'out'});
{% if accounts_out %}fetch({{ accounts_out | tojson }},{mode:'no-cors',credentials:'include',cache:'no-store'}).catch(function(){}){% endif %}})()</script>{% endif %}{% endblock %}"""

HELP = """{% extends "base.html" %}{% set bar = {"title": " ", "back": "/login", "to": "Log in"} %}{% block main %}
<div class="lk up"><div class="lk-h">""" + PERSON_ICON + """<h1>Can't log in?</h1><p class="muted">Kiwi{% if domain %} · .{{ domain }}{% endif %}</p></div>
{{ parts }}
{% if recover %}<noscript><a href="{{ recover }}">Recovery key</a></noscript>{% endif %}
{% if password %}<details class="lf"><summary class="li">Network password<span class="go">›</span></summary>
<form method="post" action="/login" class="lb">
<label for="pw">Network password</label><input id="pw" type="password" name="password" autocomplete="current-password">
<div class="actions"><button class="primary">Log in</button></div></form></details>{% endif %}
{% if accounts_out %}<p class="muted">Asked for another account? <a href="{{ accounts_out }}" target="_blank" rel="noopener">Log out there</a>.</p>{% endif %}</div>
{% endblock %}"""

RECOVERY = """{% extends "base.html" %}{% set bar = {"title": " ", "back": "/login", "to": "Log in"} %}{% block main %}
<div class="lk up"><div class="lk-h">""" + LOCK_ICON + """<h1>Recovery key</h1><p class="muted">Logs you in once. All admins are told.</p></div>
<form method="post" action="/login/recovery" autocomplete="off" class="card">
<label for="rk">Recovery key</label><input id="rk" type="password" name="recovery" autocomplete="off" spellcheck="false" autofocus required>
{% if wrong %}<p role="alert" class="bad">The key did not open the store. After five wrong tries, wait ten minutes.</p>{% endif %}
<div class="actions"><button class="primary">Continue</button></div></form></div>
<script>(function(){var key=document.getElementById('rk');function clear(){key.value=''}
key.form.addEventListener('formdata',clear);addEventListener('pagehide',clear);addEventListener('pageshow',clear)})()</script>{% endblock %}"""

# after the right network password, with Emergency only on: whose login it is (emergencylogin.py)
WHO = """{% extends "base.html" %}{% block main %}<div class="lk"><div class="lk-h">""" + PERSON_ICON + """<h1>Who are you?</h1><p class="muted">Emergency login · {{ why }}</p></div>
<div class="card">{% if names %}<form method="post" action="/login/who"><input type="hidden" name="mark" value="{{ mark }}">
{% for n in names %}<p style="margin:0 0 8px"><button class="wide" name="known" value="{{ n }}">{{ n }}</button></p>{% endfor %}</form>{% endif %}
{# (a form of its own: Enter in the field presses the first button of its form, and that was the first admin's name) #}
<form method="post" action="/login/who"><input type="hidden" name="mark" value="{{ mark }}"><label for="who">{{ "Another name" if names else "Name" }}</label><input id="who" name="person" maxlength="40" autocomplete="off" required{% if not names %} autofocus{% endif %}>
{% if error %}<p class="bad" role="alert">{{ error }}</p>{% endif %}
<div class="actions"><button class="primary">Log in</button></div></form></div></div>{% endblock %}"""

FINISH = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Kiwi</title></head><body>
<form method="post" action="/login/finish"><input type="hidden" name="proof" value="{{ proof }}">
<noscript><button>Continue</button></noscript></form><script>document.forms[0].submit()</script></body></html>"""

LOCKED = """{% extends "base.html" %}{% from "lock-screen.html" import screen with context %}{% block main %}{{ screen(lock, tok, error or "") }}{% endblock %}"""
TEMPLATES = {"lock-screen.html": SCREEN, "locked.html": LOCKED, "unlocked.html": UNLOCKED, "arrived.html": ARRIVED, "who.html": WHO, "login.html": LOGIN, "login-help.html": HELP, "login-recovery.html": RECOVERY, "closed.html": CLOSED, "finish.html": FINISH}
IN_BODY = ("""{% if lock is defined and lock.js %}{% from "lock-screen.html" import screen with context %}<template id="kiwi-lock-t">{{ screen(lock, tok) }}</template>"""
           + JS + """{% endif %}""")
IN_HEAD = CSS + """{% if lock is defined and lock.js %}""" + HEAD_JS + """{% endif %}"""
