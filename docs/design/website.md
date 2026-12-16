# Design: a public website

Status: built. The control node serves the website since 2.201.0, and dlhost.eu's
website has run on it since 2.203.0. It has the control page's frame since 2.205.0,
images and the CDN since 2.207.0, and a container of its own since 2.211.0. How to
set it up is in [The control node](../control-reference.md#a-website-for-strangers).

A network that offers services to the public needs a front page: what it is, which services
there are and how to sign up, its terms. The model is the website of a small community that
hosts services: a few plain pages, the services as cards, a way to ask for an account. [Services for the
public](public-services.md#the-front-page-for-strangers) says what the front page shows; this page
says how kiwi-server makes it, with the admin's own text, without a CMS on a machine. The first
one is dlhost.eu's (owner, 18 November 2026).

## Content in a repository

The website's text lives in a git repository of its own, pinned like a module source: kiwi-server
fetches it at a tag or commit, never at a moving branch.

```text
site.yaml            name, tagline, colour, languages, the pages in their order
pages/home.md        one Markdown file per page
pages/join.md
pages/terms.md
pages/privacy.md
assets/              images and the logo
```

The repository is a template: another network starts its website from a copy. Nothing in it is
secret, and nothing in it is generated.

## What kiwi-server adds

- **Services**: the cards come from the public service directory (`/api/registry/public`): name,
  what it is for, its web address, whether it works, its Android app. A service the network does
  not offer to the public does not appear, whatever a page says.
- **Sign up**: the sign-up page's web address (`id.<domain>` or the network's choice) and its
  rules.
- **Tor**: the onion services' onion addresses, from the seed.
- **Status**: a link to the status page.

The control node serves the website the way it serves the public status page today, whose root
is already a small front page (`/start/public`): the master's reverse proxy passes the website's
name (`www.<domain>` and the bare domain) on to the control node by TLS passthrough, and the
control node renders the pinned pages with the look of the status page, the website's name and
colour, and the service directory's live data. No new
container, no PHP, no database, no editor on a machine: a change is a commit, a new pin and an
apply. The pages are Markdown in a small, safe subset (headings, paragraphs, lists, links,
emphasis, code), rendered by kiwi-server itself: no raw HTML from the repository reaches a page.

## Apart from the control app

The control app holds the network: the network data, the secret store, the SSH keys to every
machine. A page strangers can reach does not run there (built in 2.211.0). A second container of
the control app, `kiwi-server serve-public`, serves the website, the status page for the Internet
and the public service directory. It has no network data and no keys, its root is read-only, and
what it shows comes from a folder the control app writes after each status check: the services
open to the Internet with their availability per day and their incidents, the network's domain,
the CA certificate. The website's repository it fetches
itself. A fault in a public page finds nothing of the network behind it.

## Static files through a CDN

Built in 2.207.0 (`website_cdn_hostname`).

Optional: the CSS, images and fonts from another web address (for dlhost.eu: `cdn.dlhost.eu`, a
Cloudflare-proxied name), with long cache headers. Never the pages, the sign-up or anything over
Tor. The website says that the CDN sees the IP address of whoever loads those files.

## Order

All of it is built. Steps 1 and 2 came with 2.201.0, step 4 with 2.207.0. The
template of step 3 is the repository dlhost-eu; a website is pinned to a commit of
its repository (`website_commit`), not to a tag.

1. Settings of the `control` app: the website's name, the repository and its pinned commit;
   the master passes the name and `www.` on to the control node (TLS passthrough).
2. The control node fetches the pin and renders `site.yaml` and `pages/*.md` with the service
   directory's services at that name; `/start/public` stays the front page where there is no
   website.
3. The template repository with its own docs, release by tag.
4. The CDN setting.
