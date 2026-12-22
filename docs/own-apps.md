# An app of your own

You can run apps on your machines that are not in [the list](apps.md). Somebody else has written a module for it, or you
write one: a folder with two files.

A module is a recipe. It says which container image the app uses, under which name people open it, and what the nightly
backup keeps. Everything around it is automatic: the name in your network's DNS, the certificate, the VPN, updates
and the backup.

## An app from somebody else

Modules from others come from a *module source*, a Git repository.

1. Open **Module sources** on the control page, or in Kiwi Server under **More**.
2. Enter the repository's link, for example `https://github.com/derlocke-ng/kiwi-modules-community`, and press **Add source**.
3. Choose the new app for a machine, like any other app, and apply.

Your network keeps the version it has. A newer one comes only when you press **Update** there.

**A module runs with full rights on your machine.** Add only sources you trust.

## Write your own

The example is an intranet page: a folder of web pages that everybody on the VPN can open at `intranet.papaya.home`.

### 1. Make a folder for your modules

```bash
kiwi-server sources new my-modules
```

It holds a small example, `modules/hello`, and the check you use in step 4. Make a folder beside the example, named like
your app:

```bash
mkdir my-modules/modules/intranet
```

### 2. Say what runs

`modules/intranet/docker-compose.yml.j2` is a compose file. The names in double braces are filled in for each machine:

```yaml
services:
  {{ container_prefix }}-intranet:
    image: {{ image }}
    container_name: {{ container_prefix }}-intranet
    restart: unless-stopped
    networks:
      {{ network_name }}: {}
    volumes:
      - {{ docker_dir }}/{{ container_prefix }}-intranet/pages:/usr/share/nginx/html:ro,z
```

It opens no port. People reach the app through the machine's reverse proxy, which has the certificate.

### 3. Say what it is

`modules/intranet/module.yaml` describes the app:

```yaml
schema_version: "1.0"

module:
  name: intranet                 # the folder's name
  title: Intranet
  version: 0.1.0
  description: "Pages for everybody on the VPN"
  category: productivity
  node_types: [node]             # it runs on machines on site, not on the master

dependencies:
  required: [reverse-proxy]      # the app it needs on the same machine

network:
  needs_vpn_dnat: true           # people open it over the VPN

firewall:
  scope: vpn-client

templates:
  compose: docker-compose.yml.j2

storage:
  bind_mounts:                   # folders made on the machine
    - { host: "${DOCKERDIR}/{{ container_prefix }}-intranet/pages", type: dir, required: true }

backup:
  paths: ["{{ docker_dir }}/{{ container_prefix }}-intranet/pages"]

nginx:                           # its name, and where the reverse proxy finds it
  upstream:
    name: intranet
    server: "{{ container_prefix }}-intranet:80"
  server_name: "intranet.{{ hostname }}"
  proxy_pass: "http://intranet"

settings:                        # what people can change on the app's page
  - key: image
    group: Advanced
    default: docker.io/library/nginx:1-alpine
```

Everything a module can say is in the [module reference](modules.md). For an app with a database or a password, start
from [a module we ship](https://github.com/derlocke-ng/kiwi-modules/tree/main/modules) that is like yours.

### 4. Check it

The check builds the app for a made-up machine and says what is wrong. It needs a copy of Kiwi's own modules beside your
folder:

```bash
git clone https://github.com/derlocke-ng/kiwi-modules
cd my-modules
python3 tools/check-modules.py
```

### 5. Put it on a machine

With a control node, or to share it, push the folder to a Git repository and add its link under **Module sources**, as
above. The repository must be readable without a login, so put no password or other secret in it.

Without a control node you can use the folder as it is, from the computer you manage the network with:

```bash
kiwi-server sources ~/kiwi/fleet.yaml add --path ~/my-modules --name mine
```

Then choose the app for a machine, apply, and put your pages into `kn-intranet/pages` in the folder of the machine's apps, which is
`/home/user/docker` unless you changed it.

### 6. Change it later

Raise the `version:` in `module.yaml` and the number in the file `VERSION`, and push. On GitHub the new number becomes a
tag automatically. Your network takes it when you press **Update** under **Module sources**.
