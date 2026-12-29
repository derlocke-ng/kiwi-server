<?php
// Written by kiwi-server. Who the client is: AIO's Caddy replaces X-Forwarded-For unless the
// proxy is in private address space, which the stack network is not. nginx sets X-Real-IP
// on every request, and nothing but nginx reaches Nextcloud's web server.
$CONFIG = ['forwarded_for_headers' => ['HTTP_X_REAL_IP']];
// every CA of TRUSTED_CACERTS_DIR counts, by the container's whole bundle. Nextcloud's own bundle has none of them, and the folder
// it falls back on finds one certificate for each CA name: with a linked network's CA there, which is named as this network's
// own, one of the two was not trusted (two clouds in the lab, 29 Dec 2026)
$CONFIG['default_certificates_bundle_path'] = '/etc/ssl/certs/ca-certificates.crt';
