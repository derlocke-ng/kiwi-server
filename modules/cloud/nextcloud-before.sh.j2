# Read by the image's own start script before anything else (BASH_ENV; as root there). kiwi.config.php is mounted into
# Nextcloud's config folder: in a new volume the container engine makes that folder, as root, and Nextcloud's first
# installation failed ("Cannot write into config directory", the first-use walk of 15 December 2026).
if [ "$(id -u)" = 0 ] && [ "$(stat -c %u /var/www/html/config 2>/dev/null)" = 0 ]; then
    chown www-data:root /var/www/html/config
    if [ ! -s /var/www/html/config/config.php ]; then
        # an installation that failed for that reason: nothing is in it yet, and it starts over
        rm -f /var/www/html/version.php "${NEXTCLOUD_DATA_DIR:-/mnt/ncdata}/install.failed"
    fi
fi
# A new Nextcloud fetches its apps (calendar, contacts, Office ...) once, in its first minute, and the machine's own way
# out may be just coming up then: the installation waits for the app store, two minutes at most (kn-cloud-apps.service
# fetches what is still missing afterwards).
if [ "$0" = /start.sh ] && [ ! -s /var/www/html/config/config.php ]; then
    for _ in $(seq 1 24); do
        curl -fsSL -m 10 -r 0-0 -o /dev/null https://apps.nextcloud.com/api/v1/apps.json 2>/dev/null && break
        sleep 5
    done
fi
# When the container stops, what runs may end, two minutes at most: an upload cut off here damages the file it replaces
# (nextcloud/server issue 62853). php-fpm gets the right signal, but gives its workers no time, and dinit kills after 10 s.
if [ "$0" = /start.sh ] && [ "$(id -u)" = 0 ]; then
    printf '[global]\nprocess_control_timeout = 120\n' > /usr/local/etc/php-fpm.d/zz-kiwi.conf
    grep -q '^stop-timeout' /etc/dinit.d/php-fpm || printf '\nstop-timeout = 130\n' >> /etc/dinit.d/php-fpm
fi
