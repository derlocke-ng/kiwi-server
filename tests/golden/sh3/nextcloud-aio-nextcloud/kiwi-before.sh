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
