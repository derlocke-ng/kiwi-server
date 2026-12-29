# The kiwi-server toolchain: the three build tools an ostree desktop does not
# ship, and age 1.3 or later for a computer whose own age is older (store.py: a
# post-quantum store). kiwi-server runs ONE tool per container invocation with the output and
# cache directories bind-mounted at the same paths, e.g.
#   podman run --rm -v "$OUT:$OUT:z" localhost/kiwi-server-toolchain butane --strict ...
# so the image needs no entrypoint and no scripts of its own.
FROM registry.fedoraproject.org/fedora:latest

RUN dnf -y install --setopt=install_weak_deps=False \
        gnupg2 butane coreos-installer xorriso cpio gzip curl util-linux \
        xz e2fsprogs nss-tools age bash \
    && gpgv --version \
    && dnf clean all

WORKDIR /work
