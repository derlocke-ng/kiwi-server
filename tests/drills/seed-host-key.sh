# Run inside the VM host's seed directory, before making the cloud-init ISO.
# The drill compares against this public fingerprint, independently of the SSH connection.
ssh-keygen -q -t ed25519 -N '' -f host
chmod 600 user-data
{
    printf 'ssh_keys:\n  ed25519_private: |\n'
    sed 's/^/    /' host
    printf '  ed25519_public: '
    cat host.pub
} >> user-data
ssh-keygen -lf host.pub | awk '{print $2}' > fingerprint
