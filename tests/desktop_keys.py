"""A desktop's signing key and its signed requests, for the tests (clientagent.request_text), and the control node's answers:
openssl as its agent runs it."""
import base64
import functools
import subprocess
import tempfile

from kiwiserver import clientagent


def openssl(*args, data=b""):
    return subprocess.run(["openssl"] + list(args), input=data, capture_output=True, check=True).stdout


@functools.lru_cache(maxsize=None)
def pair(which="one"):
    """(the private key as its agent keeps it, its public half as the control node does): another one for each `which`."""
    pem = openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout")
    return pem.decode(), base64.b64encode(openssl("ec", "-pubout", "-outform", "DER", data=pem)).decode()


def headers(pem_path, what, name, when, answers, body=None):
    """The headers of a request signed with the key in this file; `answers`: the public key it checks the answer with."""
    held = clientagent.held_sum(answers)
    sign = base64.b64encode(openssl("dgst", "-sha256", "-sign", pem_path, data=clientagent.request_text(what, name, when, held, body).encode()))
    return {"X-Kiwi-Client": name, "X-Kiwi-Time": str(when), "X-Kiwi-Answers": held, "X-Kiwi-Sign": sign.decode()}


def by_control(text, which="control"):
    """What the control node signs an answer with (answers.py): `text` with the pair whose public half is pair(which)[1]."""
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
        f.write(pair(which)[0])
        f.flush()
        return base64.b64encode(openssl("dgst", "-sha256", "-sign", f.name, data=text.encode())).decode()


def answer(what, name, body, which="control"):
    """The signature that comes with a desktop's `what` ("profile", "agent")."""
    return by_control(clientagent.answer_text(what, name, body), which)


# curl stand-ins sign each reply for the request they actually received.
REPLY = r'''
for arg; do case $arg in "X-Kiwi-Sign: "*) nonce=${arg#*: } ;; "X-Kiwi-Client: "*) name=${arg#*: } ;;
    "X-Kiwi-Answers: "*) with=T/control.${arg#*: }.pem ;; esac; done
[ -f "$with" ] || with=T/control.pem       # (a desktop that has the pair after this one already is answered with that one)
reply() {
    [ -n "$h" ] && [ -f "$o" ] && [ -n "$nonce" ] || return 0
    what=${u##*/}
    if [ ! -e "T/replay.$what" ]; then
        printf 'client-%s-is\n%s\n%s\n%s' "$what" "$name" "$nonce" "$(sha256sum < "$o" | cut -d' ' -f1)" |
            openssl dgst -sha256 -sign "$with" | base64 -w0 > "T/reply.$what"
    fi
    printf 'X-Kiwi-Reply: %s\r\n' "$(cat "T/reply.$what")" >> "$h"
}
trap reply EXIT
'''


def encrypted_disk(write, home, cut=""):
    """One password per line. A Tang binding opens its own slot, even after another slot is removed."""
    import fake_token
    fake_token.reader(home + "/bin", "echo %s" % fake_token.token(fake_token.ONE))
    for command, script in {
        "findmnt": 'case "$*" in *FSTYPE*) echo ext4 ;; *) echo /dev/mapper/root ;; esac',
        "lsblk": 'case "$*" in *NAME,TYPE*) echo "/dev/mapper/root crypt"; echo "/dev/vda3 part" ;; *) echo "/dev/vda3 crypto_LUKS" ;; esac',
        "systemctl": 'case "$1" in is-system-running) if [ -e busy ]; then echo starting; else echo running; fi ;; list-units) exit 0 ;; *) exit 1 ;; esac',
        "clevis": r'''case $2 in
            list) awk '/^clevis-key$/ {print NR-1 ": tang {}"}' keys ;;
            pass) [ ! -e offline ] && echo clevis-key ;;
            *) exit 1 ;; esac''',
        "cryptsetup": cut + r'''echo "$*" >> cryptsetup
case "$1" in
open) if [ "$3" = --key-slot ]; then [ "$(cat)" = "$(sed -n "$(($4+1))p" keys)" ] || exit 2
      else grep -qxF "$(cat "$4")" keys || exit 2; fi ;;
luksUUID) echo abcd-1234 ;;
luksDump) echo 'Version: 2'; echo Keyslots:; awk 'NF {print "  " NR-1 ": luks2"}' keys; echo Tokens:; echo Digests: ;;
luksHeaderBackup) cp keys "$4" ;;
luksHeaderRestore) cp "$5" keys ;;
luksKillSlot) sed -i "$((${!#}+1))s/.*//" keys ;;
luksAddKey) [ ! -e add-fails ] || { echo "No space left" >&2; exit 1; }
    grep -qxF "$(cat "$4")" keys || exit 2; { cat "$6"; echo; } >> keys ;;
*) exit 1 ;; esac''',
    }.items():
        write("bin/" + command, "#!/bin/bash\ncd " + home + "\n" + script.replace("%(t)s", home) + "\n", 0o755)
