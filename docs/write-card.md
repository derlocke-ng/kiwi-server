# Write an SD card

A board starts from its disk image on an SD card ([Boards](boards.md)). On
**Image ready**, **Write card…** is beside **Download** on the control page
or **Save…** in Kiwi Server. Choose where to write the card:

- in this computer (Kiwi Server): a card in its card reader, written through
  UDisks2; the computer's password dialog asks, as for **Write stick…**;
- in a machine of the network (the control page, Kiwi Server, Kiwi): a card in
  the card reader of a machine that is set up, written over its SSH. The machines
  report their SD cards and USB drives with their status. If a machine reports
  that it lacks python3, its drives are listed with an explanation and cannot
  be selected. The command checks again over SSH before writing.

You can also save the file. Any image writer
(balenaEtcher, Raspberry Pi Imager, GNOME Disks, an app on a phone) writes the
same file.

## What is offered

| The drive | |
|---|---|
| an empty SD card in a reader (USB, or the board's own slot) | offered |
| a card with something on it, a USB stick or disk, a card over 256 GB | only with its name (`sdb`) typed |
| the system disk, a disk with mounts other than desktop automounts, an open LUKS volume, LVM, swap, a RAID member | never |
| a disk the network knows: a data disk in a machine's settings or report | never |
| write-protected, too small for the image, without a by-id name | never |
| an internal disk, an eMMC | not listed |

A drive opens its own page first: model, size, serial, and every partition
with its file system and label. A desktop's automount of the card itself is
unmounted before the write.

## How it is written

- Before writing, Kiwi checks the drive's `/dev/disk/by-id/` name, size,
  serial number and partitions again. If they have changed, it stops.
  It keeps the drive open until it has read the image back.
- In a machine of the network these checks run there, with the drive open.
  The machine needs python3, which Fedora CoreOS does not have, and Linux 5.15
  or newer, which tells one card in a reader from the next.
- The image's SHA-256 is compared with the one its build took, kept beside
  the image. If the SHA-256 file is missing, build the image again.
- Kiwi writes a plain `.img` directly and unpacks an `.img.xz` as it writes.
- The card's first MiB is cleared first and written last; then the whole image
  is read back from the card and compared.
- A card that does not read back, or a write that was stopped, is left without
  a partition table, and the job says so. When the connection to the machine
  breaks, the job says the card may be half written: look at it again before
  it is used.

## From the command line

```bash
kiwi-server card ~/kiwi/fleet.yaml opi     # the SD cards in this computer, and what becomes of each
kiwi-server card ~/kiwi/fleet.yaml opi /dev/disk/by-id/usb-Generic_SD_MMC_0001-0:0     # asks, writes, reads back
kiwi-server card ~/kiwi/fleet.yaml opi --on lime     # the card reader of the machine lime
```

To write without a prompt, check the drive in the `--porcelain` output and
pass its `seen` value with `--erase --seen MARK`. For a card with something on it, a
USB drive or a card over 256 GB, also give its name with `--typed NAME` (for example, `--typed sdb`).
