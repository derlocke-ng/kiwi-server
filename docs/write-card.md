# Write an SD card

A board starts from its disk image on an SD card ([Boards](boards.md)). Beside
**Download** on **Image ready**, **Write card…** writes the card for you:

- in this computer (Kiwi Server): a card in its card reader, written through
  UDisks2; the computer's password dialog asks, as for **Write stick…**;
- in a machine of the network (the control page, Kiwi Server, Kiwi): a card in
  the card reader of a machine that is set up, written over its SSH. The machines
  report their SD cards and USB drives with their status.

Nothing writes a card unasked. **Download** stays: any image writer
(balenaEtcher, Raspberry Pi Imager, GNOME Disks, an app on a phone) writes the
same file.

## What is offered

| The drive | |
|---|---|
| an SD card in a reader (USB, or the board's own slot) | offered |
| a USB stick or disk, a card over 256 GB | only with its name (`sdb`) typed |
| the system disk, a disk with anything mounted, an open LUKS volume, LVM, swap, a RAID member | never |
| a disk the network knows: a data disk in a machine's settings or report | never |
| write-protected, too small for the image, without a by-id name | never |
| an internal disk, an eMMC | not listed |

A drive opens its own page first: model, size, serial, and every partition
with its file system and label. A desktop's automount of the card itself is
unmounted before the write.

## How it is written

- The drive is named by its `/dev/disk/by-id/` name. Right before the first
  byte it is looked at again: the same size, serial and partitions as shown,
  or nothing is written. Then it is opened once, for this write alone, and
  kept open until it is read back: another card under that name is never
  written, and a second write of it at the same time writes nothing.
- In a machine of the network these checks run there, with the drive open.
  The machine needs python3, and Linux 5.15 or newer, which tells one card in
  a reader from the next.
- The image's SHA-256 is compared with the one its build took, kept beside
  the image. An image without it is built again.
- The `.img.xz` is unpacked as it is written.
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
