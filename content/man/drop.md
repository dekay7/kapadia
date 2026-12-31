---
title: File drop
desc: send files directly between devices
order: 2
---

Send files straight from one device to another without uploading them to a cloud service.

## How to use it

1. Open `/drop/` on both devices.
2. If both devices are on the same Wi-Fi, pick the other device from the **nearby devices** list.
3. If they are on different networks, switch to **qr or code**, create a code on one device, and scan the QR code or type the 6-digit code on the other.
4. Choose or drop a file. A popup opens on both devices with a large verify code.
5. If both codes are the same, confirm on the sending device, then accept on the other. The code stays on screen during the transfer.
6. When it arrives, press **save file** in the popup.
7. Keep both pages open until it finishes. An interrupted transfer has to start again.

Transfers across different networks may not connect because routers and firewalls often block direct device-to-device links. Use the same Wi-Fi for the most reliable transfer.

## Large files

There is no size limit on our side. The receiving device needs enough free space.

- Files up to 64 MB are held in memory until you save them. In Chrome and Edge that goes up to 512 MB.
- Larger files in Chrome and Edge are written straight to the place you choose.
- Larger files in Safari and Firefox are kept in the browser's private storage until you save them, so they can need twice the space. The browser may set its own limit.
- Safari and Chrome on iPhone and iPad save large files as normal downloads.
- Firefox and other browsers on iPhone and iPad save through the share sheet: choose **Save to Files**. They can only receive files up to 512 MB, so use Safari for larger ones.
- Private windows may only accept files up to 512 MB.

The receiving device checks the whole file before you can save it, and deletes it if anything is missing or changed. The check value shown is only for this transfer and is not the file's SHA-256.

## Privacy

Files travel directly between your two devices and are encrypted in transit. kapadia.org only helps the two devices find each other and never sees or stores your files.

A large file held in private storage is not encrypted there. It is deleted when you press delete or done, cancel, or accept another file. If the page closes or reloads first, a complete file is offered again for one hour when you reopen file drop in that browser. After that, or if the file is incomplete, it is deleted the next time you open file drop.
