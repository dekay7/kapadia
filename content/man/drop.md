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
4. Choose or drop a file. The other device is asked to accept before the transfer starts.
5. Keep both pages open until it finishes. An interrupted transfer has to start again.

Transfers across different networks may not connect because routers and firewalls often block direct device-to-device links. Use the same Wi-Fi for the most reliable transfer.

## Large files

There is no size limit on our side. The receiving device needs enough free space.

- Files up to 512 MB are held in memory and then saved.
- Larger files in Chrome and Edge are written straight to the place you choose.
- Larger files in Safari and Firefox are kept in the browser's private storage until you save them, so they can need twice the space. The browser may set its own limit.
- Private windows may only accept files up to 512 MB.

The receiving device checks the whole file before you can save it, and deletes it if anything is missing or changed. The check value shown is only for this transfer and is not the file's SHA-256.

## Privacy

Files travel directly between your two devices and are encrypted in transit. kapadia.org only helps the two devices find each other and never sees or stores your files.

A large file held in private storage is not encrypted there. It is deleted when you clear it, cancel, or accept another file. If the page closes first, it is deleted the next time you open file drop in that browser.
