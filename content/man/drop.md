---
title: File drop
desc: send files directly between devices
order: 2
---
Transfers files directly between two devices in your browser with end-to-end encryption. No accounts, no links to share, and no files ever touch a server.

## Two ways to connect

- **Nearby (same Wi-Fi):** Open `kapadia.org/drop` on two devices on the same network. They discover each other automatically under random two-word names (such as `amber-fox`). Select the other device and drop a file.
- **QR or code:** Pairs devices that are not on the same network, but a direct connection is not guaranteed across networks (see limits). Choose **qr or code** on one device, then scan the QR code with the other device's camera app and open the link. Without a camera, enter the 6-digit code instead. At most two devices can join.

You can also jump straight to a pairing code from the prompt with `drop 482917`.

## Security and verification

1. **Direct peer-to-peer:** Files stream directly between browsers over a WebRTC DataChannel (DTLS-encrypted), never through kapadia.org.
2. **End-to-end encryption:** Both browsers run a commit-before-reveal ephemeral ECDH P-256 key exchange and derive separate directional AES-256-GCM keys for sending and receiving, with unique nonces and authenticated chunk sequence numbers.
3. **Verification code:** Both screens show the same 8-character (40-bit) verification code derived from the session keys and WebRTC DTLS fingerprints. The sender must confirm the codes match before anything is sent, including the file name. If your other device shows a different code, or none, cancel: a stranger may have connected. After scanning a QR code there is nothing to compare (see below).
4. **Consent on both sides:** No file bytes are sent until the sender confirms and the receiving device clicks **accept**.
5. **Integrity check:** The receiving browser verifies the file's SHA-256 hash before saving it, sends an encrypted confirmation back to the sender, and strips path traversal or control characters from incoming filenames.

### What the QR code adds

- The QR code holds the 6-digit code plus a random 128-bit secret. The secret goes from one screen to the other camera. It sits in the part of the link after `#`, which browsers do not send to a server, and is removed from the address bar once read.
- Both devices prove they know the secret, tied to that connection's encryption keys. This replaces comparing codes by eye. If the device you scanned cannot prove it, nothing is sent.
- The sender still presses **send** and the receiver still presses **accept**.
- Anyone who can see or photograph the QR code can use it, so show it only to your own device. It is hidden while a device is connected, and **new code** replaces it.
- Only scan a code that is on your own device. A link someone sends you would pair you with them.
- File drop never asks for camera access. Your phone's camera app does the scanning.

## Limits

- **File size:** Up to 512 MB per transfer so mobile browsers do not run out of memory.
- **Both devices must stay open:** Because nothing is stored on a server, both tabs must remain open until the transfer finishes.
- **Same network works best:** Files go directly between devices, with no relay server. Across different networks, such as a phone on cellular and a laptop on Wi-Fi, the connection often fails because many cellular, corporate and strict home networks block direct connections. For a reliable transfer, put both devices on the same Wi-Fi network.

## Privacy

- kapadia.org runs a lightweight signaling worker at `/ws/drop` that only relays connection handshakes between peers. No files or handshakes are stored or logged. A short-lived counter in edge memory and cache limits connection attempts, as described on the privacy page.
- In **nearby** mode, your public IP address (or IPv6 /64 prefix) is hashed on Cloudflare's edge to group devices on the same network. People sharing your public address, such as on public Wi-Fi, a VPN or some mobile networks, also appear as nearby.
- A direct connection needs an address, so the device you pair with can learn your public IP address, even before you accept a file. The same goes for anyone who joins your pairing code.
- WebRTC uses Cloudflare's STUN server (`stun.cloudflare.com`) to discover how to reach your device across NAT.
