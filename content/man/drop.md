---
title: File drop
desc: send files directly between devices
order: 15
---
Transfers files directly between two devices in your browser with end-to-end encryption. No accounts, no links to share, and no files ever touch a server.

## Two ways to connect

- **Nearby (same Wi-Fi):** Open `kapadia.org/drop` on two devices on the same network. They discover each other automatically under random two-word names (such as `amber-fox`). Select the other device and drop a file.
- **Pair with code:** Use this when the devices are on different networks (for example, a phone on cellular and a laptop on Wi-Fi). Press **create code** on one device and enter the 6-digit code on the other. At most two devices can join a pairing code.

You can also jump straight to a pairing code from the prompt with `drop 482917`.

## Security and verification

1. **Direct peer-to-peer:** Files stream directly between browsers over a WebRTC DataChannel (DTLS-encrypted), never through kapadia.org.
2. **End-to-end encryption:** Both browsers run a commit-before-reveal ephemeral ECDH P-256 key exchange and derive separate directional AES-256-GCM keys for sending and receiving, with unique nonces and authenticated chunk sequence numbers.
3. **Verification code:** Both screens show the same 8-character (40-bit) verification code derived from the session keys and WebRTC DTLS fingerprints. Check that they match before pressing **accept** to confirm nobody tampered with the connection.
4. **Explicit consent:** No file bytes are sent until the receiving device clicks **accept**.
5. **Integrity check:** The receiving browser verifies the file's SHA-256 hash before saving it, sends an encrypted confirmation back to the sender, and strips path traversal or control characters from incoming filenames.

## Limits

- **File size:** Up to 512 MB per transfer so mobile browsers do not run out of memory.
- **Both devices must stay open:** Because nothing is stored on a server, both tabs must remain open until the transfer finishes.
- **Strict firewalls:** Some corporate or carrier networks block direct WebRTC peer-to-peer connections. If a direct connection fails, try connecting both devices to the same Wi-Fi network.

## Privacy

- kapadia.org runs a lightweight signaling worker at `/ws/drop` that only relays connection handshakes between peers. Nothing is stored or logged.
- In **nearby** mode, your public IP address is hashed with a salt on Cloudflare's edge to group devices on the same network. Other devices never see your IP address.
- WebRTC uses Cloudflare's STUN server (`stun.cloudflare.com`) to discover how to reach your device across NAT.
