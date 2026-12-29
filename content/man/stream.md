---
title: Phone webcam
desc: use your phone as a webcam in obs
order: 3
---
Sends your phone's camera to OBS as a browser source. There is no app to install and no account.

## Set it up

1. Open `kapadia.org/stream` on your computer and press **copy the obs link**.
2. In OBS, add a **Browser** source, paste the link as its URL, and set the size to 1920 x 1080.
3. Scan the QR code with your phone's camera app, open the link, and press **start camera**.

The picture appears in OBS within a few seconds and sharpens over the next ten or so. To use it in video calls, press **Start Virtual Camera** in OBS and choose **OBS Virtual Camera** in the call.

## Next time

Both links keep working. OBS remembers its own, so bookmark the page on your phone, open it, and press **start camera**. OBS connects by itself, and reconnects if the network drops.

**new links** makes an unrelated pair. Older links still work with each other, so replace the URL in OBS if a link has leaked.

## Tips

- Hold the phone sideways for a wide picture. Upright gives a tall one.
- Put both devices on the same Wi-Fi for the sharpest picture and least delay. The phone asks for 1080p at 30 frames per second, and the browser lowers quality when the network is slow.
- Keep the page open and in front. Phones pause the camera when you lock them or switch apps.
- Plug the phone in for long sessions.
- There is no sound. Use a separate microphone.
- When no phone is connected the source is transparent, so nothing shows in your scene.

## Limits

- Some corporate, guest and mobile networks block direct connections. Video is never sent through a server instead, so on those networks it will not connect.
- One phone at a time. If a second phone starts with the same link, it takes over.
- The link can be open in a few places at once, such as several scenes. The phone sends a separate copy to each.

## Privacy and security

- Video goes directly between the two browsers over WebRTC, which encrypts it. kapadia.org relays only the connection handshake, at `/ws/drop`, and does not store or log it.
- Each link holds a random 128-bit secret after the `#`, which browsers do not send to a server. Both sides sign the handshake with it, so kapadia.org or anyone without the link cannot watch or insert video.
- Anyone who has either link can watch or replace your video. Treat them like passwords, and do not show the QR code on stream. Unlike file drop, the link stays in the phone's address bar so it can be bookmarked.
- Only start the camera from a link you made yourself. If someone sends you one, they can watch your video.
- This is the only page on the site that can ask for your camera. It never asks for the microphone.
- The two devices learn each other's IP address. WebRTC uses Cloudflare's STUN server (`stun.cloudflare.com`) to find a route between them.
