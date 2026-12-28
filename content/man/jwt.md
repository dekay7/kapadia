---
title: JWT decoder
desc: decode a json web token
order: 10
---
Shows the header, payload, and signature of a token.

**The signature is not verified.** A token that decodes is not a token you can trust: anyone can write one. Verify it on your server with the right key.

- `exp` (expiry), `iat` (issued at), and `nbf` (not before) are shown as UTC dates. Expiry and not-before are checked against your device's clock.
- An empty signature means the token is unsigned.
- For an encrypted token (JWE, five parts) only the header can be read.

The payload of a signed token is only encoded, so anyone holding it can read it. Everything runs in your browser.
