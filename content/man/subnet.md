---
title: Subnet calculator
desc: work out network ranges and masks
order: 15
---
IPv4 only. Accepts `10.0.0.5/8`, `10.0.0.5 255.0.0.0`, or a bare address, which means `/32`. Numbers with a leading zero are refused, because some programs read them as octal.

| Field | Meaning |
|---|---|
| network | first address and prefix |
| hosts | first and last assignable address |
| broadcast | last address |
| usable | total minus network and broadcast |
| wildcard | the mask inverted, as used in some access lists |

`/31` (point to point links) and `/32` (single hosts) have no network or broadcast address, so every address is usable.

Everything runs in your browser.
