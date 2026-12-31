---
title: JSON API
desc: the endpoints behind the tools
order: 21
was: api-reference
---

The server-backed tools on kapadia.org can also be called directly from scripts or AI assistants as simple JSON endpoints, with no account or API key needed.

## Quick start

Every endpoint uses a standard `GET` request and returns uncached JSON. For example:

```sh
curl "https://kapadia.org/api/info"
curl "https://kapadia.org/api/dns?domain=example.com"
```

See the [API reference](/api/) for every endpoint, parameter, response field, and error, or connect an AI assistant to `https://kapadia.org/mcp`.

## Privacy

Requests are processed on the fly and are not logged or stored by kapadia.org.
