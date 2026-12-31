# Security policy

## Reporting a vulnerability

Report it privately: [open a security advisory](https://github.com/dekay7/kapadia/security/advisories/new). Please do not open a public issue or pull request.

Include:

- the affected URL, endpoint, or file
- steps to reproduce, with a proof of concept if you have one
- what an attacker could do with it

## What to expect

This is a personal project, so timing is best effort. I aim to reply within 7 days, keep you updated until it is resolved, and credit you in the advisory if you wish. Please give me up to 90 days to fix it before disclosing publicly. There is no bug bounty.

## Supported versions

Only the live site, built from the `master` branch.

## Scope

In scope:

- `kapadia.org`, including its tools, `/api/*` and `/mcp`
- the plain HTTP and file drop Workers
- the code in this repository

Examples: cross-site scripting, server-side request forgery, rate limit bypass, exposure of another visitor's data, or a flaw in file drop that lets someone read or redirect a transfer.

Out of scope:

- Cloudflare and other third-party services the site uses (report those to the provider)
- denial of service and volumetric attacks
- social engineering or physical attacks
- automated scanner output or missing best-practice headers with no demonstrated impact
- results about a third-party target that a tool looked up

## Testing rules

- Test only with your own data and devices.
- Keep request volume low and do not try to degrade the service.
- Do not use the tools to probe systems you are not allowed to test.
- If you reach data that is not yours, stop, do not keep it, and report it.

Good-faith research that follows this policy is welcome, and I will not pursue legal action against you for it.
