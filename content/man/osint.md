---
title: OSINT lookup
desc: public info on a username or email
order: 11
---
Looks up public information for people and email addresses. With **auto**, an address with `@` is checked as an email and anything else as a username. 5 lookups per minute.

For IP addresses, domain names, and a domain's email security (SPF, DKIM, DMARC), use [scan](/scan/). To check whether a message is genuine, use [email](/email/).

A check that fails or times out is reported as such. It does not mean nothing exists.

## Username

Checks GitHub, GitLab, Hacker News, Docker Hub, and npm. npm is searched for public packages the name maintains, so an account with no packages shows as not found. The same name on two sites need not be the same person.

## Email

Nothing is sent to the address. The domain is checked through Cloudflare DNS:

- mail servers, whether the domain accepts mail, and the mail provider they belong to. A domain without mail servers can still get mail at its own address
- whether the domain has a website address
- free and disposable providers, from short built-in lists

This does not show whether the mailbox exists.

## Privacy

The services above are asked from Cloudflare's edge and do not see your IP address. They do see what you look up.
