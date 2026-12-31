---
title: OSINT lookup
desc: find a person, username or email
order: 11
---

Finds where a person is listed on people-search sites and how to opt out, which social sites have a username, or what an email address says about its owner's mail provider.

## How to use it

Type one of these and click **look up**. The tool works out which one it is, or you can pick it yourself.

- **Name**, with an optional US city and state: `jane doe, chicago, il`
- **Username**: `janedoe`
- **Email address**: `jane@example.com`

## Name lookup

You get a list of US people-search sites (data brokers), each with two links:

- **search** opens that site's results with the name filled in. Social Catfish says **open site** instead, because its results cannot be linked to. BeenVerified does too unless you add a state.
- **opt out** opens the site's own removal form.

Open the search first. Many forms ask for the link to your listing. Use a separate email address for opt outs, and check again after a few months, because listings can come back.

The tool does not say whether you are listed. These sites block automated lookups, and most forbid them in their terms, so the search has to happen in your browser. A "just a moment" or captcha page there is normal.

Below the brokers are name searches for the big social sites. Most need you to be signed in.

## Username lookup

Checks social and developer sites for a public profile.

- **found** means the site shows a public profile with that username. It may belong to someone else.
- **not found** means the site said there is no such account.
- **check yourself** means the site gave no clear answer. The account may still exist. LinkedIn and Reddit always appear here because they block automated checks, and Instagram and Facebook usually do.

## Privacy

Names are handled in your browser and are not sent to kapadia.org. When you open a link, that site sees the search and your IP address.

Username and email lookups run from our server, so those sites do not see your IP address. kapadia.org does not log your searches.

## Fair use

Look up yourself, or people who would be fine with it. Do not use the results to decide on a job, a tenancy, credit or insurance. US law (the FCRA) requires a licensed screening company for that.

## Credits

Opt out pages were cross-checked with the [Big Ass Data Broker Opt-Out List](https://github.com/yaelwrites/Big-Ass-Data-Broker-Opt-Out-List) by Yael Grauer, which covers more sites, and link formats with the MIT-licensed [Hermes Agent](https://github.com/NousResearch/hermes-agent) broker files.
