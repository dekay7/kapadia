---
title: Email header analyzer
desc: check if an email is genuine
order: 6
---

Checks the hidden technical headers of an email to help tell if it really came from the sender it claims.

## How to use it

1. Copy the raw headers (or "Show original" / "View message source") from your mail app. The tool page includes quick steps for Gmail, Outlook, Apple Mail, and Thunderbird.
2. Paste them into the box and click **check email**.
3. Review the verdict and the three authentication checks (**SPF**, **DKIM**, and **DMARC**), which confirm whether the sender's domain vouches for the message.

## Privacy

Header analysis runs entirely in your browser and never reads the email body. Nothing is sent anywhere unless you click the optional background check button.
