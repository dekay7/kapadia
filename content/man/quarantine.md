---
title: Command quarantine
desc: explain a risky shell command
order: 4
---
A static reading of POSIX shell (`sh`, `bash`) commands. It lists the stages of the command and flags risky patterns. It never runs anything and never calls a command safe.

## Findings

| Rule | Meaning |
|---|---|
| CQ001 | a remote response flows into a shell or interpreter |
| CQ002 | text is evaluated through `eval`, `source`, or an interpreter's `-c` |
| CQ003 | privilege escalation (`sudo`, `doas`, `su`) |
| CQ004 | decoded, decrypted, or extracted data feeds execution |
| CQ005 | a scheduled task, service, or startup location is changed |
| CQ006 | a path that commonly holds credentials is referenced |
| CQ007 | a broad destructive deletion |
| CQ008 | sensitive local data may be uploaded |
| CQ009 | a remote artifact looks mutable or unpinned |
| CQ010 | certificate verification is off while fetching code to run |
| CQ011 | code to run is fetched over plain HTTP |
| CQ012 | no integrity check is visible before running remote code |
| CQ013 | a shell startup file is written to |
| CQ014 | hidden or unsupported syntax lowers confidence |

A finding is something to inspect, not proof of bad intent. `curl ... | sh` may be a normal installer, but you have not read what it runs. Download it to a file, read it, check its signature or checksum, then decide.

## Limits

- No finding does not mean harmless. Variables, aliases, functions, remote content, and local files are not evaluated, and here-documents are not parsed.
- PowerShell, CMD, Fish, and other languages are not supported.
- Up to 32768 characters and 4096 tokens are analyzed.

## Privacy

The command stays in the page. It is not sent or stored. The copy report button leaves the command out of the report.
