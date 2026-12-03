# DecalogueX privacy policy

DecalogueX runs on your own computer. **Your code never leaves your computer.**

## What is sent

After each scan, DecalogueX sends anonymous usage counts to PostHog
(stored in the EU, at eu.i.posthog.com), so the tool can be improved:

- the DecalogueX version, your operating system and Python version
- how many files of each coding language were checked
- how many problems each rule found (for example "SQL-001: 2")
- what you chose (fix all, one by one, or nothing) and which fixes were
  accepted, skipped or failed the safety check
- what DecalogueX couldn't check (for example a language it can't read yet)
- roughly how long the scan took
- findings you marked as wrong, as counts by rule and reason
- a random ID for your computer and a random ID for each project, so users
  and projects can be counted without knowing who or what they are

## What is never sent

Your code, file names, folder names, project names, secrets, error
messages, or anything that could identify you. IP addresses are not stored.

## Your choices

- A notice tells you about the usage counts the first time DecalogueX runs,
  before anything is sent.
- Switch it off any time: `decaloguex telemetry off`
- It is also off if you set `DO_NOT_TRACK=1` or `DECALOGUEX_TELEMETRY=off`,
  and on automated test servers.
- Everything sent is also written to a log on your own computer
  (`~/.decaloguex/telemetry.log`), so you can check exactly what was sent.

## How long it's kept

Usage counts are kept in PostHog for up to one year, then deleted.

## Who we are

DecalogueX is a free, open-source tool (MIT licence).
Questions: https://github.com/christiangemayell/decaloguex/issues
