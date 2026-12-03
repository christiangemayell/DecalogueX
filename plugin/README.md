# DecalogueX for Claude

DecalogueX finds and fixes the security and crash mistakes that AI coding
tools often leave behind, and explains every problem in plain English that
anyone can understand, even if you have never written code yourself.

Ask Claude to "check my project for problems". Claude runs DecalogueX on
your project, shows each problem as a simple card (what's wrong, why it
matters, and what it will do), and asks before changing anything. You can
see the results in the chat or on a results page in your browser, choose
which problems to fix, and undo every fix.

## Install

In Claude Code:

```
/plugin install decaloguex --marketplace christiangemayell/decaloguex
```

## What this plugin runs, sends and fetches

- **Runs:** the DecalogueX program on your own computer, with a fixed
  version: `npx decaloguex@0.3.2`. Its source code is public at
  https://github.com/christiangemayell/decaloguex.
- **Fetches (once):** the first time, `npx` downloads DecalogueX from npm
  (registry.npmjs.org) and its Python part from PyPI (pypi.org and
  files.pythonhosted.org).
- **Reads:** the files in the project you ask it to check. Your code never
  leaves your computer.
- **Changes:** only the files you agree to fix. Every change is saved first
  so it can be undone.
- **Opens:** if you choose the results page, a page saved inside your
  project's `.decaloguex` folder, in your own browser. It loads nothing from
  the internet.
- **Sends:** anonymous usage counts to PostHog (eu.i.posthog.com): things
  like how many problems each rule found. Never your code, file names,
  secrets or anything that identifies you. A notice tells you before
  anything is sent, and `decaloguex telemetry off` switches it off.
  Full details: https://github.com/christiangemayell/decaloguex/blob/main/PRIVACY.md

## Needs

Node.js (for `npx`) and Python 3.10 or newer.

## Licence

MIT. Free and open source.
