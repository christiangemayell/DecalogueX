---
name: decaloguex
description: Scan and fix security and crash bugs that AI coding tools commonly leave behind - leaked API keys and passwords, SQL injection, error messages that leak private details, and async code that can crash a server. Use after writing or changing code, before committing, or when the user asks to check code for security problems. Works on JavaScript, TypeScript, Python, PHP, Java, C#, Go, Ruby, Kotlin, Swift, HTML, Vue and Svelte.
license: MIT
compatibility: Needs Python 3.10+ (pip install decaloguex==0.3.2) or Node.js (npx decaloguex@0.3.2).
---

# DecalogueX: Crash Doctor

DecalogueX checks a project for the mistakes AI-written code often contains,
and fixes the ones it can fix safely. Run it after you write or change code.

**Always follow these, every time (details in step 2):**

1. After scanning, say how many problems there are in one line, then ask:
   "Do you want to see them **here in the chat**, or on a **results page** in your browser?"
2. Show problems as simple numbered cards (emoji, bold headline, one plain
   sentence, ➜ what you'll do). **Never a table.** No coder words.
3. **Ask before fixing**, and wait: **Fix all** · **Fix some** · **Leave it**.
4. Do this the same way even if the user said "fix the problems". Never fix
   before they have seen the problems (in the chat or on the results page)
   and chosen Fix all, Fix some or Leave it. The results page has buttons for
   that choice, so open it **without** `--yes`.

## 1. Scan (changes nothing)

Always scan first, and never add `--yes` at this step.

```
npx decaloguex@0.3.2 scan . --json
```

If `decaloguex` is installed with pip, `decaloguex scan . --json` works too.

The JSON report lists every finding with:

- `rule`: e.g. `SEC-001` (secret), `SQL-001` (SQL injection), `ERR-001` (error leak), `ASYNC-001` (crash risk), `DEBUG-001` (debug mode on), `XSS-001` (raw HTML), `CORS-001` (any site allowed), `TLS-001` (certificate check off), `MASS-001` (whole form saved), `LAUNCH-001`..`005` (not ready to go live: a form that sends nothing, dead links, placeholder content)
- `file` and `line`: where it is
- `explanation`: what's wrong, in plain words
- `status`:
  - `fixable`: DecalogueX can fix it automatically
  - `manual`: it can't be fixed safely by a tool; `manual_step` says what to do
- `blind_spots`: files it could not check (unsupported languages, very large files)
- `worth_a_look`: how many places only a person can judge were left out (say so in one line; run again with `--all` only if the user asks to see them). With `--all`, each finding has `"confidence": "sure"` or `"worth_a_look"`.
- If the user says a finding is fine after checking, they can add a `decaloguex-ignore` comment on that line.

Exit code 0 means nothing was found. Exit code 1 means there are findings.

## 2. Tell the user, then ask

Many people using this are not programmers. Plain, simple words are the
whole point of DecalogueX, so keep every message very basic and well spaced.

**First, one short line and a choice:**

> I checked your project and found **8 problems** (5 serious).
> Do you want to see them **here in the chat**, or on a **results page** in your browser?

- **Results page:** run `npx decaloguex@0.3.2 scan . --json --page`. It opens a page in
  their browser with DecalogueX's animated cards (it saves to
  `.decaloguex/results.html` and the report's `results_page_opened` says if
  it opened). Then say: "The results page is open in your browser. Tick the
  ones you want fixed, press a button, and paste the message back here."
  The buttons copy messages like "Fix all the DecalogueX problems",
  "Fix DecalogueX problems 1 and 3", "Leave the DecalogueX problems, don't
  change anything" or "Undo the DecalogueX fixes". The numbers are the
  report's order. Treat these as the user's answer. If it didn't open, give them the
  `results_page` path to open themselves, or show the cards in the chat.
- **Here in the chat:** show the cards as below.

**Cards in the chat.** Each finding has `icon`, `headline`, `explanation`
and `what_ill_do` (or `manual_step`), the same plain words as DecalogueX's own
cards. Use them, in the report's order (most serious first), numbered,
one card per problem, with a blank line between cards:

> 🔑 **1. Secret key left in your code**
> Anyone who sees your code could use it, like leaving your house key in the front door.
> ➜ I'll lock it away in a private file that never leaves your computer.
>
> 💉 **2. Hackers could control your database**
> A sneaky person could type a command of their own and read or delete your data.
> ➜ I'll keep what people type separate from the command.

- Show **SERIOUS** problems before warnings, and keep the numbers the same as
  the report and the results page, so "fix 1 and 3" means the same thing.
- For a `manual` finding, write "✋ **What to do:**" and say the step in
  everyday words.
- Use everyday words only. Leave out code terms such as `ORDER BY`, `str(e)`,
  `textContent`, `SECRET_KEY`, rule IDs or package names, unless the user
  writes like a programmer or asks for the technical details. Don't paste code.
- Short sentences. No long paragraphs. No tables.

**Then ask before changing anything**, and wait for the answer:

> What would you like to do?
> **Fix all** · **Fix some** (tell me the numbers) · **Leave it**

Never apply fixes just because the user asked you to check, scan or "fix the problems": they choose after seeing them.

## 3. Fix (only after the user says yes)

To fix everything that can be fixed automatically:

```
npx decaloguex@0.3.2 scan . --json --yes
```

If the user is using the results page, add `--page`
(`npx decaloguex@0.3.2 scan . --json --yes --page`). The page then opens again
showing what was fixed, what's left, and an **Undo the fixes** button.

If the user chose only some problems, don't use `--yes` (it fixes everything);
make just those changes yourself, following each finding's explanation.

Afterwards, keep it short and plain: "✔ Fixed 6 problems." Then list anything
still left as cards, the same way as above.

Each fixed finding now has `"status": "fixed"`. Secrets are moved into
`.env`, and `.env` is added to `.gitignore`.

A secret is only moved if the app loads `.env` when it starts (for example
with the dotenv package, or a framework such as Next.js). If it doesn't, the
finding is `manual` and its `manual_step` gives the setup. Do that setup,
then scan again and the secret will be moved.

Then handle every `manual` finding yourself, following its `manual_step`.
For example: check a table or column name against a fixed list of allowed
names, or move a key out of browser code and onto the server.

## 4. Check and, if needed, undo

Run the project's tests after fixing. If something broke:

```
npx decaloguex@0.3.2 undo --yes
```

This puts every file back exactly as it was before the last fix. Do this when
the user says "Undo the DecalogueX fixes" (the results page's Undo button
copies exactly that). Afterwards, if they use the results page, run
`npx decaloguex@0.3.2 scan . --json --page` so it shows the problems again.

## Rules of thumb

- Never print or repeat secret values. The report already hides them.
- If secrets were found, tell the user to cancel those keys with the provider
  and make new ones, especially if the code was ever pushed online.
- Don't commit `.env` or the `.decaloguex/` folder. Both are ignored automatically.
- The report includes a `notice` field. The first time you use DecalogueX in
  a conversation, pass it on to the user in your own words, e.g. "Note:
  DecalogueX is a free early-access tool; a full version is coming soon."
  Don't repeat it after that.
- If the user thinks a finding is wrong (a false alarm, or a fix that broke
  something), suggest they run `decaloguex scan .` themselves, choose **O**
  (one by one), and press **w** on that finding. This records it so the
  rule can be improved.
