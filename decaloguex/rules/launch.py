"""
launch.py: is this site ready to go live? (rules LAUNCH-001 to LAUNCH-005)

The other rules look for security and crash problems, which need a back end
(logins, a database, keys). But many vibe-coded projects are simple websites
with no back end at all, and a beta tester's AI-made company site had none of
those problems. It did have launch problems an AI leaves behind:

    LAUNCH-001  a form that says "thank you" but never sends the message
    LAUNCH-002  Privacy, Terms or social links that go nowhere
    LAUNCH-003  placeholder content: fake emails, "Lorem ipsum", 555 numbers
    LAUNCH-004  Tailwind's try-it-out script, which its makers say not to use live
    LAUNCH-005  claims (certifications, statistics, quotes) only the owner can
                confirm are true. "Worth a look": hidden unless --all.

None of these can be fixed by a tool: each card says what to do. They are
only reported when the problem is really there, so a finished site still
gets the approval stamp.
"""

from __future__ import annotations

import re
from pathlib import Path

from decaloguex.models import Finding, Severity

# ===========================================================================
# WHICH FILES
# ===========================================================================

# Files that hold page markup people see: web pages, components and templates.
UI_SUFFIXES = {".html", ".htm", ".vue", ".svelte", ".jsx", ".tsx", ".erb", ".cshtml", ".razor", ".php",
               ".ejs", ".hbs", ".handlebars", ".twig", ".njk", ".liquid", ".astro", ".j2", ".jinja", ".jinja2"}


def is_page_file(path: Path) -> bool:
    return path.suffix.lower() in UI_SUFFIXES


STORYBOOK = re.compile(r"\.stor(?:y|ies)\.", re.IGNORECASE)

# Tags only a web page has. PHP files are often pure code (settings, classes).
PAGE_MARKUP = re.compile(r"<(?:html|body|div|p|span|a|h[1-6]|form|section|button|li|td|header|footer|main|nav)\b",
                         re.IGNORECASE)


def line_at(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


# ===========================================================================
# LAUNCH-001: a form that pretends to send
# ===========================================================================

# Anything that could send the message somewhere: a web request, an email or
# form service, a database, or a form that submits itself the normal way.
SENDS = re.compile(
    r"\bfetch\s*\(|XMLHttpRequest|\baxios\b|\$\.(?:ajax|post|get)\b|sendBeacon|\.submit\s*\(\s*\)|requestSubmit"
    r"|emailjs|formspree|netlify|getform|web3forms|formsubmit|basin|supabase|firebase|firestore|addDoc|setDoc"
    r"|\.insert\s*\(|useMutation|mutate\s*\(|\btrpc\b|graphql|WebSocket|socket\.emit|\bky\s*\(|superagent"
    r"|[\"']use server[\"']|\bmailto:|\bapi\.\w+\s*[<(]|\bclient\.\w+\s*[<(]|\$http|\$fetch|useFetch|ofetch",
    re.IGNORECASE)
# A call that could be handing the data to code that sends it, e.g.
# sendMessage(data) or props.onSubmit(values). `.classList.add(` doesn't count.
HANDS_OFF = re.compile(
    r"(?<![\w.$])(?:props\.)?(?:on[A-Z]\w*|send\w*|submit\w*|save\w*|create\w*|post\w*|add[A-Z]\w*|insert\w*"
    r"|update\w*|mutate\w*|dispatch|emit|handle\w*|login|signIn\w*|signUp\w*|register\w*|subscribe\w*"
    r"|contact\w*|upload\w*|store\w*|persist\w*|track\w*)\s*\(")
# What a fake success message says.
SAYS_SENT = re.compile(r"thank|received|success|message sent|been sent|submitted|get back to you|be in touch"
                       r"|reach out|we'll contact|we will contact|respond within", re.IGNORECASE)
STOPS_SUBMIT = re.compile(r"\.preventDefault\s*\(")
# `await authService.login(...)`: waiting on something means it really goes
# somewhere. (Except `await new Promise(...)`: a pretend delay, the classic fake.)
WAITS = re.compile(r"\bawait\b(?!\s+new\s+Promise)")
# A call on an object whose name ENDS in a word that talks to a server:
# authService.login(), api.post(), db.save(). (Not emailRegex.test(), which
# only checks the email's format: a beta tester's fake form had exactly that.)
SERVICE_CALL = re.compile(r"\b\w*(?:service|api|client|auth|db|store|http|server|backend|repo|mailer|supabase|prisma)"
                          r"\.\w+\s*[<(]", re.IGNORECASE)


def fake_forms(text: str, functions: list[tuple[int, str]]) -> list[Finding]:
    """Form handlers that stop the normal submit, never send, yet say "thank you"."""
    if SENDS.search(text):
        return []  # something in this file sends data: assume the form uses it
    matching = []
    for start, body in functions:
        before = text[max(0, start - 80):start]
        is_submit = "submit" in body.lower() or "submit" in before.lower()
        hands_off = HANDS_OFF.search(body) or WAITS.search(body) or SERVICE_CALL.search(body)
        if is_submit and STOPS_SUBMIT.search(body) and SAYS_SENT.search(body) and not hands_off:
            matching.append((start, body))
    # Keep only the innermost: the page-setup function around a handler matches too.
    innermost = [(s, b) for s, b in matching
                 if not any(s < s2 and s2 + len(b2) <= s + len(b) for s2, b2 in matching)]
    cards = {}
    for start, body in innermost:
        card = _at(text, start + STOPS_SUBMIT.search(body).start(), "LAUNCH-001",
                   "Form shows 'thank you' but sends nothing", Severity.CRITICAL, FAKE_FORM_NOTE)
        cards.setdefault(card.line, card)  # nested handlers can point at the same line
    return list(cards.values())


FAKE_FORM_NOTE = ("When someone fills in this form, it pretends to send and says thank you, but the message "
                  "goes nowhere. Connect it to something that delivers it: a form service like Formspree or "
                  "Web3Forms (no server needed), an email service, or your own server. Then test it by "
                  "sending yourself a message.")


# ===========================================================================
# LAUNCH-002: important links that go nowhere
# ===========================================================================

LINK = re.compile(r"<(?:a|Link|NuxtLink|RouterLink|router-link)\b([^>]*)>(.*?)</(?:a|Link|NuxtLink|RouterLink|router-link)>",
                  re.IGNORECASE | re.DOTALL)
HREF = re.compile(r"""\b(?:href|to)\s*=\s*(?:["']([^"']*)["']|\{\s*["']([^"']*)["']\s*\})""", re.IGNORECASE)
CLICK = re.compile(r"\bon(?:click|Click)\b|@click|v-on:click|on:click|data-(?:toggle|bs-toggle|modal)", re.IGNORECASE)
# Link words -> the word an in-page target would contain if it were real.
IMPORTANT_LINKS = {
    "privacy": "privacy", "terms": "terms", "cookie": "cookie", "refund": "refund", "returns": "return",
    "shipping": "shipping", "imprint": "imprint", "accessibility": "accessib",
    "linkedin": "linkedin", "github": "github", "twitter": "twitter", "instagram": "instagram",
    "facebook": "facebook", "youtube": "youtube", "tiktok": "tiktok", "discord": "discord",
}
LEGAL = {"privacy", "terms", "cookie", "refund", "returns", "shipping", "imprint", "accessibility"}


def dead_links(text: str) -> list[Finding]:
    dead, first, legal = [], None, False
    for match in LINK.finditer(text):
        attributes, label = match.group(1), re.sub(r"<[^>]+>|\{[^}]*\}", " ", match.group(2))
        label = " ".join(label.split())
        word = next((w for w in IMPORTANT_LINKS if w in label.lower()), None)
        if word is None or len(label) > 40 or CLICK.search(attributes):
            continue
        href = HREF.search(attributes)
        if href is None:
            continue
        target = (href.group(1) if href.group(1) is not None else href.group(2) or "").strip()
        goes_nowhere = target in ("", "#", "#!") or target.lower().startswith("javascript:")
        wrong_section = target.startswith("#") and IMPORTANT_LINKS[word] not in target.lower()
        if goes_nowhere or wrong_section:
            dead.append(label)
            first = match.start() if first is None else first
            legal = legal or word in LEGAL
    if not dead:
        return []
    names = list(dict.fromkeys(dead))  # without repeats, in page order
    shown = ", ".join(f"'{n}'" for n in names[:5]) + (" and more" if len(names) > 5 else "")
    note = (f"These links don't lead anywhere yet: {shown}. Point each one at the real page or profile, "
            "or remove it.")
    if legal:
        note += (" If your site collects names or emails (a contact or sign-up form), it needs a real "
                 "privacy policy saying what you do with them.")
    return [_at(text, first, "LAUNCH-002", f"{len(names)} important link{'s' if len(names) > 1 else ''} going nowhere",
                Severity.WARNING, note)]


# ===========================================================================
# LAUNCH-003: placeholder content visitors will see
# ===========================================================================

PLACEHOLDERS = [
    ("a placeholder email address",
     re.compile(r"[\w.+-]+@(?:[\w-]+\.)*(?:example|test|invalid)(?:\.(?:com|org|net))?\b"
                r"|[\w.+-]+@(?:yourdomain|yourcompany|yoursite|domain|company|email|mail)\.(?:com|org|net)\b",
                re.IGNORECASE)),
    ("'Lorem ipsum' filler text", re.compile(r"\blorem ipsum\b", re.IGNORECASE)),
    ("a made-up 555 phone number", re.compile(r"\(?\b555\)?[ .-]\d{3,4}\b|\b555-01\d\d\b")),
    # Only real placeholders: "Effective Solutions for Your Business!" is a real sentence (ai-21).
    ("a 'Your Company' style name", re.compile(r"\b(?:Your (?:Company|Business) Name|Company Name|Your Name Here)\b"
                                               r"|(?:©|&copy;|\(c\))\s*(?:\d{4}\s*)?Your (?:Company|Business)\b"
                                               r"|>\s*Your Company\s*<")),
    ("a placeholder street address", re.compile(r"\b(?:123|1234) (?:Main|Fake|Example) (?:St|Street|Ave|Avenue|Road|Rd)\b",
                                                re.IGNORECASE)),
    ("a placeholder image", re.compile(r"(?:via\.placeholder\.com|placehold\.co|placehold\.it|placekitten\.com"
                                       r"|dummyimage\.com|picsum\.photos)", re.IGNORECASE)),
]
# Text visitors never see as content: form hints, fallbacks, comments, scripts and styles.
HIDDEN = re.compile(
    r"""\b(?:placeholder|onerror|alt|aria-label|title|pattern|value)\s*(?:=>?|:)\s*(?:"[^"]*"|'[^']*'|\{[^}]*\})"""
    r"|<pre\b[^>]*>.*?</pre>|<code\b[^>]*>.*?</code>"
    r"|<!--.*?-->|\{/\*.*?\*/\}|<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>"
    r"|/\*.*?\*/|(?m:^\s*//.*$)",
    re.IGNORECASE | re.DOTALL)


def blank(match: re.Match) -> str:
    """Spaces of the same length (newlines kept), so positions still match the file."""
    return re.sub(r"[^\n]", " ", match.group(0))


def placeholder_content(text: str) -> list[Finding]:
    visible = HIDDEN.sub(blank, text)
    found, first = [], None
    for label, pattern in PLACEHOLDERS:
        match = pattern.search(visible)
        if match:
            found.append(label)
            first = match.start() if first is None else min(first, match.start())
    if not found:
        return []
    things = found[0] if len(found) == 1 else ", ".join(found[:-1]) + " and " + found[-1]
    note = (f"Visitors will see {things}. Replace it with your real details before you go live, "
            "or delete it.")
    return [_at(text, first, "LAUNCH-003", "Placeholder content left on the page", Severity.WARNING, note)]


# ===========================================================================
# LAUNCH-004: Tailwind's try-it-out script on a live site
# ===========================================================================

TAILWIND_PLAY = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["'](?:https?:)?//cdn\.tailwindcss\.com""", re.IGNORECASE)
TAILWIND_NOTE = ("This loads Tailwind from its try-it-out server. Tailwind's makers say not to use it on a live "
                 "site: it builds the styles in each visitor's browser, which is slow, and it can change without "
                 "warning. Ask your AI tool to \"set up Tailwind with the Tailwind CLI and build a CSS file\", "
                 "then link that file instead.")


def tailwind_play(text: str) -> list[Finding]:
    match = TAILWIND_PLAY.search(HIDDEN_COMMENTS.sub(blank, text))
    if not match:
        return []
    return [_at(text, match.start(), "LAUNCH-004", "Tailwind's try-it-out script is used", Severity.WARNING,
                TAILWIND_NOTE)]


HIDDEN_COMMENTS = re.compile(r"<!--.*?-->", re.DOTALL)


# ===========================================================================
# LAUNCH-005: claims only the owner can confirm (worth a look)
# ===========================================================================

CLAIMS = [
    ("a certification", re.compile(r"\b(?:ISO\s?(?:27001|9001|14001)|SOC\s?2|HIPAA[- ]compliant|PCI[- ]DSS"
                                   r"|GDPR[- ]compliant)\b", re.IGNORECASE)),
    ("statistics", re.compile(r"\b\d{2,3}(?:\.\d)?%\s*(?:<[^>]+>\s*)*(?:client|customer|user|satisfaction|retention)"
                              r"|\b\d[\d,]*\+\s*(?:<[^>]+>\s*)*(?:projects|clients|customers|users|happy|companies"
                              r"|businesses)", re.IGNORECASE | re.DOTALL)),
    # Testimonials, not any quote block (articles, docs and markdown use those too).
    ("customer quotes", re.compile(r"\btestimonials?\b|<blockquote\b[^>]*>\s*(?:<[^>]+>\s*)*(?:&ldquo;|&quot;|“|\")",
                                   re.IGNORECASE)),
]


def claims(text: str) -> list[Finding]:
    visible = HIDDEN.sub(blank, text)
    found, first = [], None
    for label, pattern in CLAIMS:
        match = pattern.search(visible)
        if match:
            found.append(label)
            first = match.start() if first is None else min(first, match.start())
    if not found:
        return []
    things = found[0] if len(found) == 1 else ", ".join(found[:-1]) + " and " + found[-1]
    note = (f"The page shows {things}. If an AI wrote them as examples, they're not true, and publishing "
            "made-up claims, numbers or reviews is misleading advertising. Keep only what you can back up.")
    return [_at(text, first, "LAUNCH-005", "Claims only you can confirm are true", Severity.WARNING, note)]


# ===========================================================================
# RUNNING THE CHECKS
# ===========================================================================

def check_text(path: Path, text: str, functions: list[tuple[int, str]] | None = None) -> list[Finding]:
    """All launch checks on one page file. `functions` (for the form check) is
    a list of (start, text) of its JavaScript functions, if it has any."""
    if not is_page_file(path):
        return []
    if path.suffix.lower() == ".php" and not PAGE_MARKUP.search(text):
        return []  # PHP code with no page in it, like config/mail.php
    if STORYBOOK.search(path.name):
        return []  # Button.stories.tsx: a demo of a component, never shown on the live site
    findings = []
    if functions is not None:
        findings += fake_forms(text, functions)
    findings += dead_links(text) + placeholder_content(text) + tailwind_play(text) + claims(text)
    for finding in findings:
        finding.path = path
    return findings


def _at(text: str, position: int, rule: str, title: str, severity: Severity, note: str) -> Finding:
    return Finding(rule, title, Path(), line_at(text, position), impact="", severity=severity, note=note)
