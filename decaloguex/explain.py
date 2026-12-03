"""
explain.py: every problem DecalogueX finds, explained in plain words.

The rules speak "programmer" (SEC-001, ERR-001, ...). This file translates
each one into something anyone can understand, with no coding knowledge
needed. The screen shows these instead of the technical titles.

Each explanation has four parts:
  icon      a picture that shows the kind of problem at a glance
  headline  the problem in a few words
  problem   what's wrong and why it matters (one sentence)
  fix       what DecalogueX will do about it (one sentence)

To change what users read, edit the text here. Nothing else needs to change.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Explanation:
    icon: str
    headline: str
    problem: str
    fix: str


# Rule ID -> its plain-English explanation.
EXPLANATIONS = {
    # --- Secrets ---------------------------------------------------------------
    "SEC-001": Explanation(
        "🔑", "A secret key is written in your code",
        "This key unlocks one of your online accounts (like payments or AI). Anyone who sees your code "
        "could copy it and use your account, like leaving your house key in the front door.",
        "I'll move it to a private file that stays on your computer.",
    ),
    "SEC-002": Explanation(
        "🔑", "A password is written in your code",
        "A password is typed right into your code, so anyone who reads your code can see it and use it.",
        "I'll move it to a private file that stays on your computer.",
    ),
    "SEC-006": Explanation(
        "🔐", "A login password is written in your code",
        "Your app makes an account with a password typed right into the code. Anyone who sees the code "
        "can log in with it, sometimes as the admin.",
        "I'll tell you how to set the password safely.",
    ),
    "SEC-003": Explanation(
        "🔑", "A master key is written in your code",
        "This is a master key to the computer your website runs on, and anyone who sees your code can "
        "copy it.",
        "This one is too delicate for me to move, so I'll tell you how to do it.",
    ),
    "SEC-005": Explanation(
        "🔑", "A secret key every visitor can see",
        "This secret is named in a way that bundles it into your website, so anyone visiting can open the "
        "page's files and copy it.",
        "I'll show you how to keep it hidden where visitors can't reach it.",
    ),
    "SEC-004": Explanation(
        "🔑", "A backup password anyone can guess",
        "If your real secret is ever missing, your app quietly uses a backup one that's written in your "
        "code, like a lock that opens with a password printed in the public instructions.",
        "I'll remove the backup, so the app stops instead of running unlocked, and put a fresh secret "
        "in your private file so it still works on your computer.",
    ),

    # --- Who can see and change what -----------------------------------------
    "AUTH-001": Explanation(
        "🚧", "Logged-out visitors can see everyone's data",
        "Your app checks that people only see their own things, but if someone isn't logged in, the check "
        "is skipped, so anyone can see everyone's data.",
        "I'll show you the one line that turns logged-out visitors away first.",
    ),
    "AUTH-002": Explanation(
        "🚧", "People can change or delete other people's things",
        "Anyone logged in can change one number in the web address and edit or delete someone else's "
        "things, like their posts, orders or workouts.",
        "I'll show you the check that makes sure people can only change their own.",
    ),
    "JWT-001": Explanation(
        "🎫", "Anyone could log in as anyone",
        "Your app accepts login passes without checking they're real, so someone could make a fake one and "
        "log in as any user, even the admin.",
        "I'll show you the one setting that checks they're real.",
    ),
    "MASS-001": Explanation(
        "📝", "Visitors could make themselves the admin",
        "Your app saves everything a visitor sends, so they could secretly add \"make me an admin\" "
        "and it would be saved.",
        "I'll tell you how to save only what your form asks for.",
    ),
    "CSRF-001": Explanation(
        "🎭", "Other websites could act as your users",
        "A protection is switched off, so a bad website could secretly make your logged-in users do things "
        "on your site, like change their settings.",
        "I'll show you when it's safe to switch off, and how to turn it back on.",
    ),
    "RLS-001": Explanation(
        "🗄️", "Anyone could read or change your data",
        "This part of the place your app stores its data has no rules about who can use it, so anyone "
        "who visits your app could read or change all of it.",
        "I'll show you the rules to add so people only see their own data.",
    ),

    # --- Visitors taking control ----------------------------------------------
    "CMD-001": Explanation(
        "💣", "Visitors could take over the computer your website runs on",
        "Words a visitor types are passed to the computer as an instruction, so they could add an "
        "instruction of their own, like deleting everything.",
        "I'll show you how to pass their words safely.",
    ),
    "EVAL-001": Explanation(
        "💣", "Visitors could make your app do anything",
        "Words a visitor types are run as instructions, so they could type instructions that do anything "
        "your app can do.",
        "I'll show you how to treat their words as plain text instead.",
    ),
    "PATH-001": Explanation(
        "📂", "Visitors could download your private files",
        "Visitors choose which file your app opens, so they could ask for your secret files and download "
        "them, or delete files.",
        "I'll show you how to only allow the files you mean to share.",
    ),
    "DESER-001": Explanation(
        "📦", "Opening this data could run harmful instructions",
        "The way your app opens this saved data lets hidden instructions inside it run, so a bad file "
        "could take over your app.",
        "I'll switch to the safe way where I can, and tell you how otherwise.",
    ),
    "NOSQL-001": Explanation(
        "🗃️", "Hackers could see or change everyone's data",
        "Visitors can change what your app looks up in your stored data, so they could see or change "
        "other people's information.",
        "I'll show you how to treat what they type as plain words only.",
    ),
    "REDIRECT-001": Explanation(
        "↪️", "Your site could send people to scam sites",
        "A visitor can choose where your site sends people next, so scammers can share links that start "
        "on your site and end on theirs.",
        "I'll show you how to only allow your own pages.",
    ),
    "SSRF-001": Explanation(
        "🛰️", "Visitors could use your website to reach private places",
        "Your website opens any web address a visitor gives it, so they can make it open private places "
        "only your website should reach, and see what's there.",
        "I'll show you how to only allow addresses you trust.",
    ),
    "XXE-001": Explanation(
        "📄", "Uploaded files could read your private files",
        "The way your app opens this kind of file (XML) lets a specially made file reach into your "
        "website's private files.",
        "I'll show you the one setting that switches that off.",
    ),
    "UPLOAD-001": Explanation(
        "📎", "Anything can be uploaded",
        "Files people upload are saved without checking what they are, so someone could upload something "
        "harmful, or a file big enough to fill up your storage.",
        "I'll show you how to only accept the files you expect.",
    ),
    "HASH-001": Explanation(
        "🔓", "Stolen passwords could be read",
        "Your users' passwords are scrambled in an old, weak way. If someone stole them, they could "
        "unscramble them in seconds.",
        "I'll show you the strong way to scramble passwords.",
    ),
    "RAND-001": Explanation(
        "🎲", "Secret codes that can be guessed",
        "Codes your app makes to keep things private (like password-reset links) can be predicted, so "
        "someone could guess them.",
        "I'll show you the safe way to make them.",
    ),

    # --- AI features -----------------------------------------------------------
    "AI-001": Explanation(
        "🤖", "Anyone could use your AI account, and you'd pay",
        "The key to your AI account is sent to everyone who visits your website, so anyone can copy it and "
        "use it on your bill.",
        "I'll show you how to keep it hidden from visitors.",
    ),
    "AI-002": Explanation(
        "🤖", "Your app trusts whatever the AI says",
        "What the AI writes goes straight into your pages or data. A visitor could trick the AI into "
        "writing something harmful, and your app would use it.",
        "I'll show you how to check AI answers before using them.",
    ),
    "AI-003": Explanation(
        "💸", "Nothing stops a huge AI bill",
        "Nothing limits how often people can use your AI features, so someone could use them thousands of "
        "times automatically and run up a big bill.",
        "I'll show you how to add a limit.",
    ),

    # --- Keeping secret files off GitHub ---------------------------------------
    "GIT-001": Explanation(
        "🙈", "Secret files could be uploaded to GitHub",
        "Some secret files aren't on your \"never upload\" list, so they could end up online by accident.",
        "I'll add them to the list.",
    ),
    "GIT-002": Explanation(
        "🙈", "A secret file was already saved to GitHub's history",
        "A secret file has already been saved in your project's history, so it may already be online.",
        "I can't undo the past, so I'll tell you how to remove it and stay safe.",
    ),
    "GIT-003": Explanation(
        "🙈", "No \"never upload\" list",
        "Your project has no list of files to keep private, so your secrets could be uploaded to GitHub "
        "with everything else.",
        "I'll create the list, with your secret files already on it.",
    ),

    # --- Stored data -------------------------------------------------------------
    "SQL-001": Explanation(
        "💉", "Hackers could read or delete all your data",
        "When people type into your app (like a search box), your app passes their words straight to the "
        "place your data is stored. A hacker could type special words that show or delete everyone's data.",
        "I'll make your app treat what people type as plain words only, never as instructions.",
    ),
    "SQL-002": Explanation(
        "💉", "Hackers could read or delete all your data",
        "Your app mixes what people type into its instructions for your stored data, so a hacker could "
        "type special words that show or delete everyone's data.",
        "I'll make your app treat what people type as plain words only, never as instructions.",
    ),

    # --- When things go wrong ----------------------------------------------------
    "ERR-001": Explanation(
        "🤫", "Your app shows private details when it breaks",
        "When something goes wrong, visitors see the full technical error message, which can give away "
        "private details about your app and the people using it.",
        "Visitors will see a friendly \"Something went wrong\" instead, and the details are kept just for you.",
    ),
    "DEBUG-001": Explanation(
        "🐞", "Your app is still in testing mode",
        "Testing mode is still on. When something breaks, it shows anyone a detailed page of your code and "
        "settings, sometimes even passwords.",
        "I'll keep testing mode on your computer only, and switch it off once your app is online.",
    ),
    "ASYNC-001": Explanation(
        "💥", "One mistake could take your whole website down",
        "If anything goes wrong on this page, your whole website could stop working for everyone, not just "
        "for the person who hit the problem.",
        "I'll add a safety net so a problem only affects that one page.",
    ),
    "ASYNC-002": Explanation(
        "📡", "Fails silently if another website doesn't answer",
        "Your app gets information from another website. If that site is slow or down, your app just "
        "fails, and nobody is told why.",
        "I'll make your app write down the problem so you can see what went wrong.",
    ),
    "ASYNC-003": Explanation(
        "⏳", "Something your app should do never gets done",
        "Your app is told to do something, like send an email or save a change, but it moves on without "
        "doing it. The email never arrives or the change is never saved, and nobody is told.",
        "I'll make your app finish it before moving on.",
    ),
    "ASYNC-004": Explanation(
        "⏳", "Something your app starts might never finish",
        "Your app starts something to finish later, like sending an email, but can forget about it "
        "halfway, so it might never finish.",
        "I'll make your app keep track of it until it's done.",
    ),
    "ASYNC-005": Explanation(
        "💥", "One mistake could crash your whole app",
        "If this part of your app hits a problem, the whole app stops, and nothing can step in to stop it.",
        "I'll change it so problems here can be caught and handled.",
    ),
    "ASYNC-006": Explanation(
        "💥", "One problem could crash your whole app",
        "This part of your app runs alongside everything else. If it hits a problem, your whole app stops, "
        "not just this part.",
        "I'll add a safety net so a problem here stays here.",
    ),
    "ASYNC-007": Explanation(
        "🫥", "Things could break without you ever knowing",
        "If this part of your app goes wrong, the error is quietly thrown away, so something breaks and "
        "you'd never find out.",
        "I'll make sure problems get written down where you can see them.",
    ),
    "ASYNC-008": Explanation(
        "💥", "One problem could crash your app",
        "This part of your app runs on its own with no safety net, so one problem inside it can make your "
        "whole app stop.",
        "I'll tell you how to add a safety net.",
    ),
    "ASYNC-009": Explanation(
        "🫥", "Things could break without you ever knowing",
        "If this part of your app goes wrong, the error is quietly thrown away, so something breaks and "
        "you'd never find out.",
        "I'll tell you how to make problems show up where you can see them.",
    ),

    # --- Web safety ----------------------------------------------------------------
    "XSS-001": Explanation(
        "🪤", "Visitors could sneak harmful code into your pages",
        "Words visitors type are added to your page as code, not as plain text. Someone could type code "
        "that runs for other visitors and steals their logins.",
        "I'll make sure what visitors type is shown as plain text only.",
    ),
    "CORS-001": Explanation(
        "🚪", "Any website can talk to your app",
        "Your app lets every website on the internet send it requests, so a bad website could use your app "
        "while pretending to be your visitors.",
        "I'll tell you how to allow only your own website.",
    ),
    "TLS-001": Explanation(
        "🔓", "A safety check is switched off",
        "Your app doesn't check it's talking to the real website, so someone on the same Wi-Fi could "
        "pretend to be it and read everything.",
        "I'll tell you how to switch the check back on safely.",
    ),

    # --- Ready to go live? (rules/launch.py) --------------------------------
    "LAUNCH-001": Explanation(
        "📭", "Your form doesn't send anything",
        "When someone fills in this form, it says thank you, but their message goes nowhere, so you'll "
        "never see it and they'll think you ignored them.",
        "I'll tell you how to connect it so messages actually reach you.",
    ),
    "LAUNCH-002": Explanation(
        "🔗", "Important links go nowhere",
        "Links like Privacy Policy, Terms or your social pages don't lead anywhere yet, so the site looks "
        "unfinished.",
        "I'll tell you which links to fill in.",
    ),
    "LAUNCH-003": Explanation(
        "🧩", "Made-up filler is still on your site",
        "Your page still has placeholder content, like a fake email address or 'Lorem ipsum' text, that "
        "visitors will see.",
        "I'll tell you what to replace.",
    ),
    "LAUNCH-004": Explanation(
        "🐢", "Your site's look comes from a test-only version",
        "Your page gets its styling from a version its makers say is only for trying things out, which "
        "makes your site slower and can change without warning.",
        "I'll tell you how to set it up properly.",
    ),
    "LAUNCH-005": Explanation(
        "🏷️", "Claims your visitors will believe",
        "Your page shows things like awards, numbers or customer quotes. If an AI made them up, publishing "
        "them is misleading advertising.",
        "I'll point them out so you can check each one is true.",
    ),
}

# Used if a new rule is added without an explanation here yet.
UNKNOWN = Explanation("⚠️", "A risky piece of code", "This code could cause a crash or a leak.",
                      "I'll make it safer.")


def explain(rule_id: str) -> Explanation:
    """The plain-English explanation for a rule (or a general one if it's missing)."""
    return EXPLANATIONS.get(rule_id, UNKNOWN)
