"""
The "ready to go live?" checks (rules/launch.py), added after a beta tester's
AI-made company website came back with no problems at all: its contact form
never sent anything, and it was full of placeholder and made-up content.

Each check gets a case it must catch and a look-alike it must leave alone.

WHY THE PAGES ARE WRITTEN WITH « AND »
The test pages are little fake forms that say "thank you", which is exactly
what a phishing page looks like. Written with real < and > tags, Windows
Defender deleted this file as "Trojan:HTML/Phish". So the pages are stored
with « » instead and turned into real tags only while a test runs. This
also keeps antivirus tools from flagging DecalogueX's own download.
"""

from pathlib import Path

from decaloguex import engine


def page(text: str) -> str:
    """«form» -> <form>: build the real markup only while the test runs."""
    return text.replace("«", "<").replace("»", ">")


def write(folder: Path, name: str, text: str) -> Path:
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(page(text), encoding="utf-8")
    return path


def found(folder: Path, rule: str) -> list[str]:
    return [f"{f.path.name}:{f.line}" for f in engine.scan(folder).findings if f.rule_id == rule]


PAGE = "«!doctype html»«html»«body»\n{}\n«/body»«/html»\n"


# --- LAUNCH-001: a form that pretends to send ------------------------------------

FAKE_FORM = """«form id="contact"»«input name="email"»«button»Send«/button»«/form»
«script»
document.getElementById('contact').addEventListener('submit', (e) =» {
  e.preventDefault();
  setTimeout(() =» { alert('Thank you! We will be in touch.'); }, 700);
});
«/script»"""


def test_a_form_that_only_pretends_to_send(tmp_path):
    write(tmp_path, "index.html", PAGE.format(FAKE_FORM))
    assert found(tmp_path, "LAUNCH-001") == ["index.html:5"]


def test_a_react_form_that_only_pretends_to_send(tmp_path):
    write(tmp_path, "Contact.jsx", "export default function Contact() {\n"
                                   "  const handleSubmit = (e) =» {\n    e.preventDefault();\n"
                                   "    setSent(true); toast('Thanks! Your message was sent.');\n  };\n"
                                   "  return «form onSubmit={handleSubmit}»«button»Send«/button»«/form»;\n}\n")
    assert found(tmp_path, "LAUNCH-001") == ["Contact.jsx:3"]


def test_forms_that_really_send_are_fine(tmp_path):
    write(tmp_path, "a.html", PAGE.format(FAKE_FORM.replace("setTimeout", "fetch('/api/contact', {method: 'POST'}); setTimeout")))
    write(tmp_path, "b.html", PAGE.format(FAKE_FORM.replace("setTimeout", "emailjs.sendForm('svc', 'tpl', e.target); setTimeout")))
    # Handing the data to another function (which may send it) is given the benefit of the doubt.
    write(tmp_path, "C.jsx", "function C({ onSubmit }) {\n  const go = (e) =» { e.preventDefault(); onSubmit(data); "
                             "toast('Thanks!'); };\n  return «form onSubmit={go} /»;\n}\n")
    # A form with no "thank you" (a search box, say) isn't pretending anything.
    write(tmp_path, "d.html", PAGE.format("«script»form.addEventListener('submit', e =» { e.preventDefault(); "
                                          "showResults(q); });«/script»"))
    assert found(tmp_path, "LAUNCH-001") == []


def test_forms_that_send_through_a_service_are_fine(tmp_path):
    # ai-12 login.tsx: await authService.login(...); oopssec SupportForm.tsx: api.post<Type>(...)
    write(tmp_path, "Login.tsx", "function Login() {\n  const handleSubmit = async (e) =» {\n    e.preventDefault();\n"
                                 "    await authService.login({ email, secret });\n"
                                 "    toast({ title: 'Success!' });\n  };\n  return «form onSubmit={handleSubmit} /»;\n}\n")
    write(tmp_path, "Support.tsx", "function Support() {\n  const handleSubmit = (e) =» {\n    e.preventDefault();\n"
                                   "    api.post«{ success: boolean }»('/api/support', data).then(() =» toast('Thanks!'));\n"
                                   "  };\n  return «form onSubmit={handleSubmit} /»;\n}\n")
    # ...but a pretend delay is still a fake.
    write(tmp_path, "Quick.tsx", "function Quick() {\n  const handleSubmit = async (e) =» {\n    e.preventDefault();\n"
                                "    await new Promise((r) =» setTimeout(r, 800));\n    toast('Message sent!');\n  };\n"
                                "  return «form onSubmit={handleSubmit} /»;\n}\n")
    assert found(tmp_path, "LAUNCH-001") == ["Quick.tsx:3"]


# --- LAUNCH-002: links that go nowhere -------------------------------------------

def test_privacy_and_social_links_that_go_nowhere(tmp_path):
    write(tmp_path, "index.html", PAGE.format(
        '«a href="#contact"»Privacy Policy«/a»\n«a href="#"»LinkedIn«/a»\n«a href="javascript:void(0)"»Terms«/a»'))
    cards = [f for f in engine.scan(tmp_path).findings if f.rule_id == "LAUNCH-002"]
    assert len(cards) == 1 and cards[0].line == 2
    assert "'Privacy Policy'" in cards[0].note and "privacy policy saying" in cards[0].note


def test_real_links_are_fine(tmp_path):
    write(tmp_path, "index.html", PAGE.format(
        '«a href="/privacy"»Privacy Policy«/a»\n«a href="https://linkedin.com/in/me"»LinkedIn«/a»\n'
        '«a href="#privacy"»Privacy«/a»\n«a href="#contact"»Contact us«/a»\n'
        '«a href="#" onclick="openTerms()"»Terms«/a»'))
    assert found(tmp_path, "LAUNCH-002") == []


# --- LAUNCH-003: placeholder content ------------------------------------------------

def test_placeholder_content_visitors_will_see(tmp_path):
    write(tmp_path, "index.html", PAGE.format("«p»Email us: hello@yourcompany.com«/p»\n«p»Lorem ipsum dolor sit amet«/p»"))
    write(tmp_path, "Footer.tsx", "export const Footer = () =» «p»Call (555) 123-4567«/p»;\n")
    assert sorted(found(tmp_path, "LAUNCH-003")) == ["Footer.tsx:1", "index.html:2"]


def test_hints_fallbacks_and_comments_are_not_placeholder_content(tmp_path):
    write(tmp_path, "index.html", PAGE.format(
        '«input type="email" placeholder="you@example.com"»\n'
        '«img src="team.jpg" onerror="this.src=\'https://placehold.co/600x400\'"»\n'
        '«!-- TODO: replace hello@example.com --»\n«p»Email us: hello@acme-plumbing.com.au«/p»'))
    # Plain .js files (seed data, tests, config) aren't pages, so they're not checked.
    write(tmp_path, "seed.js", "const admin = { email: 'admin@example.com' };\n")
    assert found(tmp_path, "LAUNCH-003") == []


def test_settings_files_and_form_hints_are_not_pages(tmp_path):
    # Laravel config/mail.php, Rails placeholder: "...", and example code in a pre block.
    write(tmp_path, "config/mail.php", "«?php\nreturn ['from' =» ['address' =» env('MAIL_FROM_ADDRESS', 'hello@example.com')]];\n")
    write(tmp_path, "new.html.erb", '«div»«%= f.email_field :email, placeholder: "user@example.com" %»«/div»\n')
    write(tmp_path, "lesson.html", PAGE.format('«pre»{ "team": ["ceo@company.com"] }«/pre»\n'
                                               '«input type="email" value="test@test.com"»'))
    assert found(tmp_path, "LAUNCH-003") == []


# --- LAUNCH-004: Tailwind's try-it-out script ----------------------------------------

def test_tailwind_play_script(tmp_path):
    write(tmp_path, "index.html", '«html»«head»\n«script src="https://cdn.tailwindcss.com"»«/script»\n«/head»«/html»\n')
    assert found(tmp_path, "LAUNCH-004") == ["index.html:2"]


def test_tailwind_built_properly_is_fine(tmp_path):
    write(tmp_path, "index.html", '«html»«head»«link rel="stylesheet" href="dist/output.css"»\n'
                                  '«!-- «script src="https://cdn.tailwindcss.com"»«/script» --»«/head»«/html»\n')
    assert found(tmp_path, "LAUNCH-004") == []


# --- LAUNCH-005: claims only the owner can confirm --------------------------------------

def test_claims_are_worth_a_look_not_sure(tmp_path):
    write(tmp_path, "index.html", PAGE.format('«p»ISO 27001 Certified«/p»\n«div»98%«/div»«div»Client Retention«/div»\n'
                                              '«blockquote»"They changed our business!"«/blockquote»'))
    cards = [f for f in engine.scan(tmp_path).findings if f.rule_id == "LAUNCH-005"]
    assert len(cards) == 1 and engine.is_worth_a_look(cards[0])
    assert "a certification, statistics and customer quotes" in cards[0].note


def test_quote_blocks_in_articles_are_not_testimonials(tmp_path):
    write(tmp_path, "Quote.svelte", '«blockquote class="mt-6 border-l-2 pl-6 italic"»«slot /»«/blockquote»\n')
    assert found(tmp_path, "LAUNCH-005") == []


# --- A finished site still gets a clean result ------------------------------------------

def test_a_finished_simple_site_still_gets_a_clean_result(tmp_path):
    write(tmp_path, ".gitignore", ".env\n")
    write(tmp_path, "index.html", PAGE.format(
        '«link rel="stylesheet" href="styles.css"»\n«h1»Acme Plumbing«/h1»\n'
        '«form action="https://formspree.io/f/abc123" method="POST"»«input name="email" placeholder="you@example.com"»'
        '«button»Send«/button»«/form»\n«a href="/privacy.html"»Privacy Policy«/a»\n'
        '«a href="https://instagram.com/acmeplumbing"»Instagram«/a»\n«p»Call 0400 123 456«/p»'))
    assert [f.rule_id for f in engine.scan(tmp_path).findings] == []


def test_checking_the_email_format_is_not_sending_it(tmp_path):
    # The beta tester's site: emailRegex.test(email) only checks the format. It
    # was briefly mistaken for an email service, and the fake form slipped through.
    write(tmp_path, "index.html", PAGE.format(FAKE_FORM.replace(
        "e.preventDefault();", "e.preventDefault();\n  const emailRegex = /^[^@]+@[^@]+$/; if (!emailRegex.test(email)) return;")))
    assert found(tmp_path, "LAUNCH-001") == ["index.html:5"]


def test_storybook_demos_are_not_the_live_site(tmp_path):
    write(tmp_path, "ContactsForm.story.vue", "«template»«p»hello@example.com«/p»«/template»\n")
    assert found(tmp_path, "LAUNCH-003") == []


def test_a_real_sentence_with_your_business_is_not_a_placeholder(tmp_path):
    # ai-21 (Lovable agency site): "Effective Solutions for Your Business!"
    write(tmp_path, "About.tsx", "export const About = () =» «p»Effective Solutions for Your Business!«/p»;\n")
    write(tmp_path, "Footer.tsx", "export const Footer = () =» «p»© 2025 Your Company. All rights reserved.«/p»;\n")
    assert found(tmp_path, "LAUNCH-003") == ["Footer.tsx:1"]
