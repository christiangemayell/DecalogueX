"""
Tests for the results page (page.py) and `scan --page`.

The page shows text from someone's project, so most of these check that
nothing from the project can turn into working code on the page.
"""

import json

from decaloguex import cli, page

ATTACK = '<script>alert(1)</script>"><img src=x onerror=alert(2)>'


def finding(**changes):
    base = {
        "rule": "SEC-001", "severity": "critical", "title": "t", "icon": "🔑",
        "headline": "Secret key left in your code", "what_ill_do": "I'll lock it away.",
        "file": "server.js", "line": 5, "explanation": "Anyone could use it.",
        "status": "fixable", "fix": {"before": '"sk_live_••••ey00"', "after": "process.env.KEY"},
        "manual_step": None, "confidence": "sure",
    }
    base.update(changes)
    return base


def report(findings, **changes):
    base = {"version": "9.9.9", "files_checked": 3, "seconds": 0.1, "findings": findings,
            "blind_spots": {"unsupported_languages": {}}, "worth_a_look": 0, "notice": "Early access."}
    base.update(changes)
    return base


def test_text_from_the_project_never_becomes_code():
    html = page.build(report([finding(file=ATTACK, headline=ATTACK, manual_step=ATTACK, status="manual",
                                      fix={"before": ATTACK, "after": ATTACK})]))
    assert html.count("<script") == 1  # only the button script
    assert ATTACK not in html and "<img" not in html
    assert "&lt;script&gt;" in html


def test_the_page_blocks_scripts_and_outside_files():
    import base64
    import hashlib
    html = page.build(report([finding()]))
    assert "Content-Security-Policy" in html
    assert "default-src 'none'" in html
    assert "unsafe-inline' ;" not in html and "script-src 'unsafe" not in html
    # Only the button script is allowed, and its fingerprint must match exactly.
    assert html.count("<script>") == 1
    script = html.split("<script>")[1].split("</script>")[0]
    fingerprint = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode()
    assert f"'sha256-{fingerprint}'" in html
    assert "http://" not in html and "https://" not in html  # nothing loaded from the internet


def test_cards_show_the_plain_words():
    html = page.build(report([finding(), finding(severity="warning", status="manual", fix=None,
                                                 manual_step="Turn it off in settings.")]))
    assert "I found 2 problems" in html
    assert "Secret key left in your code" in html
    assert "1 of 2 · SERIOUS" in html and "2 of 2 · WARNING" in html
    assert "What to do:" in html and "Turn it off in settings." in html
    assert "What would you like to do?" in html
    assert 'value="1"' in html and 'value="2"' in html  # a tick box per card


def test_nothing_found():
    html = page.build(report([]))
    assert "No problems left" in html
    assert "What would you like to do?" not in html
    assert "<script" not in html  # no buttons, so no script at all


def test_fixed_problems_are_listed_separately():
    html = page.build(report([finding(status="fixed"), finding(headline="Another one")]))
    assert "I found 1 problem" in html
    assert "Already fixed" in html


def test_scan_page_saves_the_page_and_says_where(tmp_path, monkeypatch, capsys):
    opened = []
    monkeypatch.setattr(page, "open_in_browser", lambda path: opened.append(path) or True)
    monkeypatch.setenv("DO_NOT_TRACK", "1")
    (tmp_path / "app.py").write_text('API_SECRET = "s3cr3t!value"\n', encoding="utf-8")

    cli.main(["scan", str(tmp_path), "--json", "--page"])

    out = json.loads(capsys.readouterr().out)
    saved = tmp_path / ".decaloguex" / "results.html"
    assert out["results_page"] == str(saved)
    assert out["results_page_opened"] is True
    assert opened == [saved]
    assert "s3cr3t!value" not in saved.read_text(encoding="utf-8")  # secrets stay hidden
    assert out["findings"][0]["headline"] and out["findings"][0]["what_ill_do"]


def test_serious_problems_come_first_in_the_report(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("DO_NOT_TRACK", "1")
    (tmp_path / "app.py").write_text(
        "from flask import jsonify\n"
        "def view():\n"
        "    try:\n"
        "        pass\n"
        "    except Exception as e:\n"
        "        return jsonify({'error': str(e)}), 500\n"
        'API_SECRET = "s3cr3t!value"\n', encoding="utf-8")
    cli.main(["scan", str(tmp_path), "--json"])
    severities = [f["severity"] for f in json.loads(capsys.readouterr().out)["findings"]]
    assert severities == sorted(severities, key=lambda s: s != "critical")
    assert severities[0] == "critical"


def test_buttons_are_at_the_top_and_bottom():
    html = page.build(report([finding(), finding(headline="Another one")]))
    assert html.count('data-action="all"') == 2
    assert 'data-action="undo"' not in html  # nothing fixed yet, so nothing to undo


def test_undo_button_after_fixes():
    html = page.build(report([finding(status="fixed"), finding(headline="Another one")]))
    assert html.count('data-action="undo"') == 2
    assert "I fixed 1 problem" in html
    everything_fixed = page.build(report([finding(status="fixed")]))
    assert "No problems left" in everything_fixed
    assert 'data-action="undo"' in everything_fixed and 'data-action="all"' not in everything_fixed


def test_page_without_json_prints_a_short_message(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(page, "open_in_browser", lambda path: True)
    monkeypatch.setenv("DO_NOT_TRACK", "1")
    (tmp_path / "app.py").write_text('API_SECRET = "s3cr3t!value"\n', encoding="utf-8")
    cli.main(["scan", str(tmp_path), "--page"])
    out = capsys.readouterr().out
    assert out.startswith("Found 2 problems. The results page is open in your browser.")
    assert "{" not in out  # no computer data
