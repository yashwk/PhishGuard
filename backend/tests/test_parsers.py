"""Unit tests for EML parsing, SMS parsing, URL extraction, and PII masking."""

from app.parsers.eml_parser import parse_eml_bytes
from app.parsers.pii_masker import mask_envelope_pii
from app.parsers.sms_parser import parse_text_message
from app.schemas import Channel


def test_parse_eml_extracts_auth_mismatch_urls_and_attachments():
    raw_eml = b"""From: PayPal Support <alert@paypa1-security.com>
Reply-To: attacker@evil-relay.org
Return-Path: <bounce@evil-relay.org>
Subject: Urgent: Verify your account
Authentication-Results: mx.google.com; spf=fail; dkim=none; dmarc=fail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUND"

--BOUND
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Dear John Doe, click <a href="http://evil-login.xyz/auth">https://paypal.com/verify</a> now.</p>
</body></html>
--BOUND
Content-Type: application/pdf; name="invoice.pdf"
Content-Disposition: attachment; filename="invoice.pdf"

%PDF-1.4 dummy
--BOUND--
"""
    env = parse_eml_bytes(raw_eml)
    assert env.channel == Channel.EMAIL_EML
    assert env.sender_domain == "paypa1-security.com"
    assert env.auth_signals.spf == "fail"
    assert env.auth_signals.dkim == "none"
    assert env.auth_signals.dmarc == "fail"
    assert env.auth_signals.reply_to_mismatch is True
    assert env.auth_signals.return_path_mismatch is True
    assert len(env.attachments_meta) == 1
    assert env.attachments_meta[0].filename == "invoice.pdf"
    assert len(env.urls) == 1
    assert env.urls[0].domain == "evil-login.xyz"
    assert env.urls[0].display_text_mismatch is True


def test_pii_masker_preserves_domains_and_urls_while_masking_pii():
    env = parse_text_message(
        channel=Channel.SMS,
        sender_address="+1-555-867-5309",
        body_text=(
            "Hi Alice Smith, contact alice.smith@company.com or call 555-234-5678 "
            "about card 4111-2222-3333-4444 at https://bit.ly/3xFake?id=1234567890"
        ),
    )
    masked = mask_envelope_pii(env, enabled=True)
    assert masked.redaction_summary.emails_masked == 1
    assert masked.redaction_summary.phones_masked == 2
    assert masked.redaction_summary.ids_masked == 1
    assert masked.redaction_summary.names_masked == 1
    assert "<EMAIL_1>@company.com" in masked.body_text
    assert "https://bit.ly/3xFake?id=1234567890" in masked.body_text
    assert "Alice Smith" not in masked.body_text
    assert "4111-2222-3333-4444" not in masked.body_text


def test_text_message_detects_gmail_anchor_mismatch_and_attachments():
    env = parse_text_message(
        channel=Channel.EMAIL_TEXT,
        subject="Verify\u034f\t\tAccount",
        body_text="Please\u200b\u00a0click here to verify.",
        link_items=[("http://evil-domain.xyz/auth", "https://paypal.com/verify")],
        attachments=["invoice.html"],
    )
    assert env.subject == "Verify Account"
    assert env.body_text == "Please click here to verify."
    assert len(env.urls) == 1
    assert env.urls[0].display_text_mismatch is True
    assert len(env.attachments_meta) == 1
    assert env.attachments_meta[0].filename == "invoice.html"
    assert "attachments" in env.to_decision_state()


def test_static_url_deception_checks_catch_punycode_userinfo_ports_brands_and_forms():
    from app.parsers.url_utils import parse_html_to_text_and_urls

    env = parse_text_message(
        channel=Channel.EMAIL_TEXT,
        body_text=(
            "Check https://xn--pple-43d.com/login "
            "and https://paypal.com@evil-host.xyz:8443/auth "
            "and https://login.microsoft.verify-session.top/reset"
        ),
    )
    by_url = {u.url: u for u in env.urls}
    assert by_url["https://xn--pple-43d.com/login"].is_punycode is True
    at_url = by_url["https://paypal.com@evil-host.xyz:8443/auth"]
    assert at_url.has_userinfo_at is True
    assert at_url.has_unusual_port is True
    assert by_url["https://login.microsoft.verify-session.top/reset"].has_brand_subdomain is True

    _, html_urls = parse_html_to_text_and_urls(
        '<form action="https://evil-creds.xyz/submit"><input type="password"/></form>'
    )
    assert len(html_urls) == 1
    assert html_urls[0].is_form_action is True
