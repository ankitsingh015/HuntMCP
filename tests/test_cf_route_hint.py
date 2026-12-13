"""Phase A: a Cloudflare bot check in scanner output routes the host to the
live browser window (hint), instead of retrying or bypassing it."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))

import job_runtime
import tool_resolver


def test_cf_interstitial_detected():
    assert tool_resolver.is_cf_challenge("<html><head><title>Just a moment...</title>")
    assert tool_resolver.is_cf_challenge("HTTP/2 403\r\ncf-mitigated: challenge\r\n")
    assert tool_resolver.is_cf_challenge('<script src="/cdn-cgi/challenge-platform/h/b/orchestrate">')


def test_plain_cloudflare_mention_is_not_a_challenge():
    # a server header alone is just the CDN, not a bot check
    assert not tool_resolver.is_cf_challenge("server: cloudflare\r\ncf-ray: 8a1b")
    assert not tool_resolver.is_cf_challenge("")


def test_block_prefix_routes_to_live_window_and_forbids_bypass():
    out = job_runtime.block_prefix({"block": "waf", "cf_challenge": True})
    assert out.startswith("[CLOUDFLARE BOT CHECK")
    assert "live_request" in out and "no cf_clearance" in out
    assert "[WAF BLOCK DETECTED" in out


def test_block_prefix_unchanged_without_challenge():
    assert job_runtime.block_prefix({"block": None}) == ""
    assert job_runtime.block_prefix({"block": "waf"}) == "[WAF BLOCK DETECTED -- results below may be incomplete]\n"


def test_turnstile_widget_on_a_form_is_not_a_bot_check():
    page = '<form><div class="cf-turnstile"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js">'
    assert not tool_resolver.is_cf_challenge(page)
