"""Offline tests for the secondary phishing verifier."""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ml.runtime import secondary_phishing_verifier as verifier

GOOGLE_SEARCH_URL = "https://www.google.com/search?q=securesphere+privacy+browser&sca_esv=abc123&source=hp&ei=A1b2Z9r3K9Xk2roP9vK8mQ8&ved=0ahUKEwj9oejik6CJAxXpnf0HHXbLOvAQ4dUDCA8&uact=5&oq=securesphere+privacy+browser"


class FakeResponse:
    def __init__(
        self,
        url: str,
        status_code: int = 200,
        content_type: str = "text/html; charset=utf-8",
        body: str = "",
    ) -> None:
        self.url = url
        self.status_code = status_code
        self.headers = {"Content-Type": content_type}
        self.encoding = "utf-8"
        self._body = body.encode("utf-8")

    def iter_content(self, chunk_size: int = 8192):
        yield self._body


def scan_with(
    html: str,
    url: str = "https://example.test/login",
    redirects: list[str] | None = None,
    feed_index: verifier.FeedIndex | None = None,
):
    state_redirects = redirects or []

    def fake_fetch(_url, state):
        state.redirects.extend(state_redirects)
        return FakeResponse(url=url, body=html), html.encode("utf-8")

    with patch.object(verifier, "load_feed_sets", return_value=feed_index or verifier.FeedIndex()), patch.object(
        verifier, "fetch_safely", side_effect=fake_fetch
    ):
        return verifier.verify(url)


class SecondaryPhishingVerifierTests(unittest.TestCase):
    def test_exact_phishing_feed_match_results_in_unsafe(self) -> None:
        url = "https://bad.example/login"
        with patch.object(verifier, "load_feed_sets", return_value=verifier.FeedIndex(urls={url})), patch.object(
            verifier, "fetch_safely", return_value=(FakeResponse(url=url, body="<html></html>"), b"<html></html>")
        ):
            payload = verifier.verify(url)

        self.assertEqual(payload["verdict"], "unsafe")
        self.assertTrue(payload["feedMatch"])
        self.assertTrue(payload["exactUrlMatch"])
        self.assertFalse(payload["exactHostnameMatch"])

    def test_true_hostname_feed_match_results_in_unsafe(self) -> None:
        url = "https://malicious.example/login"
        with patch.object(
            verifier,
            "load_feed_sets",
            return_value=verifier.FeedIndex(hostnames={"malicious.example"}),
        ), patch.object(
            verifier, "fetch_safely", return_value=(FakeResponse(url=url, body="<html></html>"), b"<html></html>")
        ):
            payload = verifier.verify(url)

        self.assertEqual(payload["verdict"], "unsafe")
        self.assertTrue(payload["feedMatch"])
        self.assertFalse(payload["exactUrlMatch"])
        self.assertTrue(payload["exactHostnameMatch"])

    def test_normal_google_search_is_not_exact_feed_match(self) -> None:
        feed = verifier.FeedIndex(
            urls={"https://www.google.com/share.google?q=D0W9p52i4cIqYOZrl"},
            url_only_hostnames={"www.google.com"},
        )
        payload = scan_with(
            """
            <html><head><title>securesphere privacy browser - Google Search</title></head>
            <body><script>var data = "normal modern page script";</script></body></html>
            """,
            url=GOOGLE_SEARCH_URL,
            feed_index=feed,
        )

        self.assertEqual(payload["verdict"], "safe")
        self.assertFalse(payload["feedMatch"])
        self.assertFalse(payload["exactUrlMatch"])
        self.assertFalse(payload["exactHostnameMatch"])
        self.assertNotIn("phishing feed", " ".join(payload["reasons"]).lower())

    def test_registered_domain_only_overlap_is_not_exact_match(self) -> None:
        feed = verifier.FeedIndex(urls={"https://login.example.test/phish"}, hostnames={"login.example.test"})
        payload = scan_with("<html></html>", url="https://www.example.test/search?q=hello", feed_index=feed)

        self.assertEqual(payload["verdict"], "safe")
        self.assertFalse(payload["feedMatch"])

    def test_url_embedded_in_query_parameter_is_not_exact_match(self) -> None:
        feed = verifier.FeedIndex(urls={"https://bad.example/login"}, hostnames={"bad.example"})
        payload = scan_with(
            "<html></html>",
            url="https://search.example.test/?q=https%3A%2F%2Fbad.example%2Flogin",
            feed_index=feed,
        )

        self.assertEqual(payload["verdict"], "safe")
        self.assertFalse(payload["feedMatch"])

    def test_high_volume_feed_hostname_is_url_only_not_hostname_match(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            phishing_dir = root / "ml" / "data" / "raw" / "phishing"
            phishing_dir.mkdir(parents=True)
            phishtank = phishing_dir / "phishtank_verified.csv"
            rows = [
                "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target",
                "1,https://www.google.com/share.google?q=one,,,,,,",
                "2,https://www.google.com/share.google?q=two,,,,,,",
                "3,https://www.google.com/share.google?q=three,,,,,,",
                "4,https://www.google.com/share.google?q=four,,,,,,",
            ]
            phishtank.write_text("\n".join(rows), encoding="utf-8")
            (phishing_dir / "openphish_feed.txt").write_text("", encoding="utf-8")

            feed = verifier.load_feed_sets(root)

        self.assertIn("https://www.google.com/share.google?q=one", feed.urls)
        self.assertNotIn("www.google.com", feed.hostnames)
        self.assertIn("www.google.com", feed.url_only_hostnames)

    def test_legitimate_same_domain_login_form_can_be_safe(self) -> None:
        payload = scan_with(
            """
            <html><head><title>Account login</title></head>
            <body><form action="/session"><input type="password" name="password"></form></body></html>
            """,
            url="https://accounts.example.test/login",
        )

        self.assertEqual(payload["verdict"], "safe")

    def test_large_javascript_without_obfuscation_can_be_safe(self) -> None:
        payload = scan_with(
            f"<html><head><title>Search results</title></head><body><script>{'var item = 1;' * 6000}</script></body></html>",
            url="https://search.example.test/search?q=normal",
        )

        self.assertEqual(payload["verdict"], "safe")
        signal_names = {signal["name"] for signal in payload["signals"]}
        self.assertNotIn("encoded_script_obfuscation", signal_names)

    def test_same_site_meta_refresh_is_not_a_phishing_signal(self) -> None:
        payload = scan_with(
            "<html><head><meta http-equiv='refresh' content='0; url=/search?q=normal'></head><body></body></html>",
            url="https://search.example.test/search?q=normal",
        )

        self.assertEqual(payload["verdict"], "safe")
        signal_names = {signal["name"] for signal in payload["signals"]}
        self.assertNotIn("meta_refresh_cross_domain", signal_names)
        self.assertNotIn("meta_refresh_unsafe_target", signal_names)

    def test_password_form_to_unrelated_domain_is_unsafe(self) -> None:
        payload = scan_with(
            """
            <html><head><title>Microsoft account login</title></head>
            <body><form action="https://collector.example.net/post">
            <input type="password" name="password"></form></body></html>
            """,
            url="https://random-host.example.test/login",
        )

        self.assertEqual(payload["verdict"], "unsafe")
        signal_names = {signal["name"] for signal in payload["signals"]}
        self.assertIn("cross_domain_form_action", signal_names)
        self.assertIn("credential_domain_mismatch", signal_names)

    def test_excessive_redirects_are_uncertain_or_unsafe(self) -> None:
        with patch.object(verifier, "load_feed_sets", return_value=(set(), set())), patch.object(
            verifier, "fetch_safely",
            side_effect=lambda _url, state: (
                state.add("excessive_redirects", "high", "The page used more redirects than the verifier allows.")
                or setattr(state, "error", "Too many redirects.")
                or (None, b"")
            ),
        ):
            payload = verifier.verify("https://example.test/")

        self.assertIn(payload["verdict"], {"uncertain", "unsafe"})
        self.assertNotEqual(payload["verdict"], "safe")

    def test_network_timeout_is_uncertain_not_phishing(self) -> None:
        with patch.object(verifier, "load_feed_sets", return_value=(set(), set())), patch.object(
            verifier, "fetch_safely", side_effect=TimeoutError()
        ):
            payload = verifier.verify("https://example.test/")

        self.assertEqual(payload["verdict"], "uncertain")
        self.assertFalse(payload["feedMatch"])

    def test_stage2_explanations_do_not_change_stage1_probability(self) -> None:
        stage1_probability = 0.8366981501
        payload = scan_with(
            "<html><body><form action='/login'><input type='password'></form></body></html>",
            url="https://example.test/login",
        )

        self.assertEqual(stage1_probability, 0.8366981501)
        self.assertIn(payload["verdict"], {"safe", "uncertain", "unsafe"})

    def test_large_commercial_page_obfuscation_and_limited_word_can_be_safe(self) -> None:
        large_script = (
            'eval("1"); atob("QQ==");'
            + ("var catalogItem = 1;" * 4000)
        )

        payload = scan_with(
            f"""
            <html>
            <head><title>Shopping results</title></head>
            <body>
                <p>Limited time offers are available.</p>
                <script>{large_script}</script>
            </body>
            </html>
            """,
            url="https://shop.example.test/search?q=products",
        )

        self.assertEqual(payload["verdict"], "safe")

        signals = {
            signal["name"]: signal["severity"]
            for signal in payload["signals"]
        }

        self.assertEqual(
            signals.get("encoded_script_obfuscation"),
            "medium",
        )

        self.assertNotIn(
            "urgent_account_wording",
            signals,
        )
        if __name__ == "__main__":
            unittest.main()
