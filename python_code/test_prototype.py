import csv
import socket
import ssl
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection, RemoteDisconnected
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

from .api import HOST, TIMEOUT, check_client_auth, login, temporary_server
from .biometrics import FEATURE_COUNT, TEST_PEOPLE, FaceVerifier, trials
from .evaluation import DEFENSE_CASES, collect, representative_biometric_errors, summarize, write_measurements
from .security import (
    BASELINE_API, CHALLENGE_API, MTLS_API, TIMESTAMP_API, VARIANTS,
    RATE_LIMIT, RATE_WINDOW, TIMESTAMP_FUTURE_SKEW, TIMESTAMP_MAX_AGE,
    ChallengeStore, ProtectedVerifier, RateLimiter, TimestampStore,
)
from .tls import create_local_tls
from .workflow import demonstrate_single_use, verify_sample


class PrototypeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.faces = FaceVerifier()
        cls.tls = create_local_tls()
        cls.features = cls.faces.features("s11", 4)

    def test_dataset_and_split(self):
        self.assertEqual(len(self.faces.samples), 400)
        self.assertEqual(len(self.features), FEATURE_COUNT)
        self.assertEqual(set(self.faces.templates), set(TEST_PEOPLE))
        cases = list(trials(TEST_PEOPLE))
        self.assertEqual(sum(case.genuine for case in cases), 210)
        self.assertEqual(sum(not case.genuine for case in cases), 210)
        self.assertTrue(all(case.image >= 4 for case in cases))
        self.assertAlmostEqual(self.faces.threshold, 0.308546, places=6)

    def test_all_variants_agree(self):
        for person, expected in (("s11", True), ("s12", False)):
            with self.subTest(person=person):
                replies = verify_sample(self.faces, person, "s11", 4)
                self.assertEqual(len(replies), len(VARIANTS))
                for reply in replies:
                    self.assertEqual(reply, replies[0])
                    self.assertEqual(reply.status, 200)
                    self.assertIs(reply.body["accepted"], expected)

    def test_baseline_validates_requests_and_does_not_expose_protected_routes(self):
        with temporary_server(ProtectedVerifier(self.faces)) as port:
            for person, features, reason in (
                ("missing", self.features, "invalid_request"),
                ("s11", self.features[:-1], "invalid_features"),
                ("s11", [True, *self.features[1:]], "invalid_features"),
                ("s11", [0] * FEATURE_COUNT, "invalid_features"),
            ):
                with self.subTest(person=person, reason=reason):
                    reply = login(BASELINE_API, port, None, person, features)
                    self.assertEqual(reply.status, 400)
                    self.assertEqual(reply.body, {"accepted": False, "reason": reason})
            for path in ("/challenge", "/verify", "/verify-timestamp"):
                with closing(HTTPConnection(HOST, port, timeout=TIMEOUT)) as connection:
                    connection.request("POST", path)
                    self.assertEqual(connection.getresponse().status, 404)

    def test_single_use_demo_logs_rejections_and_new_logins_work(self):
        with patch.object(self.faces, "verify", wraps=self.faces.verify) as matcher:
            first, rejections, fresh, audit = demonstrate_single_use(self.faces)
        self.assertEqual(first, fresh)
        self.assertEqual(matcher.call_count, 2 * len(VARIANTS))
        self.assertTrue(all(reply.body["accepted"] for reply in first))
        for variant, reason in ((CHALLENGE_API, "used_challenge"), (TIMESTAMP_API, "used_nonce")):
            self.assertEqual(rejections[variant].status, 409)
            self.assertEqual(rejections[variant].body, {"accepted": False, "reason": reason})
        self.assertEqual(audit, (
            f"{CHALLENGE_API} | verify 409 used_challenge",
            f"{TIMESTAMP_API} | verify-timestamp 409 used_nonce",
        ))

    def test_challenge_is_bound_to_person_and_authenticated_client(self):
        service = ProtectedVerifier(self.faces)
        data = {"person": "s11", "features": list(self.features)}
        data["nonce"] = service.issue({"person": "s11"}, "client-a").body["nonce"]
        self.assertEqual(service.verify(data, "client-b").body["reason"], "unknown_challenge")
        self.assertEqual(service.verify(dict(data, person="s12"), "client-a").body["reason"], "unknown_challenge")
        self.assertEqual(service.verify(data, "client-a").body["reason"], "match")

    def test_challenge_and_nonce_are_consumed_atomically(self):
        challenges = ChallengeStore(lambda: 0.0)
        challenge = challenges.issue("s11", "client-a")
        timestamps = TimestampStore(lambda: 100)
        for consume, reason in (
            (lambda: challenges.consume("s11", "client-a", challenge), "used_challenge"),
            (lambda: timestamps.consume("client-a", "0" * 32, 100), "used_nonce"),
        ):
            barrier = Barrier(2)

            def claim():
                barrier.wait(timeout=5)
                return consume()

            with ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(claim)
                second = pool.submit(claim)
                self.assertCountEqual([first.result(), second.result()], ["ok", reason])

    def test_timestamp_boundaries_client_scope_and_clock_rollback(self):
        now = 100
        store = TimestampStore(lambda: now)
        past, future = now - TIMESTAMP_MAX_AGE, now + TIMESTAMP_FUTURE_SKEW
        self.assertEqual(store.consume("client-a", "past", past - 1), "expired_timestamp")
        self.assertEqual(store.consume("client-a", "past", past), "ok")
        self.assertEqual(store.consume("client-a", "future", future + 1), "future_timestamp")
        self.assertEqual(store.consume("client-a", "future", future), "ok")
        self.assertEqual(store.consume("client-a", "past", now), "used_nonce")
        self.assertEqual(store.consume("client-b", "past", past), "ok")
        now += 1
        self.assertEqual(store.consume("client-a", "past", past), "expired_timestamp")
        self.assertEqual(store.consume("client-a", "new", now), "ok")
        now -= 1
        self.assertEqual(store.consume("client-a", "past", past), "expired_timestamp")

    def test_rate_limit_resets_and_is_separate_by_route_and_client(self):
        now = 0.0
        rate = RateLimiter(lambda: now)
        for _ in range(RATE_LIMIT):
            self.assertTrue(rate.allow("verify", "client-a"))
        self.assertFalse(rate.allow("verify", "client-a"))
        self.assertTrue(rate.allow("challenge", "client-a"))
        self.assertTrue(rate.allow("verify", "client-b"))
        now += RATE_WINDOW
        self.assertTrue(rate.allow("verify", "client-a"))

    def test_challenge_response_uses_one_connection(self):
        with temporary_server(ProtectedVerifier(self.faces), self.tls.server) as port:
            with patch.object(HTTPSConnection, "connect", autospec=True, side_effect=HTTPSConnection.connect) as connect:
                reply = login(CHALLENGE_API, port, self.tls.client, "s11", self.features)
            self.assertEqual(connect.call_count, 1)
        self.assertEqual(reply.status, 200)
        self.assertTrue(reply.body["accepted"])

    def test_tls_verifies_the_server_certificate_and_loopback_address(self):
        untrusted = create_local_tls().client
        with temporary_server(ProtectedVerifier(self.faces), self.tls.server) as port:
            with closing(HTTPSConnection(HOST, port, timeout=TIMEOUT, context=self.tls.client)) as connection:
                connection.connect()
                self.assertEqual(connection.sock.version(), "TLSv1.3")
                self.assertEqual(connection.sock.selected_alpn_protocol(), "http/1.1")
            with closing(HTTPSConnection(HOST, port, timeout=TIMEOUT, context=untrusted)) as connection:
                with self.assertRaises(ssl.SSLCertVerificationError):
                    connection.connect()
            with socket.create_connection((HOST, port), timeout=TIMEOUT) as connection:
                with self.assertRaises(ssl.SSLCertVerificationError):
                    self.tls.client.wrap_socket(connection, server_hostname="localhost")

    def test_mtls_rejects_missing_or_untrusted_client_certificates(self):
        foreign = create_local_tls().client
        foreign.load_verify_locations(cadata=self.tls.ca_certificate)
        handshake_failures = Queue()
        with temporary_server(
            ProtectedVerifier(self.faces), self.tls.server, handshake_failures=handshake_failures,
        ) as port:
            with patch.object(self.faces, "verify", wraps=self.faces.verify) as matcher:
                missing = check_client_auth(port, self.tls.client_without_certificate, handshake_failures)
                untrusted = check_client_auth(port, foreign, handshake_failures)
            matcher.assert_not_called()
        self.assertIsNone(missing.status)
        self.assertEqual(missing.body["reason"], "client_certificate_required")
        self.assertIsNone(untrusted.status)
        self.assertEqual(untrusted.body["reason"], "tls_handshake_failed")

    def test_mtls_server_rejects_plain_http(self):
        with temporary_server(ProtectedVerifier(self.faces), self.tls.server) as port:
            with closing(HTTPConnection(HOST, port, timeout=TIMEOUT)) as connection:
                with self.assertRaises((ConnectionError, RemoteDisconnected)):
                    connection.request("POST", "/match", '{}', {"Content-Type": "application/json"})
                    connection.getresponse()

    def test_evaluation_summary_matches_exports(self):
        rows = collect(self.faces)
        summary = summarize(rows)
        self.assertEqual(len(rows), 2070)
        decisions = {}
        for variant, metrics in summary.variants.items():
            self.assertEqual((metrics.accepted, metrics.genuine), (182, 210))
            self.assertEqual((metrics.false_accepts, metrics.impostor), (9, 210))
            decisions[variant] = {
                (row.claimed_person, row.sample_person, row.image): (row.status, row.accepted, row.distance)
                for row in rows if row.group != "defense" and row.variant == variant
            }
            self.assertEqual(len(decisions[variant]), 420)
            self.assertEqual(decisions[BASELINE_API], decisions[variant])
        self.assertEqual(summary.defenses, {case: (30, 30) for case in DEFENSE_CASES})
        false_rejection, false_acceptance = representative_biometric_errors(rows, self.faces.threshold)
        self.assertEqual((false_rejection.claimed_person, false_rejection.sample_person, false_rejection.image),
                         ("s33", "s33", 8))
        self.assertEqual((false_acceptance.claimed_person, false_acceptance.sample_person, false_acceptance.image),
                         ("s16", "s15", 4))

        with TemporaryDirectory() as output:
            path = Path(output) / "mjerenja.csv"
            write_measurements(rows, path, self.faces.threshold)
            with path.open(encoding="utf-8-sig", newline="") as stream:
                exported = list(csv.DictReader(stream))
        self.assertEqual(len(exported), len(rows))
        self.assertEqual({row["variant"] for row in exported}, set(VARIANTS))
        self.assertEqual({float(row["threshold"]) for row in exported}, {self.faces.threshold})


if __name__ == "__main__":
    unittest.main()
