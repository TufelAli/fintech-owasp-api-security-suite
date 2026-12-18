import json
from pathlib import Path
import sys
import unittest
from urllib import error, parse, request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fintech_api.auth import issue_jwt
from fintech_api.server import DEMO_SIGNING_KEY, start_server


def http_call(
    base_url: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    payload: dict | None = None,
) -> tuple[int, dict, dict[str, str]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = dict(headers or {})
    if payload is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req = request.Request(f"{base_url}{path}", data=data, headers=req_headers, method=method)
    try:
        with request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
    except error.HTTPError as exc:
        body = json.loads(exc.read().decode("utf-8") or "{}")
        return exc.code, body, dict(exc.headers)


class TestOwaspApiSecuritySuite(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.app, self.base_url = start_server(
            vulnerable_mode=False, rate_limit_per_window=20
        )
        self.alice_token = issue_jwt({"sub": "alice", "role": "CUSTOMER"}, DEMO_SIGNING_KEY)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.app.close()

    def test_api1_bola_blocks_cross_account_access(self) -> None:
        status, body, _ = http_call(
            self.base_url,
            "GET",
            "/api/v1/accounts/ACCT-BOB-02/balance",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(status, 403)
        self.assertIn("BOLA", body["error"])

    def test_api2_broken_auth_rejects_none_alg_tampered_and_expired_jwt(self) -> None:
        none_token = issue_jwt({"sub": "alice"}, DEMO_SIGNING_KEY, alg="none")
        tampered_token = self.alice_token[:-4] + "ZZZZ"
        expired_token = issue_jwt({"sub": "alice"}, DEMO_SIGNING_KEY, ttl_seconds=-30)

        for tok in (none_token, tampered_token, expired_token):
            status, _, _ = http_call(
                self.base_url,
                "GET",
                "/api/v1/accounts/ACCT-ALICE-01/balance",
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(status, 401)

    def test_api3_mass_assignment_and_no_pii_leak(self) -> None:
        # Reject unexpected privileged fields
        status, body, headers = http_call(
            self.base_url,
            "POST",
            "/api/v1/transfers",
            headers={
                "Authorization": f"Bearer {self.alice_token}",
                "Idempotency-Key": "idem-mass-1",
            },
            payload={
                "from_account": "ACCT-ALICE-01",
                "to_account": "ACCT-BOB-02",
                "amount_cents": 1000,
                "role": "ADMIN",
                "balance_cents": 9999999,
            },
        )
        self.assertEqual(status, 400)
        self.assertIn("Unexpected fields", body["error"])
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("Cache-Control"), "no-store")

        # Verify normal balance check excludes internal_kyc_secret
        ok_status, ok_body, _ = http_call(
            self.base_url,
            "GET",
            "/api/v1/accounts/ACCT-ALICE-01/balance",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(ok_status, 200)
        self.assertNotIn("internal_kyc_secret", ok_body)

    def test_api4_rate_limiting_enforces_429(self) -> None:
        rl_server, rl_app, rl_url = start_server(vulnerable_mode=False, rate_limit_per_window=3)
        try:
            tok = issue_jwt({"sub": "burst_user"}, DEMO_SIGNING_KEY)
            statuses = []
            for _ in range(4):
                st, _, _ = http_call(
                    rl_url,
                    "GET",
                    "/api/v1/accounts/ACCT-ALICE-01/balance",
                    headers={"Authorization": f"Bearer {tok}"},
                )
                statuses.append(st)
            self.assertEqual(statuses[-1], 429)
        finally:
            rl_server.shutdown()
            rl_server.server_close()
            rl_app.close()

    def test_idempotency_replay_prevents_double_debit(self) -> None:
        headers = {
            "Authorization": f"Bearer {self.alice_token}",
            "Idempotency-Key": "idem-pay-001",
        }
        payload = {
            "from_account": "ACCT-ALICE-01",
            "to_account": "ACCT-BOB-02",
            "amount_cents": 2500,
        }
        st1, b1, _ = http_call(self.base_url, "POST", "/api/v1/transfers", headers=headers, payload=payload)
        st2, b2, _ = http_call(self.base_url, "POST", "/api/v1/transfers", headers=headers, payload=payload)

        self.assertEqual(st1, 201)
        self.assertEqual(st2, 200)
        self.assertEqual(b1["remaining_balance_cents"], 247500)
        self.assertEqual(b2["remaining_balance_cents"], 247500)

    def test_sqli_probe_in_account_path_safely_rejected(self) -> None:
        encoded = parse.quote("ACCT-ALICE-01' OR '1'='1", safe="")
        status, _, _ = http_call(
            self.base_url,
            "GET",
            f"/api/v1/accounts/{encoded}/balance",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(status, 404)

    def test_scanner_self_test_catches_vulnerable_mode_regressions(self) -> None:
        vuln_server, vuln_app, vuln_url = start_server(vulnerable_mode=True)
        try:
            none_tok = issue_jwt({"sub": "alice"}, DEMO_SIGNING_KEY, alg="none")
            st, body, _ = http_call(
                vuln_url,
                "GET",
                "/api/v1/accounts/ACCT-BOB-02/balance",
                headers={"Authorization": f"Bearer {none_tok}"},
            )
            # In vulnerable mode, BOLA + alg=none + PII exposure occur and would fail hardened assertions
            self.assertEqual(st, 200)
            self.assertIn("internal_kyc_secret", body)
        finally:
            vuln_server.shutdown()
            vuln_server.server_close()
            vuln_app.close()


if __name__ == "__main__":
    unittest.main()
