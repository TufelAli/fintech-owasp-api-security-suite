from __future__ import annotations

from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import threading
import time
from typing import Any

from fintech_api.auth import JwtAuthError, verify_jwt

DEMO_SIGNING_KEY = "local-qa-test-hmac-key-not-for-prod"


class BankingSecurityApp:
    """In-memory SQLite-backed financial REST state with security controls."""

    def __init__(self, vulnerable_mode: bool = False, rate_limit_per_window: int = 8) -> None:
        self.vulnerable_mode = vulnerable_mode
        self.rate_limit_per_window = rate_limit_per_window
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.idempotency_cache: dict[str, dict[str, Any]] = {}
        self.request_windows: dict[str, deque[float]] = {}
        self._seed_db()

    def _seed_db(self) -> None:
        cur = self.conn.cursor()
        cur.execute(
            """
            CREATE TABLE accounts (
                account_id TEXT PRIMARY KEY,
                owner_sub TEXT NOT NULL,
                balance_cents INTEGER NOT NULL,
                currency TEXT NOT NULL,
                internal_kyc_secret TEXT NOT NULL
            )
            """
        )
        cur.executemany(
            "INSERT INTO accounts VALUES (?, ?, ?, ?, ?)",
            [
                ("ACCT-ALICE-01", "alice", 250000, "USD", "INTERNAL-SSN-MASKED-001"),
                ("ACCT-BOB-02", "bob", 500000, "USD", "INTERNAL-SSN-MASKED-002"),
            ],
        )
        self.conn.commit()

    def check_rate_limit(self, key: str) -> bool:
        now = time.monotonic()
        with self.lock:
            bucket = self.request_windows.setdefault(key, deque())
            while bucket and (now - bucket[0]) > 5.0:
                bucket.popleft()
            if len(bucket) >= self.rate_limit_per_window:
                return False
            bucket.append(now)
            return True

    def close(self) -> None:
        self.conn.close()


def _make_handler(app: BankingSecurityApp) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, body: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if not app.vulnerable_mode:
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Frame-Options", "DENY")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _authenticate(self) -> dict[str, Any] | None:
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                self._send_json(401, {"error": "Missing bearer token"})
                return None
            token = header.removeprefix("Bearer ").strip()
            try:
                return verify_jwt(
                    token,
                    DEMO_SIGNING_KEY,
                    allow_insecure_none=app.vulnerable_mode,
                )
            except JwtAuthError as exc:
                self._send_json(401, {"error": str(exc)})
                return None

        def do_GET(self) -> None:  # noqa: N802
            claims = self._authenticate()
            if claims is None:
                return

            if not app.check_rate_limit(str(claims.get("sub", "anon"))):
                self._send_json(429, {"error": "Rate limit exceeded"}, {"Retry-After": "5"})
                return

            prefix = "/api/v1/accounts/"
            if not self.path.startswith(prefix) or not self.path.endswith("/balance"):
                self._send_json(404, {"error": "Endpoint not found"})
                return

            account_id = self.path[len(prefix) : -len("/balance")].strip("/")
            with app.lock:
                row = app.conn.execute(
                    "SELECT account_id, owner_sub, balance_cents, currency, internal_kyc_secret FROM accounts WHERE account_id = ?",
                    (account_id,),
                ).fetchone()

            if row is None:
                self._send_json(404, {"error": "Account not found"})
                return

            if not app.vulnerable_mode and row["owner_sub"] != claims.get("sub"):
                self._send_json(403, {"error": "Forbidden: cross-account access denied (BOLA)"})
                return

            resp: dict[str, Any] = {
                "account_id": row["account_id"],
                "owner_sub": row["owner_sub"],
                "balance_cents": row["balance_cents"],
                "currency": row["currency"],
            }
            if app.vulnerable_mode:
                resp["internal_kyc_secret"] = row["internal_kyc_secret"]
            self._send_json(200, resp)

        def do_POST(self) -> None:  # noqa: N802
            claims = self._authenticate()
            if claims is None:
                return

            if not app.check_rate_limit(str(claims.get("sub", "anon"))):
                self._send_json(429, {"error": "Rate limit exceeded"}, {"Retry-After": "5"})
                return

            if self.path != "/api/v1/transfers":
                self._send_json(404, {"error": "Endpoint not found"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            except Exception:
                self._send_json(400, {"error": "Malformed JSON payload"})
                return

            # API3 Mass Assignment protection: strictly allowlisted fields only
            allowed_keys = {"from_account", "to_account", "amount_cents"}
            unexpected = set(body.keys()) - allowed_keys
            if unexpected and not app.vulnerable_mode:
                self._send_json(400, {"error": f"Unexpected fields rejected: {sorted(unexpected)}"})
                return

            idem_key = self.headers.get("Idempotency-Key", "").strip()
            if not idem_key:
                self._send_json(400, {"error": "Idempotency-Key header is required"})
                return

            from_acct = str(body.get("from_account", ""))
            to_acct = str(body.get("to_account", ""))
            amount_cents = body.get("amount_cents")
            if not isinstance(amount_cents, int) or amount_cents <= 0:
                self._send_json(422, {"error": "amount_cents must be a positive integer"})
                return

            with app.lock:
                if idem_key in app.idempotency_cache and not app.vulnerable_mode:
                    self._send_json(200, app.idempotency_cache[idem_key])
                    return

                src = app.conn.execute(
                    "SELECT account_id, owner_sub, balance_cents FROM accounts WHERE account_id = ?",
                    (from_acct,),
                ).fetchone()
                dst = app.conn.execute(
                    "SELECT account_id FROM accounts WHERE account_id = ?",
                    (to_acct,),
                ).fetchone()

                if src is None or dst is None:
                    self._send_json(404, {"error": "Source or destination account not found"})
                    return
                if not app.vulnerable_mode and src["owner_sub"] != claims.get("sub"):
                    self._send_json(403, {"error": "Forbidden source account"})
                    return
                if src["balance_cents"] < amount_cents:
                    self._send_json(422, {"error": "Insufficient funds"})
                    return

                app.conn.execute(
                    "UPDATE accounts SET balance_cents = balance_cents - ? WHERE account_id = ?",
                    (amount_cents, from_acct),
                )
                app.conn.execute(
                    "UPDATE accounts SET balance_cents = balance_cents + ? WHERE account_id = ?",
                    (amount_cents, to_acct),
                )
                app.conn.commit()
                updated = app.conn.execute(
                    "SELECT balance_cents FROM accounts WHERE account_id = ?",
                    (from_acct,),
                ).fetchone()

                result = {
                    "status": "SETTLED",
                    "from_account": from_acct,
                    "to_account": to_acct,
                    "amount_cents": amount_cents,
                    "remaining_balance_cents": updated["balance_cents"],
                    "idempotency_key": idem_key,
                }
                app.idempotency_cache[idem_key] = result
                self._send_json(201, result)

    return Handler


def start_server(
    vulnerable_mode: bool = False, rate_limit_per_window: int = 8
) -> tuple[ThreadingHTTPServer, BankingSecurityApp, str]:
    app = BankingSecurityApp(
        vulnerable_mode=vulnerable_mode,
        rate_limit_per_window=rate_limit_per_window,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(app))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, app, f"http://{host}:{port}"
