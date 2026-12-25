"""The digest must say what really happened to the models, and complain when it lasts."""

from __future__ import annotations

import io
import json
import sqlite3
import urllib.error

import pytest
from helpers import GOOD_FIVE_LINES, StubTransport, memory_store, sample_aggregate

from logkompass import cli
from logkompass.config import Provider
from logkompass.digest import format_message, make_digest
from logkompass.llm import LlmClient, LlmError
from logkompass.probe import check_digest
from logkompass.store import Store

KEY = "sk-or-very-secret-key"


def provider(name, **kwargs):
    return Provider(name=name, base_url=f"http://{name}/v1", model=f"{name}-model", **kwargs)


def http_error(code=400, body=b"", reason="Bad Request"):
    return urllib.error.HTTPError("http://x", code, reason, {}, io.BytesIO(body))


def attempts_of(transport, *providers, accept=None):
    client = LlmClient(list(providers), transport=transport, retries=0)
    with pytest.raises(LlmError) as caught:
        client.complete("s", "u", accept=accept)
    return caught.value.attempts


def test_http_error_keeps_status_and_provider_message():
    body = json.dumps({"error": {"message": "No endpoints found for x", "code": 404}}).encode()
    (attempt,) = attempts_of(StubTransport(error=http_error(404, body)), provider("a"))
    assert (attempt.provider, attempt.model, attempt.outcome) == ("a", "a-model", "http_error")
    assert "404" in attempt.detail and "No endpoints found for x" in attempt.detail


def test_error_object_inside_http_200_is_an_http_error():
    def transport(*_args):
        return {"error": {"code": 502, "message": "upstream died"}}

    (attempt,) = attempts_of(transport, provider("a"))
    assert attempt.outcome == "http_error"
    assert "upstream died" in attempt.detail


def test_empty_content_reports_the_finish_reason():
    def transport(*_args):
        return {"choices": [{"message": {"content": ""}, "finish_reason": "length"}]}

    (attempt,) = attempts_of(transport, provider("a"))
    assert attempt.outcome == "empty"
    assert "length" in attempt.detail


def test_details_never_contain_the_api_key_and_stay_short():
    # The key sits right where a cut-before-redact would leave half of it behind.
    body = ("x" * 270 + KEY + "y" * 5000).encode()
    (attempt,) = attempts_of(
        StubTransport(error=http_error(401, body)), provider("a", api_key=KEY)
    )
    assert "sk-or" not in attempt.detail
    assert len(attempt.detail) <= 300


def test_unreachable_rejected_and_unavailable_are_told_apart():
    def transport(url, *_args):
        if "//down" in url:
            raise OSError("connection refused")
        return {"choices": [{"message": {"content": "hello"}}]}

    attempts = attempts_of(
        transport,
        provider("down"),
        provider("chatty"),
        provider("nokey", available=False, unavailable_reason="api key env var not set"),
        accept=lambda text: (False, "fewer than five lines"),
    )
    assert [(a.provider, a.outcome) for a in attempts] == [
        ("down", "unreachable"), ("chatty", "rejected"), ("nokey", "unavailable"),
    ]
    assert "fewer than five lines" in attempts[1].detail
    assert "env var" in attempts[2].detail


def digest_with(transport, *providers):
    return make_digest(
        sample_aggregate(), client=LlmClient(list(providers), transport=transport, retries=0)
    )


def test_models_that_never_answered_did_not_fail_validation():
    # 66 days of HTTP 400 were reported as "model output failed validation".
    result = digest_with(StubTransport(error=http_error()), provider("a"), provider("b"))
    assert result.status == "unreachable"
    message = format_message(result)
    assert "2 models failed to answer" in message
    assert "validation" not in message and "rejected" not in message


def test_mixed_failures_are_counted_in_the_notice():
    def transport(url, *_args):
        if "//chatty" in url:
            return {"choices": [{"message": {"content": "one line"}}]}
        raise OSError("down")

    result = digest_with(transport, provider("a"), provider("b"), provider("c"), provider("chatty"))
    assert result.status == "rejected"
    assert result.notice == (
        "[template fallback: 3 models failed to answer, 1 answer rejected]"
    )


def test_no_usable_key_is_not_configured_and_no_model_is_disabled():
    result = digest_with(StubTransport(), provider("a", available=False))
    assert result.status == "not_configured"
    assert make_digest(sample_aggregate(), client=None).status == "disabled"


def test_ai_digest_has_status_ai_and_remembers_the_failed_attempts():
    result = digest_with(
        StubTransport(["too short", GOOD_FIVE_LINES]), provider("a"), provider("b")
    )
    assert result.status == "ai"
    assert result.provider == "b"
    assert [a.outcome for a in result.attempts] == ["rejected"]


def test_a_crashing_check_still_produces_a_digest(monkeypatch):
    def boom(*_args):
        raise KeyError("oops")

    monkeypatch.setattr("logkompass.digest.validate", boom)
    result = digest_with(StubTransport([GOOD_FIVE_LINES]), provider("a"))
    assert result.status == "rejected"
    assert len(result.lines) == 5


# ---------- store ----------


def record(store, day, status, path=None):
    path = path or ("cloud_llm" if status == "ai" else "template_fallback")
    store.record_digest(day, "text", "m", path, None, f"{day}T07:05:00Z", status=status)


def test_streak_counts_fallbacks_and_skips_disabled_rows():
    store = memory_store()
    record(store, "2026-12-01", "ai")
    record(store, "2026-12-02", "unreachable")
    record(store, "2026-12-03", "disabled")
    record(store, "2026-12-04", "rejected")
    record(store, "2026-12-05", "ai")
    assert store.fallback_streak("2026-12-04") == (2, "2026-12-01")
    assert store.fallback_streak("2026-12-05") == (0, "2026-12-05")
    assert store.fallback_streak() == (0, "2026-12-05")


def test_rows_written_before_the_status_column_count_by_path(tmp_path):
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE digests (day TEXT PRIMARY KEY, text TEXT NOT NULL, model TEXT NOT NULL,"
        " path TEXT NOT NULL, latency_ms INTEGER, created_at TEXT NOT NULL)"
    )
    conn.executemany(
        "INSERT INTO digests VALUES (?, 't', 'm', ?, NULL, 'x')",
        [("2026-10-18", "cloud_llm"), ("2026-10-19", "template_fallback"),
         ("2026-10-20", "template_fallback")],
    )
    conn.commit()
    conn.close()
    with Store.open(db) as store:
        assert store.fallback_streak() == (2, "2026-10-18")
        assert store.last_digest()["status"] is None


# ---------- command line ----------


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    db = tmp_path / "lk.db"
    config = tmp_path / "config.toml"
    config.write_text(
        f'host = "canary-01"\n[paths]\ndb = "{db.as_posix()}"\n'
        "[[llm.providers]]\n"
        'name = "local"\nbase_url = "http://127.0.0.1:9/v1"\nmodel = "m"\n'
    )
    monkeypatch.setattr(
        cli,
        "make_client",
        lambda cfg: LlmClient(cfg.providers, transport=StubTransport(error=http_error()), retries=0),
    )
    return config, db


def run_digest(config, day, *extra):
    args = ["--config", str(config), "digest", "--day", day, "--notify", "none", *extra]
    assert cli.main(args) == 0


def test_second_fallback_in_a_row_warns(workspace, capsys):
    config, db = workspace
    with Store.open(db) as store:
        record(store, "2026-12-01", "ai")
    run_digest(config, "2026-12-02")
    first = capsys.readouterr()
    assert json.loads(first.out)["warning"] is None
    assert first.err == ""

    run_digest(config, "2026-12-03")
    second = capsys.readouterr()
    payload = json.loads(second.out)
    assert payload["status"] == "unreachable"
    assert payload["fallback_streak"] == 2
    assert "2 days in a row" in payload["warning"]
    assert "2026-12-01" in payload["warning"]
    assert "HTTP 400" in payload["warning"]
    assert payload["warning"] in second.err

    with Store.open(db) as store:
        row = store.last_digest()
    assert "in a row" not in row["text"]
    assert row["status"] == "unreachable"
    assert json.loads(row["errors"])[0]["outcome"] == "http_error"


def test_warning_reaches_the_notification(workspace, capsys):
    config, _ = workspace
    for day in ("2026-12-02", "2026-12-03"):
        assert cli.main(["--config", str(config), "digest", "--day", day]) == 0
    assert "2 days in a row" in capsys.readouterr().out


def test_no_model_run_does_not_warn(workspace, capsys):
    config, _ = workspace
    run_digest(config, "2026-12-02")
    run_digest(config, "2026-12-03")
    capsys.readouterr()
    run_digest(config, "2026-12-04", "--no-model")
    out = capsys.readouterr()
    assert json.loads(out.out)["warning"] is None
    assert out.err == ""


def test_a_locked_database_does_not_swallow_the_message(workspace, capsys, monkeypatch):
    config, _ = workspace

    def locked(*_args, **_kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(Store, "record_digest", locked)
    assert cli.main(["--config", str(config), "digest", "--day", "2026-12-02"]) == 1
    out = capsys.readouterr()
    assert "LogKompass canary-01, 2026-12-02" in out.out
    assert "database is locked" in out.err


def test_probe_fails_once_the_streak_reaches_two(tmp_path):
    from logkompass.config import Config

    db = tmp_path / "lk.db"
    cfg = Config.from_dict({"paths": {"db": str(db)}}, env={})
    assert check_digest(cfg).ok
    with Store.open(db) as store:
        record(store, "2026-12-01", "unreachable")
    assert check_digest(cfg).ok
    with Store.open(db) as store:
        record(store, "2026-12-02", "unreachable")
    check = check_digest(cfg)
    assert not check.ok
    assert "2" in check.detail


LEAK = "LogKompass h, 2026-10-18\n\nWe need to output exactly five lines, plain text.\nWe have:\na\nb\nc\n\nmodel: m via p, 294.9 s"


def test_an_old_reasoning_leak_does_not_count_as_ai(tmp_path):
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE digests (day TEXT PRIMARY KEY, text TEXT NOT NULL, model TEXT NOT NULL,"
        " path TEXT NOT NULL, latency_ms INTEGER, created_at TEXT NOT NULL)"
    )
    conn.executemany(
        "INSERT INTO digests VALUES (?, ?, 'm', ?, NULL, 'x')",
        [("2026-10-16", "LogKompass h\n\n14467 events.", "cloud_llm"),
         ("2026-10-17", "t", "template_fallback"), ("2026-10-18", LEAK, "cloud_llm")],
    )
    conn.commit()
    conn.close()
    with Store.open(db) as store:
        assert store.fallback_streak() == (2, "2026-10-16")
        assert store.last_digest()["status"] == "rejected"


def test_a_later_template_run_does_not_replace_an_ai_digest():
    store = memory_store()
    record(store, "2026-12-01", "ai")
    record(store, "2026-12-01", "disabled")
    record(store, "2026-12-01", "unreachable")
    assert store.last_digest()["status"] == "ai"
    record(store, "2026-12-02", "unreachable")
    record(store, "2026-12-02", "ai")
    assert store.last_digest()["status"] == "ai"


def test_the_key_is_redacted_when_the_http_library_quotes_it():
    from logkompass.llm import clean_detail

    # http.client complains with the repr of the header, so the newline is escaped.
    detail = "ValueError: Invalid header value b'Bearer sk-or-abc123\\n'"
    assert "abc123" not in clean_detail(detail, "sk-or-abc123\n")
    assert "abc123" not in clean_detail(detail, None)


def test_secrets_are_stripped():
    from logkompass.config import resolve_secret

    assert resolve_secret("env:K", env={"K": " abc \n"}) == "abc"
    assert resolve_secret("env:K", env={"K": " \n"}, required=False) is None


def test_mask_ips_also_covers_what_the_model_gets(tmp_path, monkeypatch):
    from helpers import make_event

    db = tmp_path / "lk.db"
    config = tmp_path / "config.toml"
    config.write_text(
        f'host = "h"\n[paths]\ndb = "{db.as_posix()}"\n[notify]\nmask_ips = true\n'
    )
    with Store.open(db) as store:
        store.insert_events([make_event(ts="2026-12-02T10:00:00Z")])
    transport = StubTransport(["x"])
    monkeypatch.setattr(
        cli, "make_client", lambda cfg: LlmClient(cfg.providers, transport=transport, retries=0)
    )
    run_digest(config, "2026-12-02")
    prompt = transport.calls[0]["payload"]["messages"][1]["content"]
    assert "198.51.100.x" in prompt and "198.51.100.7" not in prompt


def test_a_dripping_reply_hits_a_total_deadline(monkeypatch):
    from logkompass import llm

    class Drip:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def read1(self, _size):
            clock[0] += 40
            return b" "

    clock = [0.0]
    monkeypatch.setattr(llm.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(llm.urllib.request, "urlopen", lambda *_a, **_k: Drip())
    with pytest.raises(TimeoutError):
        llm.default_transport("http://x", {}, {}, 45)
    assert clock[0] <= 45 * llm.TOTAL_TIMEOUT_FACTOR + 40
