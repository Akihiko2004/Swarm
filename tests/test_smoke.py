"""Smoke tests that don't require OPENAI_API_KEY, nmap, or Docker."""
import json

import pytest

from pentest_swarm import core


def test_validate_host_accepts_ip():
    assert core.validate_host("10.10.10.5") == "10.10.10.5"


def test_validate_host_accepts_hostname():
    assert core.validate_host("example.com") == "example.com"


def test_validate_host_rejects_flag_injection():
    with pytest.raises(ValueError):
        core.validate_host("--script=evil")


def test_validate_ports_accepts_list():
    assert core.validate_ports("80,443,8080-8090") == "80,443,8080-8090"


def test_validate_ports_rejects_garbage():
    with pytest.raises(ValueError):
        core.validate_ports("80; rm -rf /")


def test_guard_script_requires_target_placeholder():
    reason = core.guard_script("print('hello')", "python")
    assert reason == "script must use TARGET_HOST placeholder for target reference"


def test_guard_script_blocks_destructive_pattern():
    script = "import os\nos.system('rm -rf /')\nprint(TARGET_HOST)"
    reason = core.guard_script(script, "python")
    assert reason is not None


def test_blackboard_dedupes_findings():
    board = core.Blackboard(host="10.10.10.5")
    assert board.add_finding({"cve": "CVE-2024-0001"}) is True
    assert board.add_finding({"cve": "CVE-2024-0001"}) is False
    assert len(board.findings) == 1


def test_sanitize_assistant_message_strips_extra_fields():
    class FakeMsg:
        role = "assistant"
        content = "hello"
        tool_calls = None
        annotations = []  # field OpenAI SDK them, Groq tu choi

    d = core._sanitize_assistant_message(FakeMsg())
    assert d == {"role": "assistant", "content": "hello"}
    assert "annotations" not in d


def test_sanitize_assistant_message_keeps_tool_calls():
    class FakeFn:
        name = "nmap_scan"
        arguments = '{"host": "10.10.10.5"}'

    class FakeToolCall:
        id = "call_1"
        type = "function"
        function = FakeFn()

    class FakeMsg:
        role = "assistant"
        content = None
        tool_calls = [FakeToolCall()]

    d = core._sanitize_assistant_message(FakeMsg())
    assert d["tool_calls"][0]["function"]["name"] == "nmap_scan"
    assert "annotations" not in d


def test_blackboard_context_includes_target_ports():
    board = core.Blackboard(host="10.10.10.5", ports="31095")
    ctx = board.to_context()
    assert '"target_ports": "31095"' in ctx


def test_blackboard_context_flags_unspecified_ports():
    board = core.Blackboard(host="10.10.10.5", ports="")
    ctx = board.to_context()
    assert "khong chi dinh" in ctx


def test_agent_run_records_nmap_result_into_board_services(monkeypatch):
    """Regression test: ReconAgent calling nmap_scan must actually persist
    the discovered services into board.services (previously set_services()/
    merge_services() existed but nothing ever called them, so board.services
    stayed empty forever regardless of what nmap found)."""

    class FakeFn:
        def __init__(self, name, arguments):
            self.name = name
            self.arguments = arguments

    class FakeToolCall:
        def __init__(self, id_, name, arguments):
            self.id = id_
            self.type = "function"
            self.function = FakeFn(name, arguments)

    class FakeMessage:
        def __init__(self, content, tool_calls):
            self.role = "assistant"
            self.content = content
            self.tool_calls = tool_calls

    class FakeResponse:
        def __init__(self, message):
            self.choices = [type("C", (), {"message": message})()]

    call_count = {"n": 0}

    class FakeCompletions:
        def create(self, **kwargs):
            call_count["n"] += 1
            if call_count["n"] == 1:
                tc = FakeToolCall("call_1", "nmap_scan",
                                   '{"host": "10.10.10.5", "ports": "31095"}')
                return FakeResponse(FakeMessage(None, [tc]))
            return FakeResponse(FakeMessage("Recon done", None))

    fake_client = type("FakeClient", (), {
        "chat": type("Chat", (), {"completions": FakeCompletions()})(),
    })()

    monkeypatch.setattr(core, "get_client", lambda: fake_client)
    monkeypatch.setitem(
        core.AGENT_TOOLS["recon"], "nmap_scan",
        lambda **kwargs: json.dumps({"31095": {"banner": "nginx 1.28.0", "cpe": []}}),
    )

    board = core.Blackboard(host="10.10.10.5", ports="31095")
    out = core.ReconAgent(board).run()

    assert board.services == {"31095": {"banner": "nginx 1.28.0", "cpe": []}}
    assert out == "Recon done"
