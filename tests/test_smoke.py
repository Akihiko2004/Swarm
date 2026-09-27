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


def test_shell_target_accepts_full_url():
    from pentest_swarm import cli
    s = cli.PentestShell()
    s.acked = True
    out = s._act_set_target("https://398a07d83d5a1278.chal.ctf.ae")
    assert "398a07d83d5a1278.chal.ctf.ae" in out
    assert s.board.host == "398a07d83d5a1278.chal.ctf.ae"


def test_shell_target_extracts_port_from_url():
    from pentest_swarm import cli
    s = cli.PentestShell()
    s.acked = True
    s._act_set_target("https://example.com:31337")
    assert s.board.ports == "31337"


def test_normalize_cpe_converts_nmap_style_22_to_23():
    normalized = core._normalize_cpe("cpe:/a:openbsd:openssh:9.6p1")
    assert normalized == "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"
    assert len(normalized.split(":")) == 13


def test_normalize_cpe_pads_short_23_string():
    normalized = core._normalize_cpe("cpe:2.3:a:openbsd:openssh:9.6p1")
    assert len(normalized.split(":")) == 13


def test_normalize_cpe_rejects_garbage():
    assert core._normalize_cpe("not-a-cpe-string") is None


def test_cpe_lookup_returns_full_details_not_just_ids(monkeypatch):
    """Regression test: cpe_lookup trai qua tra ve chi list ID CVE tran,
    buoc agent phai goi rieng nvd_lookup cho tung ID de lay CVSS/mo ta -
    ton them 1 request/CVE va de vuot rate limit khi CPE match nhieu ket
    qua. Gio phai tra ve day du thong tin ngay trong 1 lan goi."""

    fake_nvd_response = {
        "vulnerabilities": [
            {"cve": {
                "id": "CVE-2024-6387",
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1}}]},
                "descriptions": [{"value": "regreSSHion race condition in sshd"}],
                "references": [{"url": "https://example.com", "tags": ["Exploit"]}],
            }},
        ]
    }
    monkeypatch.setattr(core, "_nvd_request", lambda params: fake_nvd_response)

    result = json.loads(core.tool_cpe_lookup("cpe:/a:openbsd:openssh:9.6p1"))
    assert result[0]["cve"] == "CVE-2024-6387"
    assert result[0]["cvss"] == 8.1
    assert "regreSSHion" in result[0]["description"]
    assert result[0]["public_exploit"] is True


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


def test_agent_run_falls_back_to_http_probe_when_nmap_finds_nothing(monkeypatch):
    """Regression test cho ca thuc te: nmap bi chan/khong xac dinh duoc
    service (tra ve {}), nhung http_probe van thanh cong voi status code
    that. board.services phai van duoc dien tu ket qua http_probe, khong
    duoc coi la "khong co service nao" chi vi nmap that bai."""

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

    def fake_create(**kwargs):
        call_count["n"] += 1
        if call_count["n"] == 1:
            tc = FakeToolCall("call_1", "nmap_scan",
                               '{"host": "154.57.164.73", "ports": "30153"}')
            return FakeResponse(FakeMessage(None, [tc]))
        if call_count["n"] == 2:
            tc = FakeToolCall("call_2", "http_probe",
                               '{"url": "http://154.57.164.73:30153"}')
            return FakeResponse(FakeMessage(None, [tc]))
        return FakeResponse(FakeMessage("Recon done", None))

    fake_client = type("FakeClient", (), {
        "chat": type("Chat", (), {"completions": type("Comp", (), {"create": staticmethod(fake_create)})()})(),
    })()

    monkeypatch.setattr(core, "get_client", lambda: fake_client)
    monkeypatch.setitem(core.AGENT_TOOLS["recon"], "nmap_scan", lambda **kwargs: "{}")
    monkeypatch.setitem(
        core.AGENT_TOOLS["recon"], "http_probe",
        lambda **kwargs: json.dumps({"status": 200, "server": "nginx/1.28.0",
                                      "x_powered_by": "", "generator": ""}),
    )

    board = core.Blackboard(host="154.57.164.73", ports="30153")
    core.ReconAgent(board).run()

    assert "30153" in board.services
    assert "nginx/1.28.0" in board.services["30153"]["banner"]
    assert any("nginx/1.28.0" in t for t in board.web_tech)


def test_cve_findings_survive_agent_crash_after_tool_success(monkeypatch):
    """Regression test cho ca thuc te: cpe_lookup tim ra CVE that (vd
    CVE-2024-6387), nhung agent crash o buoc SAU do (vd loi validate tham
    so tool kev_check). Truoc fix, board.findings van rong vi chi duoc ghi
    tu JSON cuoi cung cua agent - crash giua chung = mat trang ket qua da
    tim duoc. Gio phai duoc "stage" ngay khi cpe_lookup tra ve."""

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

    def fake_create(**kwargs):
        call_count["n"] += 1
        if call_count["n"] == 1:
            tc = FakeToolCall("call_1", "cpe_lookup",
                               '{"cpe": "cpe:/a:openbsd:openssh:9.6p1"}')
            return FakeResponse(FakeMessage(None, [tc]))
        # Mo phong crash: LLM/provider tra ve loi ngay sau khi da co ket
        # qua cpe_lookup that (vd tool call sau do bi tu choi boi provider).
        raise RuntimeError("Tool call validation failed: missing properties: 'cve_id'")

    fake_client = type("FakeClient", (), {
        "chat": type("Chat", (), {"completions": type("Comp", (), {"create": staticmethod(fake_create)})()})(),
    })()

    monkeypatch.setattr(core, "get_client", lambda: fake_client)
    monkeypatch.setitem(
        core.AGENT_TOOLS["cve"], "cpe_lookup",
        lambda **kwargs: json.dumps([
            {"cve": "CVE-2024-6387", "cvss": 8.1,
             "description": "regreSSHion race condition in sshd",
             "public_exploit": True, "references": []},
        ]),
    )

    board = core.Blackboard(host="154.57.164.73", ports="22")
    out = core.CveAgent(board).run()

    assert out.startswith("LLM error")
    assert any(f.get("cve") == "CVE-2024-6387" for f in board.findings)


def test_nvd_lookup_results_are_not_auto_staged_as_findings(monkeypatch):
    """Regression test: v0.5.0 tung auto-stage ca ket qua tu nvd_lookup,
    gay false positive hang loat khi keyword qua rong (vd banner CDN chung
    chung "Cloudflare http proxy" khien agent tim "cloudflare"/"proxy" va
    vo phai CVE cua san pham khong lien quan). CHI cpe_lookup (CPE-based,
    chinh xac ve san pham+version) duoc phep auto-stage."""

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

    def fake_create(**kwargs):
        call_count["n"] += 1
        if call_count["n"] == 1:
            tc = FakeToolCall("call_1", "nvd_lookup",
                               '{"keyword": "proxy", "max_results": 10}')
            return FakeResponse(FakeMessage(None, [tc]))
        return FakeResponse(FakeMessage("[]", None))

    fake_client = type("FakeClient", (), {
        "chat": type("Chat", (), {"completions": type("Comp", (), {"create": staticmethod(fake_create)})()})(),
    })()

    monkeypatch.setattr(core, "get_client", lambda: fake_client)
    monkeypatch.setitem(
        core.AGENT_TOOLS["cve"], "nvd_lookup",
        lambda **kwargs: json.dumps([
            {"cve": "CVE-2017-7235", "cvss": 9.8,
             "description": "Unrelated Django CVE matched via generic keyword",
             "public_exploit": True, "references": []},
        ]),
    )

    board = core.Blackboard(host="example.com", ports="443")
    core.CveAgent(board).run()

    assert board.findings == []


def test_export_writes_markdown_report(tmp_path):
    from pentest_swarm import cli
    s = cli.PentestShell()
    s.acked = True
    s.board = core.Blackboard(host="example.com", ports="443")
    s.board.services = {"443": {"banner": "nginx 1.28.0", "cpe": []}}
    s.board.add_finding({"cve": "CVE-2024-6387", "cvss": 8.1, "kev": False,
                          "public_exploit": True, "matched_service": ["22"]})

    out_file = tmp_path / "report.md"
    result = s._act_export(str(out_file))
    assert result.startswith("OK")
    content = out_file.read_text()
    assert "CVE-2024-6387" in content
    assert "nginx 1.28.0" in content


def test_export_writes_json_when_no_md_extension(tmp_path):
    from pentest_swarm import cli
    s = cli.PentestShell()
    s.acked = True
    s.board = core.Blackboard(host="example.com", ports="443")
    s.board.add_finding({"cve": "CVE-2024-6387", "cvss": 8.1, "kev": False,
                          "public_exploit": True, "matched_service": ["22"]})

    out_file = tmp_path / "report.json"
    s._act_export(str(out_file))
    data = json.loads(out_file.read_text())
    assert data["host"] == "example.com"
    assert data["findings"][0]["cve"] == "CVE-2024-6387"


def test_export_requires_target_set():
    from pentest_swarm import cli
    s = cli.PentestShell()
    s.acked = True
    assert s._act_export("out.json").startswith("ERROR")


def test_validate_host_accepts_single_label_hostname():
    """Regression test: regex cu bat buoc phai co FQDN (co dau cham +
    label cuoi toan chu), tu choi hostname 1 nhan hop le nhu 'localhost'
    - rat pho bien trong pentest noi bo/lab."""
    assert core.validate_host("localhost") == "localhost"
    assert core.validate_host("printer") == "printer"
    assert core.validate_host("dc01") == "dc01"


def test_shell_target_accepts_url_with_port_and_fragment():
    from pentest_swarm import cli
    s = cli.PentestShell()
    s.acked = True
    s._act_set_target("http://localhost:3000/#/")
    assert s.board.host == "localhost"
    assert s.board.ports == "3000"


# =====================================================================
# Webscanner unit tests (no real network needed)
# =====================================================================
class TestWebscanner:
    def setup_method(self):
        from pentest_swarm import webscanner
        self.ws = webscanner

    def test_parse_version(self):
        assert self.ws._parse_version("3.6.0") == (3, 6, 0)
        assert self.ws._parse_version("1.11.1") == (1, 11, 1)
        assert self.ws._parse_version("garbage") == (0,)

    def test_is_vulnerable_below_only(self):
        vuln = {"below": "2.0.0"}
        assert self.ws._is_vulnerable("1.9.9", vuln) is True
        assert self.ws._is_vulnerable("2.0.0", vuln) is False

    def test_is_vulnerable_range(self):
        vuln = {"atOrAbove": "1.7.0", "below": "3.0.0"}
        assert self.ws._is_vulnerable("1.6.9", vuln) is False
        assert self.ws._is_vulnerable("2.0.0", vuln) is True
        assert self.ws._is_vulnerable("3.0.0", vuln) is False

    def test_filecontent_matching(self, monkeypatch):
        from pentest_swarm import webscanner
        placeholder = webscanner.RETIRE_VERSION_PLACEHOLDER  # §§version§§
        fake_db = {
            "testlib": {
                "vulnerabilities": [{"below": "2.0.0", "severity": "high",
                    "identifiers": {"summary": "RCE", "CVE": ["CVE-2024-9999"]},
                    "info": []}],
                "extractors": {
                    "filecontent": [f"/\\*!? TestLib v({placeholder})"]
                }
            }
        }
        monkeypatch.setattr(self.ws, "_get_retire_db", lambda: fake_db)
        patterns = self.ws._build_filecontent_patterns(fake_db)
        content = "/*! TestLib v1.5.3 | license MIT */"
        matches = self.ws._match_filecontent(content, patterns, fake_db)
        assert matches == [{"lib": "testlib", "version": "1.5.3"}]
        vulns = self.ws._check_vulns("testlib", "1.5.3", fake_db)
        assert len(vulns) == 1
        assert vulns[0]["cves"] == ["CVE-2024-9999"]
        # Version >= 2.0.0 khong bi anh huong
        assert self.ws._check_vulns("testlib", "2.0.0", fake_db) == []

    def test_collect_js_urls(self):
        html = '''<html>
        <script src="/assets/main.js"></script>
        <script src="https://cdn.example.com/jquery-1.11.0.min.js"></script>
        </html>'''
        urls = self.ws._collect_js_urls("http://localhost:3000", html)
        assert any("main.js" in u for u in urls)
        assert any("jquery" in u for u in urls)
        assert all(u.startswith("http") for u in urls)


    def test_endpoint_discovery_skips_spa_false_positives(self, monkeypatch):
        """SPA (Angular/React) tra ve index.html (200) cho moi route vi
        client-side routing - phai loc ra, khong duoc bao cao la endpoint
        that."""
        from pentest_swarm import webscanner

        # Gia lap trang chinh tra ve 50000 byte HTML
        fake_html = b"<html>" + b"x" * 49990 + b"</html>"

        def fake_get(url, **kwargs):
            class FakeResp:
                status_code = 200
                content = fake_html
                text = fake_html.decode()
                headers = {"content-type": "text/html; charset=utf-8"}
                def raise_for_status(self): pass
                def __enter__(self): return self
                def __exit__(self, *a): pass
            return FakeResp()

        monkeypatch.setattr(webscanner.requests, "get", fake_get)
        results = webscanner.discover_endpoints("http://localhost:3000")
        # Tat ca response cung kich thuoc voi trang chinh -> deu la FP, bo qua
        assert results == []


def test_webscan_auto_stages_js_findings_into_board(monkeypatch):
        """Regression test: webscan tool ket qua phai duoc auto-stage vao
        board.findings ngay lap tuc, khong doi agent hoan thanh."""
        from pentest_swarm import webscanner

        fake_scan_result = {
            "url": "http://localhost:3000",
            "headers_check": {"missing_security_headers": [], "leaking_info_headers": []},
            "endpoints": [],
            "js_findings": [{
                "file_url": "http://localhost:3000/vendor.js",
                "lib": "jquery",
                "version": "1.11.1",
                "detection": "filecontent",
                "vulns": [{
                    "severity": "high",
                    "summary": "XSS via jQuery",
                    "cves": ["CVE-2015-9251"],
                    "ghsa": "",
                    "cwe": [],
                    "info": [],
                }]
            }],
            "errors": [],
        }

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

        def fake_create(**kwargs):
            call_count["n"] += 1
            if call_count["n"] == 1:
                tc = FakeToolCall("call_1", "webscan",
                                   '{"url": "http://localhost:3000"}')
                return FakeResponse(FakeMessage(None, [tc]))
            return FakeResponse(FakeMessage("Recon done", None))

        fake_client = type("FakeClient", (), {
            "chat": type("Chat", (), {
                "completions": type("Comp", (), {"create": staticmethod(fake_create)})()})()})()

        monkeypatch.setattr(core, "get_client", lambda: fake_client)
        monkeypatch.setitem(
            core.AGENT_TOOLS["recon"], "webscan",
            lambda **kwargs: json.dumps(fake_scan_result),
        )

        board = core.Blackboard(host="localhost", ports="3000")
        core.ReconAgent(board).run()

        assert any(f.get("cve") == "CVE-2015-9251" for f in board.findings)


# =====================================================================
# PentestMasterAgent smoke tests
# =====================================================================
class TestPentestMasterAgent:
    def _make_agent(self, monkeypatch):
        from rich.console import Console
        from pentest_swarm import pentest_agent
        board = core.Blackboard(host="localhost", ports="3000")
        agent = pentest_agent.PentestMasterAgent(
            board=board, console=Console(quiet=True))
        return agent, board

    def test_record_finding_stages_to_board(self, monkeypatch):
        agent, board = self._make_agent(monkeypatch)
        result = json.loads(agent._tool_record_finding(
            title="Test XSS", severity="high", confidence="likely",
            affected="port 80", cve="CVE-2015-9251", cvss=7.5))
        assert result["status"] == "recorded"
        assert len(agent._full_findings) == 1
        assert any(f.get("cve") == "CVE-2015-9251" for f in board.findings)

    def test_exploit_approval_denied_without_callback(self, monkeypatch):
        agent, _ = self._make_agent(monkeypatch)
        result = json.loads(agent._tool_request_approval(
            cve="CVE-2024-6387",
            description="Detection-only SSH banner grab",
            risk_level="low"))
        assert result["approved"] is False

    def test_exploit_approval_with_callback(self, monkeypatch):
        from rich.console import Console
        from pentest_swarm import pentest_agent
        board = core.Blackboard(host="localhost", ports="22")
        agent = pentest_agent.PentestMasterAgent(
            board=board,
            console=Console(quiet=True),
            approve_cb=lambda cve, desc, risk: True,  # auto-approve
        )
        result = json.loads(agent._tool_request_approval(
            cve="CVE-2024-6387", description="Check banner", risk_level="low"))
        assert result["approved"] is True

    def test_finalize_report_generates_markdown(self, monkeypatch):
        agent, _ = self._make_agent(monkeypatch)
        agent._tool_record_finding("Missing CSP", "medium", "confirmed",
                                    "HTTP headers", cvss=5.5)
        result = json.loads(agent._tool_finalize_report(
            executive_summary="One medium issue found.",
            conclusion="Remediate the missing CSP header."))
        assert result["status"] == "report_finalized"
        assert result["total_findings"] == 1
        assert "Missing CSP" in agent._report
        assert "## Executive Summary" in agent._report

    def test_auto_stage_nmap_results(self, monkeypatch):
        agent, board = self._make_agent(monkeypatch)
        nmap_result = json.dumps({"22": {"banner": "OpenSSH 9.6p1", "cpe": []}})
        agent._auto_stage("nmap_scan", nmap_result)
        assert "22" in board.services

    def test_auto_stage_cpe_lookup_high_cvss(self, monkeypatch):
        agent, board = self._make_agent(monkeypatch)
        cpe_result = json.dumps([{
            "cve": "CVE-2024-6387", "cvss": 8.1,
            "description": "regreSSHion", "public_exploit": True, "references": []}])
        agent._auto_stage("cpe_lookup", cpe_result)
        assert any(f.get("cve") == "CVE-2024-6387" for f in board.findings)
