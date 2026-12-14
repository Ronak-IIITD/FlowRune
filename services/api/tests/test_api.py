import asyncio
import json
import subprocess
import sys
from pathlib import Path

import flowrune_api.app as api
import pytest
from fastapi import Request, Response
from fastapi.testclient import TestClient
from flowrune.models import ScanResult
from flowrune.sarif import sarif_log
from flowrune_api.app import MAX_BODY, MAX_SOURCE, app
from flowrune_api.limits import MAX_RESULT
from starlette.types import Message

from scripts.datasets.detection_reliability import BROKEN, CASES, Case, differences

client = TestClient(app)
ENDPOINT = "/api/v1/scans/snippet"
FIXTURES = Path(__file__).resolve().parents[3] / "fixtures"


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_cli_and_api_agree(tmp_path: Path, case: Case) -> None:
    source = FIXTURES / case.name
    code = source.read_text()
    count = int(case.lines is not None)
    language = case.language
    path = tmp_path / f"snippet{source.suffix}"
    path.write_text(code)
    cli = subprocess.run(["flowrune", "scan", str(path), "--format", "json"], capture_output=True)
    assert cli.returncode == count
    response = client.post(ENDPOINT, json={"language": language, "code": code})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    result = ScanResult.model_validate(response.json())
    assert result.scanner.name == "FlowRune"
    assert result.summary.findings == count
    cli_result = ScanResult.model_validate_json(cli.stdout)
    assert result.findings == cli_result.findings
    assert result.coverage == cli_result.coverage
    assert result.diagnostics == cli_result.diagnostics
    assert result.summary == cli_result.summary
    assert result.summary.files_analyzed == 1 and result.summary.errors == 0
    assert differences(case, result) == []
    if case.warning:
        export = subprocess.run(
            ["flowrune", "scan", str(path), "--format", "sarif"], capture_output=True, check=True
        )
        run = json.loads(export.stdout)["runs"][0]
        assert run["results"] == []
        (notification,) = run["invocations"][0]["toolExecutionNotifications"]
        assert notification["level"] == "warning"
        assert notification["message"]["text"].startswith(case.warning[0] + ":")
        assert (
            notification["locations"][0]["physicalLocation"]["region"]["startLine"]
            == case.warning[1]
        )
    if source.parent.name == "flask-paths":
        assert result.coverage.supported_checks == ["CWE-22", "CWE-89"]
        assert "CWE-22" not in result.coverage.unsupported_checks
        for finding in result.findings:
            assert finding.rule_id == "python.filesystem.untrusted-read-path"
            assert finding.cwe == ["CWE-22"]
            assert finding.evidence.flow[-1].symbol == "builtins.open"


def test_file_read_sarif_matches_api_result(tmp_path: Path) -> None:
    code = (FIXTURES / "flask-paths/untrusted_read.py").read_text()
    source = tmp_path / "snippet.py"
    source.write_text(code)
    response = client.post(ENDPOINT, json={"language": "python", "code": code})
    assert response.status_code == 200
    result = ScanResult.model_validate(response.json())
    cli = subprocess.run(
        ["flowrune", "scan", str(source), "--format", "sarif"], capture_output=True, text=True
    )
    assert cli.returncode == 1
    assert json.loads(cli.stdout) == sarif_log(result, 1)
    assert result.summary.findings == 1 and not result.diagnostics


@pytest.mark.parametrize(("language", "code"), BROKEN.items())
def test_parse_failure_with_location(language: str, code: str) -> None:
    response = client.post(ENDPOINT, json={"language": language, "code": code})
    assert response.status_code == 200
    result = response.json()
    assert result["summary"]["errors"] and result["diagnostics"][0]["location"]
    assert result["summary"]["files_analyzed"] == 0
    assert result["findings"] == []


@pytest.mark.parametrize("language", ["python", "javascript"])
def test_source_is_analyzed_without_running_it(tmp_path: Path, language: str) -> None:
    marker = tmp_path / "executed"
    if language == "python":
        code = f"from pathlib import Path\nPath({str(marker)!r}).touch()\n"
    else:
        code = (
            'import { writeFileSync } from "node:fs";\n'
            f'writeFileSync({json.dumps(str(marker))}, "");\n'
        )
    response = client.post(ENDPOINT, json={"language": language, "code": code})
    assert response.status_code == 200
    result = ScanResult.model_validate(response.json())
    assert result.summary.files_analyzed == 1
    assert result.coverage.languages_detected == [language]
    assert not marker.exists()


@pytest.mark.parametrize(
    ("data", "status", "error"),
    [
        ({"language": "java", "code": "🍵" * (MAX_SOURCE // 4 + 1)}, 413, "INPUT_TOO_LARGE"),
        ({"language": "python", "code": "🍵" * (MAX_SOURCE // 4 + 1)}, 413, "INPUT_TOO_LARGE"),
        ({"language": "go", "code": "private"}, 422, "UNSUPPORTED_LANGUAGE"),
        ({"language": "java", "code": "private", "filename": "x"}, 422, "INVALID_INPUT"),
        ({"language": "java", "code": 42}, 422, "INVALID_INPUT"),
        ({"language": "java", "code": "   "}, 422, "INVALID_INPUT"),
        ({"language": "java", "code": "private\0"}, 422, "INVALID_INPUT"),
    ],
)
def test_validation_errors(data: dict, status: int, error: str) -> None:
    response = client.post(ENDPOINT, json=data)
    assert response.status_code == status
    assert response.headers["cache-control"] == "no-store"
    detail = response.json()["error"]
    assert detail["code"] == error and detail["request_id"]
    assert "private" not in response.text


def test_body_limit_and_media_type() -> None:
    headers = {"content-type": "application/json"}
    body = iter([b" " * MAX_BODY, b" "])
    assert client.post(ENDPOINT, headers=headers, content=body).status_code == 413
    assert client.post(ENDPOINT, content="private").status_code == 415
    assert client.post(ENDPOINT, headers=headers, content="invalid").status_code == 422


def test_capacity_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("flowrune_api.app.slots", asyncio.Semaphore(0))
    response = client.post(ENDPOINT, json={"language": "java", "code": "class X{}"})
    assert response.status_code == 429


def test_documented_routes_and_capabilities() -> None:
    assert client.get("/openapi.json").json()["info"]["title"] == "FlowRune"
    assert client.get("/api/v1/health").json()["status"] == "ok"
    assert client.get("/api/v1/version").json()["schema_version"] == "1.0.0"
    assert client.get("/api/v1/models").json()["models"] == []
    rules = client.get("/api/v1/capabilities").json()["rules"]
    languages = ["java", "javascript", "python", "typescript"]
    assert {rule["language"] for rule in rules} == set(languages)
    for language in languages:
        expected = [rule for rule in rules if rule["language"] == language]
        cli = subprocess.check_output(["flowrune", "rules", "list", "--language", language])
        assert json.loads(cli) == (expected[0] if len(expected) == 1 else expected)
    assert {rule["cwe"] for rule in rules if rule["language"] == "python"} == {
        "CWE-22",
        "CWE-89",
    }
    spec = client.get("/openapi.json").json()["paths"][ENDPOINT]["post"]
    schema = spec["requestBody"]["content"]["application/json"]["schema"]
    assert schema["properties"]["language"]["enum"] == languages
    assert "413" in spec["responses"]


def test_worker_does_not_inherit_server_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    create_process = asyncio.create_subprocess_exec
    monkeypatch.setenv("FLOWRUNE_WORKSPACE_KEY", "private-server-setting")
    monkeypatch.setenv("UNRELATED_SERVER_VARIABLE", "private-server-setting")
    observed = []

    async def spawn(*args, **kwargs):
        observed.append((kwargs.get("env"), kwargs.get("cwd"), "-B" in args))
        return await create_process(*args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    response = client.post(ENDPOINT, json={"language": "python", "code": "value = 1"})
    assert response.status_code == 200
    assert observed == [({}, "/", True)]
    assert "private-server-setting" not in response.text


def test_failed_worker_returns_transient_error_and_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def unavailable(*args, **kwargs):
        raise OSError("private path")

    payload = {"language": "java", "code": "class A {}"}
    with monkeypatch.context() as patch:
        patch.setattr(asyncio, "create_subprocess_exec", unavailable)
        response = client.post(ENDPOINT, json=payload)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "SCAN_FAILED"
    assert "private path" not in response.text
    assert client.post(ENDPOINT, json=payload).status_code == 200


@pytest.mark.parametrize("body_complete", [False, True])
def test_disconnect_releases_slot_and_reaps_started_worker(
    monkeypatch: pytest.MonkeyPatch, body_complete: bool
) -> None:
    create_process = asyncio.create_subprocess_exec
    payload = json.dumps({"language": "java", "code": "class A {}"}).encode()

    async def exercise() -> None:
        started = asyncio.Event()
        process = None
        slots = asyncio.Semaphore(1)
        monkeypatch.setattr(api, "slots", slots)

        async def spawn(*args, **kwargs):
            nonlocal process
            process = await create_process(
                sys.executable, "-c", "import time; time.sleep(30)", **kwargs
            )
            started.set()
            return process

        async def receive() -> Message:
            if body_complete:
                await started.wait()
            return {"type": "http.disconnect"}

        messages = [{"type": "http.request", "body": payload, "more_body": not body_complete}]

        async def receive_request() -> Message:
            return messages.pop() if messages else await receive()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
        request = Request(
            {"type": "http", "headers": [(b"content-type", b"application/json")]},
            receive_request,
        )
        async with asyncio.timeout(4):
            result = await api.scan(request, Response())
        assert isinstance(result, Response) and result.status_code == 400
        assert not slots.locked()
        if body_complete:
            assert process is not None and process.returncode is not None
        else:
            assert process is None

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("program", "status", "error"),
    [
        (f"import sys; sys.stdout.buffer.write(b'x' * {MAX_RESULT + 1})", 503, "SCAN_FAILED"),
        ("import time; time.sleep(30)", 504, "SCAN_TIMEOUT"),
    ],
)
def test_worker_bounds_return_structured_errors_and_reap_child(
    monkeypatch: pytest.MonkeyPatch, program: str, status: int, error: str
) -> None:
    create_process = asyncio.create_subprocess_exec
    children: list[asyncio.subprocess.Process] = []

    async def spawn(*args, **kwargs):
        child = await create_process(sys.executable, "-c", program, **kwargs)
        children.append(child)
        return child

    if status == 504:
        monkeypatch.setattr(api, "WORKER_TIMEOUT", 0.1)
    with monkeypatch.context() as patch:
        patch.setattr(asyncio, "create_subprocess_exec", spawn)
        payload = {"language": "java", "code": "class A {}"}
        response = client.post(ENDPOINT, json=payload)
    assert response.status_code == status
    assert response.json()["error"]["code"] == error
    assert len(children) == 1 and children[0].returncode is not None
    monkeypatch.setattr(api, "WORKER_TIMEOUT", 5)
    assert client.post(ENDPOINT, json=payload).status_code == 200
