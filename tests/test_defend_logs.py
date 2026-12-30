"""Tests for web/SSH log analysis."""

from __future__ import annotations

from modules.defend.logs import analyze_lines, parse_log_line


def web(ip: str, timestamp: str, method: str, path: str, status: int) -> str:
    return f'{ip} - - [{timestamp}] "{method} {path} HTTP/1.1" {status} 123 "-" "test"'


def ssh(timestamp: str, message: str) -> str:
    return f"Jan 02 {timestamp} host sshd[1]: {message}"


def analyze(lines: list[str], **overrides):
    settings = {
        "window_minutes": 15,
        "failure_threshold": 20,
        "request_threshold": 10000,
        "path_threshold": 10000,
    }
    settings.update(overrides)
    return analyze_lines(lines, **settings)


def brute_force_lines(ip: str = "10.0.0.1", count: int = 25) -> list[str]:
    lines = [
        web(ip, f"01/Jan/2026:00:00:{index:02d} +0000", "POST", "/login", 401)
        for index in range(count)
    ]
    lines.append(web(ip, "01/Jan/2026:00:00:30 +0000", "POST", "/login", 302))
    return lines


def test_parse_log_line_handles_web_and_ssh() -> None:
    web_entry = parse_log_line(web("10.0.0.1", "01/Jan/2026:00:00:01 +0000", "POST", "/login", 401))
    assert web_entry is not None
    assert web_entry.ip == "10.0.0.1"
    assert web_entry.event == "failure"

    ssh_entry = parse_log_line(
        ssh("03:00:00", "Failed password for root from 10.0.0.2 port 22 ssh2")
    )
    assert ssh_entry is not None
    assert ssh_entry.ip == "10.0.0.2"
    assert ssh_entry.event == "failure"
    assert ssh_entry.user == "root"

    accepted = parse_log_line(
        ssh("03:01:00", "Accepted publickey for alice from 10.0.0.2 port 22 ssh2")
    )
    assert accepted is not None
    assert accepted.event == "success"
    assert accepted.user == "alice"


def test_web_brute_force_with_success_is_compromise() -> None:
    outcome = analyze(brute_force_lines())

    compromises = [f for f in outcome.findings if f.kind == "possible_compromise"]
    assert len(compromises) == 1
    assert compromises[0].severity.value == "critical"
    assert compromises[0].evidence["ip"] == "10.0.0.1"
    assert compromises[0].evidence["failures"] == 25


def test_web_failures_without_success_are_brute_force() -> None:
    lines = [
        web("10.0.0.1", f"01/Jan/2026:00:00:{index:02d} +0000", "POST", "/login", 401)
        for index in range(25)
    ]

    outcome = analyze(lines)

    brute = [f for f in outcome.findings if f.kind == "brute_force"]
    assert len(brute) == 1
    assert brute[0].severity.value == "high"
    assert brute[0].evidence["failures"] == 25


def test_path_traversal_is_detected() -> None:
    lines = [
        web("10.0.0.2", "01/Jan/2026:00:01:00 +0000", "GET", "/../../etc/passwd", 403),
        web("10.0.0.2", "01/Jan/2026:00:01:01 +0000", "GET", "/%2e%2e/%2e%2e/etc/passwd", 403),
    ]

    outcome = analyze(lines)

    traversal = [f for f in outcome.findings if f.kind == "path_traversal"]
    assert len(traversal) == 1
    assert traversal[0].evidence["count"] == 2
    assert all("/" in path for path in traversal[0].evidence["paths"])


def test_request_spike_is_detected() -> None:
    lines = [
        web("10.0.0.3", "01/Jan/2026:00:02:00 +0000", "GET", f"/item/{index}", 200)
        for index in range(150)
    ]

    outcome = analyze(lines, request_threshold=100, path_threshold=100)

    spikes = [f for f in outcome.findings if f.kind == "request_spike"]
    assert len(spikes) == 1
    assert spikes[0].severity.value == "high"
    assert spikes[0].evidence["requests"] == 150
    assert spikes[0].evidence["distinct_paths"] == 150


def test_ssh_compromise_is_detected() -> None:
    lines = [
        ssh("03:00:00", "Failed password for root from 10.0.0.4 port 2222 ssh2"),
        ssh("03:00:01", "Failed password for root from 10.0.0.4 port 2222 ssh2"),
        ssh("03:01:00", "Accepted publickey for alice from 10.0.0.4 port 2222 ssh2"),
    ]
    # Below threshold by design: add enough failures to trigger the rule.
    lines = (
        lines[:2]
        + [
            ssh(f"03:00:{index:02d}", "Failed password for root from 10.0.0.4 port 2222 ssh2")
            for index in range(2, 25)
        ]
        + lines[2:]
    )

    outcome = analyze(lines)

    compromises = [f for f in outcome.findings if f.kind == "possible_compromise"]
    assert len(compromises) == 1
    assert compromises[0].evidence["ip"] == "10.0.0.4"


def test_malformed_timestamp_is_unparsed_not_fatal() -> None:
    lines = [
        web("9.9.9.9", "99/Jan/2026:00:00:00 +0000", "GET", "/", 200),
        web("10.0.0.5", "01/Jan/2026:00:00:01 +0000", "GET", "/", 200),
    ]

    outcome = analyze(lines)

    assert outcome.metadata["lines_total"] == 2
    assert outcome.metadata["lines_parsed"] == 1
    assert outcome.metadata["lines_unparsed"] == 1
    assert outcome.errors == []


def test_empty_and_unparsable_logs_produce_errors() -> None:
    empty = analyze([])
    assert [error.kind for error in empty.errors] == ["empty_log"]

    garbage = analyze(["this is not a log line"])
    assert [error.kind for error in garbage.errors] == ["no_parseable_lines"]
    assert garbage.metadata["lines_parsed"] == 0


def test_mixed_web_and_ssh_compromises_are_reported() -> None:
    lines = brute_force_lines("10.0.0.1")
    lines.extend(
        [
            ssh("03:00:00", "Failed password for root from 10.0.0.4 port 2222 ssh2"),
            ssh("03:00:01", "Failed password for root from 10.0.0.4 port 2222 ssh2"),
            ssh("03:01:00", "Accepted publickey for alice from 10.0.0.4 port 2222 ssh2"),
        ]
    )
    # Fill the SSH IP up to the threshold inside the same window.
    lines.extend(
        ssh(f"03:00:{index:02d}", "Failed password for root from 10.0.0.4 port 2222 ssh2")
        for index in range(2, 25)
    )

    outcome = analyze(lines)

    ips = {
        finding.evidence["ip"]
        for finding in outcome.findings
        if finding.kind == "possible_compromise"
    }
    assert ips == {"10.0.0.1", "10.0.0.4"}
