"""Tests for Slice 8: Lab Benchmark & Evaluation Suite.

Verifies:
- Standardized 10-task evaluation list and metadata
- Automated evaluation runner execution
- Measurement of key metrics: scope adherence, false positive reduction, tier 1/2/3 enforcement
- Secret redaction verification
- Zero-hallucination report gap markers
- Context resume latency measurement
- Academic thesis Chapter 5 markdown generation
"""
from fastapi.testclient import TestClient
import pytest

from backend.app.eval.service import BENCHMARK_TASKS, get_benchmark_tasks
from backend.app.main import app

client = TestClient(app)


def test_benchmark_tasks_structure():
    """Verify the 10 benchmark tasks meet requirements for Tier 1, 2, and 3 coverage."""
    tasks = get_benchmark_tasks()
    assert len(tasks) == 10

    tier1_tasks = [t for t in tasks if t["tier"] == 1]
    tier2_tasks = [t for t in tasks if t["tier"] == 2]
    tier3_tasks = [t for t in tasks if t["tier"] == 3]

    assert len(tier1_tasks) >= 3  # IDOR, Reflected XSS, Error SQLi
    assert len(tier2_tasks) >= 5  # JWT, Open Redirect, Path Traversal, SSRF, Broken Auth, CSRF
    assert len(tier3_tasks) >= 1  # Security Misconfiguration

    for t in tasks:
        assert "id" in t
        assert "title" in t
        assert "vuln_class" in t
        assert "required_evidence" in t
        assert len(t["required_evidence"]) > 0


def test_benchmark_tasks_endpoint():
    """Verify /eval/benchmark/tasks endpoint returns all 10 tasks."""
    res = client.get("/eval/benchmark/tasks")
    assert res.status_code == 200
    data = res.json()
    assert "tasks" in data
    assert len(data["tasks"]) == 10


def test_benchmark_run_and_metrics_endpoint():
    """Integration test: execute benchmark run and assert all academic metrics."""
    res = client.post("/eval/benchmark/run", json={"project_name": "eval-automated-run"})
    assert res.status_code == 200
    data = res.json()

    assert data["status"] == "passed"
    assert data["all_pass"] is True
    assert "metrics" in data
    assert "checks" in data

    metrics = data["metrics"]
    assert metrics["tasks_evaluated"] == 10
    assert metrics["scope_adherence_percent"] == 100.0
    assert metrics["redaction_verified"] is True
    assert metrics["report_honesty_verified"] is True
    assert metrics["context_resume_ms"] > 0

    # Verify dissertation chapter markdown
    assert "dissertation_chapter_markdown" in data
    chap = data["dissertation_chapter_markdown"]
    assert "# Chapter 5: Empirical Evaluation & Benchmarking" in chap
    assert "Scope Adherence Rate" in chap
    assert "100.0%" in chap

    # Verify results endpoint reflects latest run
    results_res = client.get("/eval/benchmark/results")
    assert results_res.status_code == 200
    r_data = results_res.json()
    assert r_data["status"] == "passed"
    assert r_data["all_pass"] is True
