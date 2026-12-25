"""release-client.yml tries macOS again when GitHub has no machine, and only then."""

import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")
WORKFLOW = Path(__file__).resolve().parent.parent / ".github/workflows/release-client.yml"
JOBS = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
ATTEMPTS = [name for name in JOBS if name.startswith("macos-")]


def runs(job: dict, started: set) -> bool:
    """Whether the job starts when `prepare` worked and nobody cancelled the run, given
    the attempts that got a machine. Anything but the clauses known here is an error."""
    condition = job.get("if")
    if condition is None:
        return True
    clauses = condition.removeprefix("${{").removesuffix("}}").strip().split(" && ")
    assert clauses[:2] == ["!cancelled()", "needs.prepare.result == 'success'"]
    earlier = [re.fullmatch(r"needs\.([\w-]+)\.outputs\.started != 'true'", clause)[1] for clause in clauses[2:]]
    assert {"prepare", *earlier} == set(job["needs"])   # GitHub reads a job not in `needs` as empty
    return not started & set(earlier)


@pytest.mark.parametrize("machine_at", [1, 2, 3, 4, None])
def test_it_tries_until_a_machine_is_found(machine_at):
    tried, started = [], set()
    for number, name in enumerate(ATTEMPTS, 1):
        if runs(JOBS[name], started):
            tried.append(number)
            if number == machine_at:                    # whether that build then works or not
                started.add(name)
    assert tried == list(range(1, (machine_at or 4) + 1))


def test_every_attempt_is_the_same_build_and_the_approval_waits_for_all():
    assert len(ATTEMPTS) == 4
    first = JOBS[ATTEMPTS[0]]
    for name in ATTEMPTS:
        for key in ("runs-on", "continue-on-error", "outputs", "steps"):
            assert JOBS[name][key] == first[key]
    assert first["steps"][0]["id"] == "runner"          # before anything that can fail
    assert set(ATTEMPTS) <= set(JOBS["publish"]["needs"])
    assert "!cancelled()" in JOBS["publish"]["if"] and JOBS["publish"]["environment"] == "release"
