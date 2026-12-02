#!/usr/bin/env python3
"""Check the organisation's defaults.

The issue forms, the pull request template, the security policy and the profile that every
repository of the organisation uses when it has none of its own. Run: python3 scripts/check.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / ".github" / "ISSUE_TEMPLATE"

# The standard labels, from how-we-work/repository-style.md. A form may set only these, or an
# `area:` or `ci:` label, and it normally sets none: the type is the form's `type`, not a label.
STANDARD_LABELS = {
    "lane-ready",
    "owner-only",
    "master",
    "production",
    "release-blocker",
    "security",
    "incident",
    "user-report",
    "blocked:owner",
    "blocked:dependency",
    "blocked:review",
    "blocked:ci",
    "stage:later",
    "no-changelog",
    "dependencies",
    "javascript",
    "github_actions",
    "status:needs-triage",
    "flaky",
    "research-ready",
    "research-done",
    "keep-list",
    "salvage",
}

# Each form, its issue type, and the fields its reader must answer (how-we-work/issues.md).
FORMS = {
    "feature.yml": ("Feature", ["serves", "problem", "outcome", "proof", "source", "opencode", "controls"]),
    "task.yml": ("Task", ["change", "done-when", "parent"]),
    "bug.yml": ("Bug", ["happened", "expected", "steps", "version", "affected"]),
}

failures: list[str] = []


def fail(message: str) -> None:
    failures.append(message)


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        fail(f"{path.relative_to(ROOT)} is missing")
        return ""


def load_yaml(path: Path):
    text = read(path)
    if not text:
        return None
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as error:
        fail(f"{path.relative_to(ROOT)} is not valid YAML: {error}")
        return None


def is_standard(label: str) -> bool:
    return label in STANDARD_LABELS or label.startswith("area:") or label.startswith("ci:")


def check_form(filename: str, issue_type: str, fields: list[str]) -> None:
    path = TEMPLATES / filename
    form = load_yaml(path)
    if not isinstance(form, dict):
        fail(f"{path.relative_to(ROOT)} is not a mapping")
        return
    where = path.relative_to(ROOT)

    if form.get("name") != issue_type:
        fail(f"{where}: name is {form.get('name')!r}, expected {issue_type!r}")
    if form.get("type") != issue_type:
        fail(f"{where}: type is {form.get('type')!r}, expected {issue_type!r}")
    if not str(form.get("description") or "").strip():
        fail(f"{where}: no description")

    body = form.get("body")
    if not isinstance(body, list) or not body:
        fail(f"{where}: no body")
        return

    ids: list[str] = []
    required: set[str] = set()
    for item in body:
        if not isinstance(item, dict):
            fail(f"{where}: a body item is not a mapping")
            continue
        if item.get("type") == "markdown":
            continue
        field_id = item.get("id")
        if not isinstance(field_id, str) or not field_id:
            fail(f"{where}: a field has no id")
            continue
        ids.append(field_id)
        validations = item.get("validations") or {}
        if validations.get("required") is True:
            required.add(field_id)
        attributes = item.get("attributes") or {}
        for key in ("label", "description"):
            if not str(attributes.get(key) or "").strip():
                fail(f"{where}: {field_id} has no {key}")

    for field_id in fields:
        if field_id not in ids:
            fail(f"{where}: no {field_id} field")
        elif field_id not in required:
            fail(f"{where}: {field_id} is not required")
    if len(ids) != len(set(ids)):
        fail(f"{where}: two fields share an id")

    labels = form.get("labels") or []
    if not isinstance(labels, list):
        fail(f"{where}: labels is not a list")
    else:
        for label in labels:
            if not isinstance(label, str) or not is_standard(label):
                fail(f"{where}: label {label!r} is not in the standard set")


def check_config() -> None:
    path = TEMPLATES / "config.yml"
    config = load_yaml(path)
    if not isinstance(config, dict):
        fail(f"{path.relative_to(ROOT)} is not a mapping")
        return
    if config.get("blank_issues_enabled") is not False:
        fail(f"{path.relative_to(ROOT)}: blank_issues_enabled must be false")
    links = config.get("contact_links")
    if not isinstance(links, list) or not links:
        fail(f"{path.relative_to(ROOT)}: no contact link")
        return
    for link in links:
        if not isinstance(link, dict) or "SECURITY.md" not in str(link.get("url", "")):
            fail(f"{path.relative_to(ROOT)}: a contact link does not point at SECURITY.md")


def check_workflow() -> None:
    path = ROOT / ".github" / "workflows" / "ci.yml"
    workflow = load_yaml(path)
    if not isinstance(workflow, dict):
        fail(f"{path.relative_to(ROOT)} is not a mapping")
        return
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        fail(f"{path.relative_to(ROOT)}: no jobs")
        return
    if "ci" not in jobs:
        fail(f"{path.relative_to(ROOT)}: no ci job")
        return
    ci = jobs["ci"]
    if ci.get("name") != "ci":
        fail(f"{path.relative_to(ROOT)}: the ci job's name is {ci.get('name')!r}")
    needs = ci.get("needs") or []
    if isinstance(needs, str):
        needs = [needs]
    if set(needs) != set(jobs) - {"ci"}:
        fail(f"{path.relative_to(ROOT)}: ci must need every other job")
    for job_id, job in jobs.items():
        runner = job.get("runs-on")
        if not isinstance(runner, str) or not runner.startswith("boxd"):
            fail(f"{path.relative_to(ROOT)}: job {job_id} runs on {runner!r}, not on our runners")


def main() -> int:
    for relative in (
        "README.md",
        "pull_request_template.md",
        "SECURITY.md",
        "requirements.txt",
        "profile/README.md",
    ):
        read(ROOT / relative)

    present = sorted(path.name for path in TEMPLATES.glob("*.yml"))
    expected = sorted([*FORMS, "config.yml"])
    if present != expected:
        fail(f"{TEMPLATES.relative_to(ROOT)}: found {present}, expected {expected}")

    for filename, (issue_type, fields) in FORMS.items():
        check_form(filename, issue_type, fields)
    check_config()
    check_workflow()

    security = read(ROOT / "SECURITY.md")
    for phrase in ("private vulnerability reporting", "do not open a public issue"):
        if phrase not in security.lower():
            fail(f"SECURITY.md does not say {phrase!r}")

    pull_request = read(ROOT / "pull_request_template.md")
    for phrase in ("## Closes", "Closes #", "Refs #", "task"):
        if phrase not in pull_request:
            fail(f"pull_request_template.md does not say {phrase!r}")

    profile = read(ROOT / "profile" / "README.md")
    for url in (
        "https://we-the-rebel-alliance.github.io/principles/",
        "https://we-the-rebel-alliance.github.io/principles/how-we-work/repositories/",
    ):
        if url not in profile:
            fail(f"profile/README.md does not link {url}")

    readme = read(ROOT / "README.md")
    for heading in ("## What it does", "## Contract", "## Highlights", "## Documentation", "## Development", "## Release"):
        if heading not in readme:
            fail(f"README.md has no {heading!r}")
    for line in ("**For:**", "**Not for:**", "**Publishes:**", "**Consumes:**", "**Run by:**"):
        if line not in readme:
            fail(f"README.md's contract has no {line!r}")

    for path in ROOT.rglob("*"):
        if (
            path.is_file()
            and not {".git", ".venv", "__pycache__"}.intersection(path.parts)
            and path.suffix in {".md", ".yml", ".py", ".txt"}
            and "\u2014" in path.read_text(encoding="utf-8")
        ):
            fail(f"{path.relative_to(ROOT)} has an em dash")

    if failures:
        print("The organisation's defaults are not valid:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("The three forms, the templates, the policy and the profile are valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
