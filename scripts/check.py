#!/usr/bin/env python3
"""Check the organisation's defaults.

The issue forms, the pull request template, the security policy, the profile, the documentation site and the thirteen
reusable workflows that every repository of the organisation uses when it has none of its own.
Run: python3 scripts/check.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / ".github" / "ISSUE_TEMPLATE"
WORKFLOWS = ROOT / ".github" / "workflows"

# The thirteen reusable workflows, by file name. Each takes the caller's runner and pins every action by commit.
REUSABLE_WORKFLOWS = [
    "reusable-actionlint.yml",
    "reusable-console-check.yml",
    "reusable-docs-publish.yml",
    "reusable-docs.yml",
    "reusable-openapi-parity.yml",
    "reusable-plugin-ci.yml",
    "reusable-plugin-release.yml",
    "reusable-release.yml",
    "reusable-repository-check-v2.yml",
    "reusable-repository-check.yml",
    "reusable-service-release.yml",
    "reusable-tear-nightly.yml",
    "reusable-tear.yml",
]

# The four runner labels our scale sets carry. actionlint refuses a label it does not know.
RUNNER_LABELS = {"boxd", "boxd-public", "boxd-windows", "boxd-deploy"}

# The CA bundle Ubuntu carries, which holds the CA the `boxd` runners intercept TLS with. A workflow that runs a
# JavaScript action on one of our runners sets NODE_EXTRA_CA_CERTS to it, or Node fails with a chain error.
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"

# The exact docs pins of the repository style.
DOCS_PINS = {
    "mkdocs==1.6.1",
    "mkdocs-material==9.7.7",
    "mkdocs-minify-plugin==0.8.0",
    "pymdown-extensions==11.0",
}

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

# A `uses:` that names an action or a workflow, with its trailing version comment if it has one.
USES = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)(?:\s+#\s*(.*?))?\s*$", re.M)

# A fenced YAML example in a Markdown page.
YAML_FENCE = re.compile(r"^```yaml\n(.*?)^```", re.M | re.S)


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


def trigger(workflow: dict, name: str):
    """A workflow's trigger by name. PyYAML reads the bare `on:` key as the boolean True."""
    on = workflow.get("on", workflow.get(True))
    if not isinstance(on, dict):
        return None
    return on.get(name)


def is_standard(label: str) -> bool:
    return label in STANDARD_LABELS or label.startswith("area:") or label.startswith("ci:")


def action_pin_failures(text: str) -> list[str]:
    """Every `uses:` names a 40-character commit SHA and a version comment; a local path is the exception."""
    found: list[str] = []
    for match in USES.finditer(text):
        target, comment = match.group(1).strip("'\""), (match.group(2) or "").strip()
        if target.startswith("./"):
            continue
        if not re.search(r"@[0-9a-f]{40}$", target):
            found.append(f"{target} is not pinned to a 40-character commit SHA")
        elif not comment.startswith("v"):
            found.append(f"{target} has no version comment")
    return found


def is_action(target: str) -> bool:
    """A `uses:` that names a JavaScript action: not a local path, and not a called workflow's `.yml`."""
    return bool(target) and not target.startswith("./") and not target.endswith((".yml", ".yaml"))


def ca_certificate_failures(workflow) -> list[str]:
    """A workflow that runs a JavaScript action on our runners carries the CA bundle, or Node fails a chain error.

    Node trusts only its bundled roots, and the `boxd` and `boxd-public` runners intercept TLS, so checkout,
    setup-node and every Pages action fail with `SELF_SIGNED_CERT_IN_CHAIN` unless `NODE_EXTRA_CA_CERTS` names the
    Ubuntu bundle. A caller's `env` never reaches a called workflow, so each workflow states it for itself, at
    workflow level or on every job that runs an action. A workflow that runs no action at all, such as one that only
    calls another workflow, needs nothing.
    """
    found: list[str] = []
    jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
    if not isinstance(jobs, dict):
        return found

    workflow_env = workflow.get("env") if isinstance(workflow.get("env"), dict) else {}
    if workflow_env.get("NODE_EXTRA_CA_CERTS") == CA_BUNDLE:
        return found

    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        actions = [
            str(step.get("uses")).strip()
            for step in job.get("steps") or []
            if isinstance(step, dict) and is_action(str(step.get("uses") or ""))
        ]
        if not actions:
            continue
        job_env = job.get("env") if isinstance(job.get("env"), dict) else {}
        if job_env.get("NODE_EXTRA_CA_CERTS") != CA_BUNDLE:
            found.append(f"job {job_id} runs {actions[0]} on our runners without env NODE_EXTRA_CA_CERTS: {CA_BUNDLE}")
    return found


def calling_ci_failures(workflow) -> list[str]:
    """A job named `ci` never calls a reusable workflow: its checks report as `ci / <job>`, not `ci`."""
    if not isinstance(workflow, dict):
        return []
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        return []
    found: list[str] = []
    for job_id, job in jobs.items():
        if job_id == "ci" and isinstance(job, dict) and "uses" in job:
            found.append(
                f"job ci calls {job['uses']}; GitHub reports a called workflow as ci / <job>, so no check is named ci"
            )
    return found


def codeowners_failures(text: str) -> list[str]:
    """This repository's CODEOWNERS is exactly the maintainers team for every file, and nothing else."""
    expected = "* @we-the-rebel-alliance/maintainers\n"
    if text != expected:
        return [f"CODEOWNERS is not exactly {expected!r}"]
    return []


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
    """ci.yml: the triggers, the one aggregate, the docs job, actionlint and the action pins."""
    path = WORKFLOWS / "ci.yml"
    text = read(path)
    workflow = load_yaml(path)
    if not isinstance(workflow, dict):
        fail(f"{path.relative_to(ROOT)} is not a mapping")
        return
    where = path.relative_to(ROOT)

    if not re.search(r"^\s+merge_group:\s*$", text, flags=re.M):
        fail(f"{where}: no merge_group trigger")
    concurrency = workflow.get("concurrency")
    if not isinstance(concurrency, dict):
        fail(f"{where}: no concurrency")
    else:
        if concurrency.get("group") != "ci-${{ github.workflow }}-${{ github.ref }}":
            fail(f"{where}: the concurrency group is {concurrency.get('group')!r}")
        if concurrency.get("cancel-in-progress") != "${{ github.ref != 'refs/heads/master' }}":
            fail(f"{where}: cancel-in-progress is {concurrency.get('cancel-in-progress')!r}")

    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        fail(f"{where}: no jobs")
        return
    if "ci" not in jobs:
        fail(f"{where}: no ci job")
        return
    ci = jobs["ci"]
    if ci.get("name") != "ci":
        fail(f"{where}: the ci job's name is {ci.get('name')!r}")
    if ci.get("if") != "always()":
        fail(f"{where}: the ci job does not run with if: always()")
    needs = ci.get("needs") or []
    if isinstance(needs, str):
        needs = [needs]
    if set(needs) != set(jobs) - {"ci"}:
        fail(f"{where}: ci must need every other job")
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            fail(f"{where}: job {job_id} is not a mapping")
            continue
        if "uses" in job:
            continue
        runner = job.get("runs-on")
        if not isinstance(runner, str) or not runner.startswith("boxd"):
            fail(f"{where}: job {job_id} runs on {runner!r}, not on our runners")

    docs = jobs.get("docs")
    if not isinstance(docs, dict):
        fail(f"{where}: no docs job")
    else:
        if docs.get("runs-on") != "boxd-public":
            fail(f"{where}: docs runs on {docs.get('runs-on')!r}, not on boxd-public")
        runs = [str(step.get("run") or "") for step in docs.get("steps") or [] if isinstance(step, dict)]
        if not any("mkdocs build --strict" in run for run in runs):
            fail(f"{where}: the docs job does not run mkdocs build --strict")

    actionlint = jobs.get("actionlint")
    if not isinstance(actionlint, dict):
        fail(f"{where}: no actionlint job")
    elif not str(actionlint.get("uses", "")).endswith("reusable-actionlint.yml"):
        fail(f"{where}: the actionlint job does not call reusable-actionlint.yml")

    for workflow_path in sorted(WORKFLOWS.glob("*.yml")):
        workflow_text = read(workflow_path)
        for problem in action_pin_failures(workflow_text):
            fail(f"{workflow_path.relative_to(ROOT)}: {problem}")
        for match in re.finditer(r"^\s*runs-on:\s*(.+)$", workflow_text, flags=re.M):
            runner = match.group(1).strip()
            for word in ("ubuntu-", "windows-latest", "self-hosted", "macos-"):
                if word in runner:
                    fail(f"{workflow_path.relative_to(ROOT)}: runs on {runner!r}, which is not one of our runners")

    for action_path in sorted((ROOT / ".github" / "actions").glob("*/action.yml")):
        action_text = read(action_path)
        for problem in action_pin_failures(action_text):
            fail(f"{action_path.relative_to(ROOT)}: {problem}")
        for bad in ("toqanjelly", "hey-jelly"):
            if bad in action_text.lower():
                fail(f"{action_path.relative_to(ROOT)}: carries legacy deployment default {bad!r}")
        action_yaml = load_yaml(action_path)
        if isinstance(action_yaml, dict):
            runs = action_yaml.get("runs")
            if isinstance(runs, dict) and runs.get("using") == "composite":
                for step in runs.get("steps") or []:
                    if isinstance(step, dict) and is_action(str(step.get("uses") or "")):
                        step_env = step.get("env") if isinstance(step.get("env"), dict) else {}
                        if step_env.get("NODE_EXTRA_CA_CERTS") != CA_BUNDLE:
                            fail(
                                f"{action_path.relative_to(ROOT)}: step {step.get('uses')!r} "
                                f"lacks env NODE_EXTRA_CA_CERTS: {CA_BUNDLE}"
                            )


def check_docs_publish() -> None:
    """docs.yml: a build and a Pages deploy, held to a push to master."""
    path = WORKFLOWS / "docs.yml"
    text = read(path)
    workflow = load_yaml(path)
    if not isinstance(workflow, dict):
        fail(f"{path.relative_to(ROOT)} is not a mapping")
        return
    where = path.relative_to(ROOT)
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        fail(f"{where}: no jobs")
        return
    for job_id in ("build", "deploy"):
        job = jobs.get(job_id)
        if not isinstance(job, dict):
            fail(f"{where}: no {job_id} job")
        elif job.get("runs-on") != "boxd-public":
            fail(f"{where}: {job_id} runs on {job.get('runs-on')!r}, not on boxd-public")
    deploy = jobs.get("deploy")
    if isinstance(deploy, dict):
        condition = str(deploy.get("if") or "")
        for part in ("github.event_name == 'push'", "github.ref == 'refs/heads/master'"):
            if part not in condition:
                fail(f"{where}: the deploy is not held to a push to master ({part!r})")
    if "actions/deploy-pages@" not in text:
        fail(f"{where}: no actions/deploy-pages step")
    for permission in ("pages: write", "id-token: write"):
        if permission not in text:
            fail(f"{where}: no {permission!r} permission")


def check_reusable(filename: str) -> None:
    """A reusable workflow takes the caller's runner, and every one of its jobs runs there."""
    path = WORKFLOWS / filename
    workflow = load_yaml(path)
    if not isinstance(workflow, dict):
        fail(f"{path.relative_to(ROOT)} is not a mapping")
        return
    where = path.relative_to(ROOT)
    call = trigger(workflow, "workflow_call")
    if not isinstance(call, dict):
        fail(f"{where}: no workflow_call trigger")
        return
    inputs = call.get("inputs")
    runner = inputs.get("runner") if isinstance(inputs, dict) else None
    if not isinstance(runner, dict):
        fail(f"{where}: no runner input")
    else:
        if runner.get("required") is not True:
            fail(f"{where}: the runner input is not required")
        if runner.get("type") != "string":
            fail(f"{where}: the runner input is not a string")
        if not str(runner.get("description") or "").strip():
            fail(f"{where}: the runner input has no description")
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        fail(f"{where}: no jobs")
        return
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            fail(f"{where}: job {job_id} is not a mapping")
            continue
        if job.get("runs-on") != "${{ inputs.runner }}":
            fail(f"{where}: job {job_id} runs on {job.get('runs-on')!r}, not on the caller's runner")


def workflow_call_inputs(workflow) -> dict:
    call = trigger(workflow, "workflow_call")
    inputs = call.get("inputs") if isinstance(call, dict) else None
    return inputs if isinstance(inputs, dict) else {}


def workflow_call_secrets(workflow) -> dict:
    call = trigger(workflow, "workflow_call")
    secrets = call.get("secrets") if isinstance(call, dict) else None
    return secrets if isinstance(secrets, dict) else {}


def without_comments(text: str) -> str:
    """The script's lines that run, without a whole-line comment: prose never runs."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def steps(workflow) -> list[dict]:
    """Every step of every job, in order."""
    jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
    if not isinstance(jobs, dict):
        return []
    found: list[dict] = []
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if isinstance(step, dict):
                found.append(step)
    return found


def run_blocks(workflow) -> list[str]:
    """Every step's script, in order, with its whole-line comments dropped: only these lines execute."""
    return [without_comments(step["run"]) for step in steps(workflow) if isinstance(step.get("run"), str)]


def collision_step(workflow) -> str:
    """The script that refuses a file taking a name the release already has, or an empty string.

    It is the one step that guards an existing file with `release/$name`, so its own runnable lines are what the
    collision names are read from, never the workflow's prose or a step that runs for another reason.
    """
    for script in run_blocks(workflow):
        if re.search(r'-e\s+"release/\$name"', script):
            return script
    return ""


def collision_names(script: str) -> set[str]:
    """The exact names a collision step's `case` arm refuses, one per alternative.

    A substring search would let `SHA256SUMS.minisig` stand in for `SHA256SUMS`, so each arm is split on `|` and its
    closing `)` and the names are compared whole. Only the arms inside a `case ... in ... esac` are read, so another
    line that happens to end in `)` is no name.
    """
    names: set[str] = set()
    for block in re.findall(r"^\s*case\s+.*?\besac$", script, flags=re.M | re.S):
        for arm in re.findall(r"^\s*([^\s)#|][^)\n]*)\)\s*$", block, flags=re.M):
            for alternative in arm.split("|"):
                name = alternative.strip()
                if name:
                    names.add(name)
    return names


def plugin_release_failures(workflow) -> list[str]:
    """The plugin release accepts an optional `extra-artifact`, and its sums are never written twice.

    A plugin with native assets names the artifact an earlier job of the caller's run uploaded, and its files join
    `release/` before the sums are computed, so the Release carries one bare-filename SHA256SUMS over every asset. A
    `--clobber` would rewrite a published Release, which no release may do.

    Every check reads a step's runnable lines rather than the file's text, so a comment, a description or another
    step never satisfies one.
    """
    found: list[str] = []
    extra = workflow_call_inputs(workflow).get("extra-artifact")
    if not isinstance(extra, dict):
        found.append("no extra-artifact input")
    else:
        if extra.get("required") is not False:
            found.append("the extra-artifact input is not optional")
        if extra.get("type") != "string":
            found.append("the extra-artifact input is not a string")
        if extra.get("default") != "":
            found.append("the extra-artifact input does not default to empty")
        if not str(extra.get("description") or "").strip():
            found.append("the extra-artifact input has no description")

    # The artifact is downloaded from this run by the name the caller gave.
    downloads = [
        step
        for step in steps(workflow)
        if str(step.get("uses", "")).startswith("actions/download-artifact")
        and "inputs.extra-artifact" in str((step.get("with") or {}).get("name") or "")
    ]
    if not downloads:
        found.append("no step downloads inputs.extra-artifact")
    elif not str((downloads[0].get("with") or {}).get("path") or "").strip():
        found.append("the download of inputs.extra-artifact names no path")

    # The collision step guards an existing file under release/, so the packed .tgz cannot be replaced, and its case arm
    # names every name the release writes itself.
    collisions = collision_step(workflow)
    if not collisions:
        found.append("no collision step guards an existing file with release/$name")
    else:
        guarded = collision_names(collisions)
        for name in ("conformance.json", "SHA256SUMS", "SHA256SUMS.minisig", "release.json"):
            if name not in guarded:
                found.append(f"the collision step does not name {name}")

    scripts = "\n".join(run_blocks(workflow))
    if re.search(r"--clobber\b", scripts):
        found.append("a release is rewritten with --clobber")
    # The sums is written once, in the build job, before the Release is created.
    written = scripts.count("> SHA256SUMS")
    if written != 1:
        found.append(f"SHA256SUMS is written {written} times, not once")
    return found


MAX_VALIDATOR_STEP_BYTES = 6500


def release_protocol_embedding(workflow, source: str) -> list[str]:
    """The validator is split into bounded, ordered append steps with exact reassembly and no oversize heredoc.

    actionlint's shellcheck path hangs when one run step holds a very large heredoc, and GitHub caps a run step at
    21,000 characters. Each chunk step is a short quoted heredoc appended to a trusted RUNNER_TEMP file after one
    truncate step. The chunks must reassemble byte for byte into scripts/release_protocol.py and every chunk run block
    must remain below MAX_VALIDATOR_STEP_BYTES.
    """
    found: list[str] = []
    jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
    if not isinstance(jobs, dict):
        return ["no jobs for the release protocol embedding"]
    guard = jobs.get("guard")
    if not isinstance(guard, dict):
        return ["no guard job for the release protocol embedding"]
    step_list = [step for step in guard.get("steps") or [] if isinstance(step, dict)]
    truncate_index: int | None = None
    chunks: list[tuple[int, int, str]] = []
    for index, step in enumerate(step_list):
        run = step.get("run")
        if not isinstance(run, str):
            continue
        if ': > "$RUNNER_TEMP/release_protocol.py"' in run:
            if truncate_index is not None:
                found.append("the release protocol gate file is truncated more than once")
            truncate_index = index
            if len(run.encode("utf-8")) > MAX_VALIDATOR_STEP_BYTES:
                found.append("the release protocol truncate step exceeds the bounded step size")
        if 'cat >> "$RUNNER_TEMP/release_protocol.py"' in run:
            if not run.startswith("set -euo pipefail\n"):
                found.append("a release protocol chunk step does not start with set -euo pipefail")
            body = run[len("set -euo pipefail\n") :] if run.startswith("set -euo pipefail\n") else run
            match = re.fullmatch(
                r"cat >> \"\$RUNNER_TEMP/release_protocol\.py\" <<'RELEASE_PROTOCOL_CHUNK_([0-9]{2})'\n"
                r"(.*?)\nRELEASE_PROTOCOL_CHUNK_\1\n?",
                body,
                flags=re.S,
            )
            if match is None:
                found.append("a release protocol chunk step is not a bounded append heredoc")
                continue
            number = int(match.group(1))
            if len(run.encode("utf-8")) > MAX_VALIDATOR_STEP_BYTES:
                found.append(f"release protocol chunk {number} exceeds the bounded step size")
            chunks.append((index, number, match.group(2)))
    if truncate_index is None:
        found.append("no step truncates the release protocol gate file")
    if not chunks:
        found.append("no RELEASE_PROTOCOL chunks")
        return found
    if len(chunks) < 2:
        found.append("the release protocol validator is not split into bounded chunks")
    if truncate_index is not None and chunks[0][0] <= truncate_index:
        found.append("release protocol truncation does not run before the chunks")
    indexes = [index for index, _, _ in chunks]
    if indexes != sorted(indexes):
        found.append("release protocol chunks are out of execution order")
    numbers = [number for _, number, _ in chunks]
    if any(later <= earlier for earlier, later in zip(numbers, numbers[1:])):
        found.append("release protocol chunks are out of execution order")
    if numbers != list(range(1, len(chunks) + 1)):
        found.append("release protocol chunks are not contiguous and ordered from 1")
    gate_index = next(
        (
            index
            for index, step in enumerate(step_list)
            if isinstance(step.get("run"), str) and 'release_protocol.py" gate' in step["run"]
        ),
        None,
    )
    if gate_index is not None and any(index >= gate_index for index in indexes):
        found.append("a release protocol chunk runs after the gate consumes it")
    if numbers == list(range(1, len(chunks) + 1)) and source:
        reassembled = "\n".join(content for _, _, content in chunks) + "\n"
        if reassembled != source:
            found.append("the embedded RELEASE_PROTOCOL script differs from scripts/release_protocol.py")
    return found


def release_workflow_failures(workflow) -> list[str]:
    """The beta publication workflow is a read-only, fail-closed guard with no publishing code.

    The single guard job embeds the shared validator, checks the beta protocol and then explicitly fails at the
    publication gate. There is no publish job, write scope, secret access, signing, draft creation, cleanup, deletion
    or artifact upload/download. Nothing may run after the publication gate or hold elevated authority.
    """
    found: list[str] = []
    inputs = workflow_call_inputs(workflow)
    expected_inputs = {"runner", "kind", "manifest-file"}
    unexpected_inputs = sorted(set(inputs) - expected_inputs)
    if unexpected_inputs:
        found.append(f"unexpected workflow inputs {unexpected_inputs!r}")
    kind = inputs.get("kind")
    if not isinstance(kind, dict):
        found.append("no kind input")
    else:
        if kind.get("required") is not True:
            found.append("the kind input is not required")
        if kind.get("type") != "string":
            found.append("the kind input is not a string")
        if not str(kind.get("description") or "").strip():
            found.append("the kind input has no description")
    manifest_file = inputs.get("manifest-file")
    if not isinstance(manifest_file, dict):
        found.append("no manifest-file input")
    else:
        if manifest_file.get("required") is not False:
            found.append("the manifest-file input is not optional")
        if manifest_file.get("type") != "string":
            found.append("the manifest-file input is not a string")
    call = trigger(workflow, "workflow_call")
    if isinstance(call, dict) and "secrets" in call:
        found.append("the workflow_call declares a secrets block")
    if workflow_call_secrets(workflow):
        found.append("the workflow declares secrets")
    if "${{ secrets." in yaml.safe_dump(workflow, sort_keys=True):
        found.append("the workflow references a secret expression")

    permissions = workflow.get("permissions") if isinstance(workflow, dict) else None
    if not isinstance(permissions, dict) or permissions.get("contents") != "read" or any(
        value != "read" for value in permissions.values()
    ):
        found.append("the workflow permissions are not contents: read only")
    jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
    if not isinstance(jobs, dict):
        found.append("no jobs")
        return found
    if set(jobs) != {"guard"}:
        found.append("the workflow must contain only the read-only guard job and no publish job")
    guard = jobs.get("guard")
    if not isinstance(guard, dict):
        found.append("no guard job")
        return found
    if guard.get("runs-on") != "${{ inputs.runner }}":
        found.append("the guard job does not run on the declared runner input")
    guard_permissions = guard.get("permissions") if isinstance(guard.get("permissions"), dict) else None
    if not isinstance(guard_permissions, dict) or guard_permissions.get("contents") != "read" or any(
        value != "read" for value in guard_permissions.values()
    ):
        found.append("the guard job permissions are not contents: read only")

    found.extend(release_protocol_embedding(workflow, read(ROOT / "scripts" / "release_protocol.py")))
    step_list = [step for step in guard.get("steps") or [] if isinstance(step, dict)]
    gate_index = next(
        (
            index
            for index, step in enumerate(step_list)
            if isinstance(step.get("run"), str) and 'release_protocol.py" gate' in step["run"]
        ),
        None,
    )
    publication_index = next(
        (
            index
            for index, step in enumerate(step_list)
            if isinstance(step.get("run"), str) and 'release_protocol.py" publication' in step["run"]
        ),
        None,
    )
    if gate_index is None:
        found.append("no step runs the shared release_protocol.py gate")
    if publication_index is None:
        found.append("no step runs the shared release_protocol.py publication gate")
    elif publication_index != len(step_list) - 1:
        found.append("the disabled publication gate is not the last step")
    if gate_index is not None and publication_index is not None and gate_index >= publication_index:
        found.append("the release protocol gate does not run before the disabled publication gate")

    non_validator_scripts: list[str] = []
    for index, step in enumerate(step_list):
        run = step.get("run")
        uses = str(step.get("uses") or "")
        if uses and not uses.startswith("actions/checkout@"):
            found.append(f"step {index} uses unexpected action {uses!r}")
        condition = str(step.get("if") or "").strip().lower()
        if condition in ("false", "${{ false }}"):
            found.append(f"step {index} relies on a skipped condition instead of failing closed")
        if step.get("continue-on-error") is True:
            found.append(f"step {index} continues on error")
        if not isinstance(run, str):
            if index != publication_index and not uses:
                found.append(f"unexpected step {index} in the disabled guard")
            continue
        if isinstance(run, str) and (
            'RELEASE_PROTOCOL_CHUNK_' in run or ': > "$RUNNER_TEMP/release_protocol.py"' in run
        ):
            continue
        non_validator_scripts.append(without_comments(run))
        if index == publication_index:
            if 'release_protocol.py" publication' not in run:
                found.append("the disabled publication step does not call the shared publication gate")
            if "|| true" in run or "|| :" in run:
                found.append("the disabled publication step can be bypassed")
        elif isinstance(run, str) and 'release_protocol.py" gate' in run:
            if gate_index != index:
                found.append("unexpected duplicate release protocol gate step")
        else:
            found.append(f"unexpected run step {index} before the disabled publication gate")
    scripts = "\n".join(non_validator_scripts)
    if "release_protocol.py\" publication" not in scripts:
        found.append("no step runs the shared release_protocol.py publication gate")
    forbidden = (
        "gh release",
        "release delete",
        "release upload",
        "--clobber",
        "minisign",
        "RELEASE_MINISIGN",
        "--draft",
        "--prerelease",
        "upload-artifact",
        "download-artifact",
        "gh api",
        "npm ci",
        "npm pack",
        "plugin-kit",
        "sha256sum",
    )
    for token in forbidden:
        if token in scripts:
            found.append(f"the disabled workflow retains publishing code token {token!r}")
    if any(
        str(step.get("uses", "")).startswith(("actions/upload-artifact", "actions/download-artifact"))
        for step in step_list
    ):
        found.append("the disabled workflow retains artifact upload or download")
    concurrency = workflow.get("concurrency") if isinstance(workflow, dict) else None
    if not isinstance(concurrency, dict) or concurrency.get("group") != "release-${{ github.repository }}" or concurrency.get("cancel-in-progress") is not False:
        found.append("the workflow does not hold one non-cancelling release lock per repository")
    return found


def staging_example_failures(workflow, text: str) -> list[str]:
    """The uninstalled staging example stays outside .github/workflows and carries no elevated path.

    It is a safe build-boundary illustration only: manual dispatch, read permission, pinned actions, clean staged and
    unstaged tree checks, no workflow_call, no environment, no secrets and no publication or key handling. Real
    verification and sealing stay with the locally tested scripts/release_seal.py adapter until #32 and #33 join.
    """
    found: list[str] = []
    if not isinstance(workflow, dict):
        return ["the staging example is not a YAML mapping"]
    on = workflow.get("on", workflow.get(True))
    if not isinstance(on, dict):
        found.append("the staging example has no trigger mapping")
    else:
        if "workflow_call" in on:
            found.append("the staging example is callable as a reusable workflow")
        if set(on) != {"workflow_dispatch"}:
            found.append("the staging example must expose workflow_dispatch only")
    if "secrets." in text:
        found.append("the staging example references secrets")
    if "environment:" in text:
        found.append("the staging example declares an environment")
    if "contents: write" in text:
        found.append("the staging example requests a write permission")
    if "--clobber" in text or "gh release" in text:
        found.append("the staging example contains publication or rewrite commands")
    if "git diff --exit-code" not in text or "git diff --cached --exit-code" not in text:
        found.append("the staging example does not reject staged and unstaged input changes")
    found.extend(action_pin_failures(text))
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        found.append("the staging example has no jobs")
        return found
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            found.append(f"staging example job {job_id} is not a mapping")
            continue
        if job.get("environment") is not None:
            found.append(f"staging example job {job_id} declares an environment")
        permissions = job.get("permissions")
        if permissions != {"contents": "read"}:
            found.append(f"staging example job {job_id} does not hold contents: read alone")
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses") or "")
            if uses.startswith("actions/checkout") and (step.get("with") or {}).get("persist-credentials") is not False:
                found.append(f"staging example job {job_id} persists checkout credentials")
            if "secrets." in str(step.get("env") or ""):
                found.append(f"staging example job {job_id} references secrets")
    return found


def tear_private_git_failures(workflow) -> list[str]:
    """The Tear workflows take an optional private Cargo git dependency, and grant nothing beyond it.

    A repository whose Cargo git dependency is private passes `private-git-repo` (`owner/name`) and the read-only
    deploy key `private-git-ssh-key`. Both are optional and both empty by default, so a caller that names neither
    runs exactly as before. The key is written to `${RUNNER_TEMP}` with `chmod 0600`, used against the pinned
    `github.com` host key with nothing else offered, and removed by a step that runs `always()` and also reverts
    the global `insteadOf` entry. The input reaches a script only through `env:`, never as an expression in a
    `run:` script, so a value can neither break out of the shell nor name another repository. Nothing here weakens
    a gate: the checks below also prove that every gate step survives.
    """
    found: list[str] = []
    inputs = workflow_call_inputs(workflow)
    secrets = workflow_call_secrets(workflow)
    pr_gate = "prove-command" in inputs or any(
        "PROVE_COMMAND" in str(step.get("env") or "") for step in steps(workflow)
    )

    repo = inputs.get("private-git-repo")
    if not isinstance(repo, dict):
        found.append("no private-git-repo input")
    else:
        if repo.get("required") is not False:
            found.append("the private-git-repo input is not optional")
        if repo.get("type") != "string":
            found.append("the private-git-repo input is not a string")
        if repo.get("default") != "":
            found.append("the private-git-repo input does not default to empty")
        if not str(repo.get("description") or "").strip():
            found.append("the private-git-repo input has no description")

    key = secrets.get("private-git-ssh-key")
    if not isinstance(key, dict):
        found.append("no private-git-ssh-key secret")
    else:
        if key.get("required") is not False:
            found.append("the private-git-ssh-key secret is not optional")
        if not str(key.get("description") or "").strip():
            found.append("the private-git-ssh-key secret has no description")

    scripts = run_blocks(workflow)

    # The setup step is the one that writes the key, and it must fail closed when only one of the two is given.
    setup = [script for script in scripts if "PRIVATE_GIT_SSH_KEY" in script and "private-git-ro.key" in script]
    if not setup:
        found.append("no step configures the private git deploy key")
        return found
    script = setup[0]
    if not re.search(r'if \[ -z "\$PRIVATE_GIT_REPO" \] && \[ -z "\$PRIVATE_GIT_SSH_KEY" \]', script):
        found.append("the setup step does not skip when both private git values are empty")
    if not re.search(r'if \[ -z "\$PRIVATE_GIT_REPO" \] \|\| \[ -z "\$PRIVATE_GIT_SSH_KEY" \]', script):
        found.append("the setup step does not fail when only one private git value is set")
    if "exit 1" not in script:
        found.append("the setup step does not stop the run")
    if "^we-the-rebel-alliance/[A-Za-z0-9._-]+$" not in script:
        found.append("the setup step does not validate private-git-repo against its pinned owner pattern")
    if 'chmod 0600 "$key_file"' not in script:
        found.append("the setup step does not restrict the key file to 0600")
    if "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl" not in script:
        found.append("the setup step does not pin the github.com ssh-ed25519 host key")
    for option in ("IdentitiesOnly=yes", "StrictHostKeyChecking=yes", "UserKnownHostsFile="):
        if option not in script:
            found.append(f"the setup step's GIT_SSH_COMMAND omits {option}")
    if not re.search(r'echo "GIT_SSH_COMMAND=.*" >> "\$GITHUB_ENV"', script):
        found.append("the setup step does not export GIT_SSH_COMMAND to GITHUB_ENV")
    if not re.search(r'echo "CARGO_NET_GIT_FETCH_WITH_CLI=true" >> "\$GITHUB_ENV"', script):
        found.append("the setup step does not make Cargo fetch the private repository with the git CLI")
    if "insteadOf" not in script or "${PRIVATE_GIT_REPO}" not in script.split("insteadOf", 1)[0]:
        found.append("the setup step does not map the repository's https URL to ssh")

    # The cleanup removes the key and reverts the mapping whatever the gate's result.
    cleanup = [
        step
        for step in steps(workflow)
        if isinstance(step.get("run"), str) and "private-git-ro.key" in step["run"] and "rm -f" in step["run"]
    ]
    if not cleanup:
        found.append("no step removes the private git deploy key")
    else:
        step = cleanup[0]
        if str(step.get("if") or "").strip() != "always()":
            found.append("the cleanup step does not run with if: always()")
        body = without_comments(step["run"])
        if "private-git-known-hosts" not in body:
            found.append("the cleanup step does not remove the known hosts file")
        if 'git config --global --remove-section "url.ssh://git@github.com/${PRIVATE_GIT_REPO_NAME}"' not in body:
            found.append("the cleanup step does not revert the global insteadOf entry")

    # The input and the key reach a script through env only, so a value can neither be shell nor another URL.
    for step in steps(workflow):
        if not isinstance(step.get("run"), str):
            continue
        if re.search(r"\$\{\{\s*(?:inputs\.private-git-repo|secrets\.private-git-ssh-key)\s*\}\}", step["run"]):
            found.append(f"step {step.get('name')!r} interpolates a private git value into a run script")
        env = step.get("env") if isinstance(step.get("env"), dict) else {}
        reads_input = env.get("PRIVATE_GIT_REPO") == "${{ inputs.private-git-repo }}"
        reads_secret = env.get("PRIVATE_GIT_SSH_KEY") == "${{ secrets.private-git-ssh-key }}"
        if reads_input != reads_secret:
            found.append("a step reads the private git input or secret without the other")

    # Every gate survives: the fix adds an optional key, and removes no check. The nightly workflow is
    # exploration and runs no fmt, clippy or diff check, so its gates are the build and the per-test runs.
    if pr_gate:
        for required in (
            "cargo fmt --manifest-path",
            "cargo clippy --manifest-path",
            "cargo build --manifest-path",
        ):
            if not any(required in script for script in scripts):
                found.append(f"no step runs {required}")
        if not any("clippy" in script and "-- -D warnings" in script for script in scripts):
            found.append("no step runs clippy with -D warnings")
        if not any(re.search(r"cargo build\b[^\n]*--locked", script) for script in scripts):
            found.append("the build step does not run with --locked")
        if not any(re.search(r"cargo clippy\b[^\n]*--locked", script) for script in scripts):
            found.append("the clippy step does not run with --locked")
        if not any("git diff --exit-code" in script for script in scripts):
            found.append("no step checks git diff --exit-code")
    else:
        if not any("cargo build --manifest-path" in script for script in scripts):
            found.append("no step builds the harness with --locked")
        if not any("args=(nightly" in script and "--runs" in script for script in scripts):
            found.append("no step runs the per-test nightly exploration")
    if not any("--locked" in script for script in scripts):
        found.append("no step builds with --locked")
    if not any("--runs" in script for script in scripts):
        found.append("no step runs a Tear pass with --runs")
    if not any(str(step.get("if") or "") == "always()" for step in steps(workflow)):
        found.append("no step runs with if: always()")

    # Least privilege is unchanged.
    if (workflow.get("permissions") or {}).get("contents") != "read":
        found.append("the workflow no longer holds contents: read alone")
    for step in steps(workflow):
        uses = str(step.get("uses") or "")
        if uses.startswith("actions/checkout") and (step.get("with") or {}).get("persist-credentials") is not False:
            found.append(f"a checkout step {uses} persists credentials")
    return found


def check_tear_private_git() -> None:
    for filename in ("reusable-tear.yml", "reusable-tear-nightly.yml"):
        where = (WORKFLOWS / filename).relative_to(ROOT)
        workflow = load_yaml(WORKFLOWS / filename)
        if not isinstance(workflow, dict):
            continue
        for problem in tear_private_git_failures(workflow):
            fail(f"{where}: {problem}")


def check_plugin_release() -> None:
    where = (WORKFLOWS / "reusable-plugin-release.yml").relative_to(ROOT)
    workflow = load_yaml(WORKFLOWS / "reusable-plugin-release.yml")
    if not isinstance(workflow, dict):
        return
    for problem in plugin_release_failures(workflow):
        fail(f"{where}: {problem}")


def check_staging_example() -> None:
    path = ROOT / "examples" / "release-staging.yml"
    text = read(path)
    workflow = load_yaml(path)
    if isinstance(workflow, dict):
        for problem in staging_example_failures(workflow, text):
            fail(f"{path.relative_to(ROOT)}: {problem}")
    if (WORKFLOWS / "reusable-release-staging.yml").exists():
        fail("a callable release staging workflow is installed before the #32 and #33 trusted joins")


def check_ca_certificate() -> None:
    """Every workflow that runs a JavaScript action on our runners carries the CA bundle, this repository's included."""
    for path in sorted(WORKFLOWS.glob("*.yml")):
        where = path.relative_to(ROOT)
        for problem in ca_certificate_failures(load_yaml(path)):
            fail(f"{where}: {problem}")


def check_calling_ci() -> None:
    """A job named `ci` never calls a reusable workflow, here or in a caller example."""
    for path in sorted(WORKFLOWS.glob("*.yml")):
        where = path.relative_to(ROOT)
        for problem in calling_ci_failures(load_yaml(path)):
            fail(f"{where}: {problem}")
    for path in sorted((ROOT / "docs" / "reference").glob("*.md")):
        where = path.relative_to(ROOT)
        for number, example in enumerate(YAML_FENCE.findall(read(path)), start=1):
            try:
                workflow = yaml.safe_load(example)
            except yaml.YAMLError as error:
                fail(f"{where}: YAML example {number} is not valid YAML: {error}")
                continue
            for problem in calling_ci_failures(workflow):
                fail(f"{where}: YAML example {number}: {problem}")


def check_actionlint_config() -> None:
    path = ROOT / ".github" / "actionlint.yaml"
    config = load_yaml(path)
    if not isinstance(config, dict):
        fail(f"{path.relative_to(ROOT)} is not a mapping")
        return
    labels = (config.get("self-hosted-runner") or {}).get("labels") or []
    missing = RUNNER_LABELS - set(labels)
    if missing:
        fail(f"{path.relative_to(ROOT)}: no {', '.join(sorted(missing))} label")


def check_docs() -> None:
    """The MkDocs site the repository style asks for, with the contract page and a caller example for each workflow."""
    for relative in (
        "mkdocs.yml",
        "docs/index.md",
        "docs/requirements.txt",
        "docs/reference/contract.md",
        "docs/stylesheets/extra.css",
    ):
        read(ROOT / relative)

    requirements = read(ROOT / "docs" / "requirements.txt")
    pins = {line.strip() for line in requirements.splitlines() if line.strip() and not line.startswith("#")}
    if pins != DOCS_PINS:
        fail(f"docs/requirements.txt: pins {sorted(pins)}, expected the four standard pins")

    config = read(ROOT / "mkdocs.yml")
    for needle, message in (
        ("site_name: .github", "mkdocs.yml does not name the site"),
        ("site_url: https://we-the-rebel-alliance.github.io/.github/", "mkdocs.yml has no public site_url"),
        ("repo_url: https://github.com/we-the-rebel-alliance/.github", "mkdocs.yml has no repo_url"),
        ("repo_name: .github", "mkdocs.yml does not name the repository"),
        ("edit_uri: edit/master/docs/", "mkdocs.yml does not edit docs/ on master"),
        ("strict: true", "mkdocs.yml does not set strict: true"),
        ("name: material", "mkdocs.yml is not the Material theme"),
        ("  - tables", "mkdocs.yml has no tables extension"),
    ):
        if needle not in config:
            fail(f"mkdocs.yml: {message}")
    for banned, message in (
        ("mermaid", "mkdocs.yml still configures unused Mermaid"),
        ("unpkg.com", "mkdocs.yml still names a CDN"),
    ):
        if banned in config:
            fail(f"mkdocs.yml: {message}")
    for target in re.findall(r"^\s*-\s*(https?://\S+)", config, flags=re.M):
        fail(f"mkdocs.yml: loads external asset {target}")

    nav = config.split("nav:", 1)[1] if "nav:" in config else ""
    names = re.findall(r"^\s{2}-\s+([A-Za-z][A-Za-z ]*):", nav, flags=re.M)
    if names[:1] != ["Home"]:
        fail("mkdocs.yml: the nav does not start with Home")
    if names != ["Home", "Reference", "Development"]:
        fail(f"mkdocs.yml: the nav is {names}, not Home, Reference and Development in that order")

    page = read(ROOT / "docs" / "reference" / "reusable-workflows.md")
    for filename in REUSABLE_WORKFLOWS:
        if f"{filename}@" not in page:
            fail(f"docs/reference/reusable-workflows.md: no caller example for {filename}")


def check_release_contract() -> None:
    """The closed schemas and positive/negative vectors are present, public and syntactically valid."""
    contract = ROOT / "scripts" / "release-contract"
    schemas = (
        "release.schema.json",
        "profile.schema.json",
        "inventory.schema.json",
        "staged-dependency.schema.json",
        "bundle.schema.json",
        "receipt.schema.json",
        "ledger.schema.json",
    )
    for filename in schemas:
        path = contract / filename
        text = read(path)
        if not text:
            continue
        try:
            document = json.loads(text)
        except json.JSONDecodeError as error:
            fail(f"{path.relative_to(ROOT)} is not valid JSON: {error}")
            continue
        if not isinstance(document, dict):
            fail(f"{path.relative_to(ROOT)} is not a JSON object")
        elif document.get("additionalProperties") is not False:
            fail(f"{path.relative_to(ROOT)} is not closed with additionalProperties false")
    for filename in ("positive.json", "negative.json"):
        path = contract / "vectors" / filename
        text = read(path)
        if not text:
            continue
        try:
            document = json.loads(text)
        except json.JSONDecodeError as error:
            fail(f"{path.relative_to(ROOT)} is not valid JSON: {error}")
            continue
        if not isinstance(document, dict) or document.get("schema") != "release-vectors.v1":
            fail(f"{path.relative_to(ROOT)} is not a release-vectors.v1 corpus")
            continue
        cases = document.get("cases")
        if not isinstance(cases, list) or not cases:
            fail(f"{path.relative_to(ROOT)} has no cases")


def check_repository_files() -> None:
    """The public repository's own files, and the licence the README links."""
    readme = read(ROOT / "README.md")
    for heading in (
        "## What it does",
        "## Contract",
        "## Highlights",
        "## 30-second start",
        "## Documentation",
        "## Development",
        "## Release",
        "## Licence",
    ):
        if heading not in readme:
            fail(f"README.md has no {heading!r}")
    for line in ("**For:**", "**Not for:**", "**Publishes:**", "**Consumes:**", "**Run by:**"):
        if line not in readme:
            fail(f"README.md's contract has no {line!r}")
    if "](LICENSE)" not in readme:
        fail("README.md does not link LICENSE")

    licence = read(ROOT / "LICENSE")
    if not licence.startswith("MIT License"):
        fail("LICENSE is not the MIT licence")

    agents = read(ROOT / "AGENTS.md")
    if "docs/reference/" not in agents:
        fail("AGENTS.md does not point at docs/reference/")
    read(ROOT / "CONTRIBUTING.md")
    changelog = read(ROOT / "CHANGELOG.md")
    if "## " not in changelog:
        fail("CHANGELOG.md has no entry")

    codeowners = read(ROOT / ".github" / "CODEOWNERS")
    for problem in codeowners_failures(codeowners):
        fail(f".github/CODEOWNERS: {problem}")


def main() -> int:
    for relative in (
        "README.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "LICENSE",
        "pull_request_template.md",
        "SECURITY.md",
        "requirements.txt",
        ".github/CODEOWNERS",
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
    check_docs_publish()
    for filename in REUSABLE_WORKFLOWS:
        check_reusable(filename)
    check_plugin_release()
    release = load_yaml(WORKFLOWS / "reusable-release.yml")
    if isinstance(release, dict):
        for problem in release_workflow_failures(release):
            fail(f".github/workflows/reusable-release.yml: {problem}")
    check_staging_example()
    check_tear_private_git()
    check_ca_certificate()
    check_calling_ci()
    check_actionlint_config()
    check_docs()
    check_release_contract()
    check_repository_files()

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
        "https://github.com/we-the-rebel-alliance/principles",
        "https://github.com/we-the-rebel-alliance/principles/blob/master/how-we-work/repositories.md",
    ):
        if url not in profile:
            fail(f"profile/README.md does not link {url}")

    # principles is private, so its Pages site does not resolve for a reader here. Link the repository instead.
    for relative in ("README.md", "profile/README.md", "docs/index.md", "docs/reference/contract.md"):
        if "we-the-rebel-alliance.github.io/principles" in read(ROOT / relative):
            fail(f"{relative}: links the private principles site; link the repository instead")

    for path in ROOT.rglob("*"):
        if (
            path.is_file()
            and not {".git", ".venv", "__pycache__", "site"}.intersection(path.parts)
            and path.suffix in {".md", ".yml", ".py", ".txt"}
            and "\u2014" in path.read_text(encoding="utf-8")
        ):
            fail(f"{path.relative_to(ROOT)} has an em dash")

    if failures:
        print("The organisation's defaults are not valid:")
        for failure in dict.fromkeys(failures):
            print(f"  - {failure}")
        return 1
    print("The forms, the workflows, the site, the repository files and the profile are valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
