"""DocsDevOpsAnalyst — README quality, reproducibility, container and CI hygiene."""

from __future__ import annotations

import re
from pathlib import Path

from ..schemas.evidence import ToolRunStatus
from .base import AuditContext, BaseAnalyst, FactorDraft

README_CANDIDATES = ("README.md", "README.rst", "readme.md", "README.txt", "README")
DOC_SECTIONS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("overview", re.compile(r"(^#+\s*.*(overview|about|introduction|what is)|^\s*\w[\w\s]{2,40}\n=+)", re.I | re.M)),
    ("prerequisites", re.compile(r"(^#+\s*(prerequisite|requirement)|before you begin|you will need|^- \*\*python|^- python 3)", re.I | re.M)),
    ("install", re.compile(r"(^#+\s*(install|setup|getting started)|npm (?:ci|install)|pip install|yarn add|pnpm install)", re.I | re.M)),
    ("run", re.compile(r"(^#+\s*(run|usage|development|local)|npm run dev|uvicorn|docker compose up|python manage\.py runserver)", re.I | re.M)),
    ("env", re.compile(r"(^#+\s*(env|environment|configur)|\.env\.example|environment variable)", re.I | re.M)),
    ("tests", re.compile(r"(^#+\s*test|npm (?:run )?test|pytest -q|vitest run|jest)", re.I | re.M)),
    ("architecture", re.compile(r"(^#+\s*(architecture|project structure|folder structure|design))", re.I | re.M)),
    ("deploy", re.compile(r"(^#+\s*(deploy|production|hosting|docker)|docker compose up|vercel|render\.com)", re.I | re.M)),
)
GITIGNORE_MUST = {
    ".env": re.compile(r"^\.env(\.|$|\*)", re.MULTILINE),
    "node_modules": re.compile(r"^node_modules/?$", re.MULTILINE),
    "build output": re.compile(r"^(dist|build|\.next|out)/?$", re.MULTILINE),
}
DOCKERFILE_ROOT_USER = re.compile(r"^USER\s+(?!root)(\S+)", re.MULTILINE | re.IGNORECASE)
DOCKERFILE_ROOT = re.compile(r"^USER\s+root", re.MULTILINE | re.IGNORECASE)
DOCKERFILE_LATEST = re.compile(r"^FROM\s+\S+:latest", re.MULTILINE | re.IGNORECASE)
DOCKERFILE_ADD = re.compile(r"^ADD\s+", re.MULTILINE)
CI_TEST_STEP = re.compile(r"(npm (?:run )?test|pytest|vitest|jest|npm run build|tsc)", re.I)


class DocsDevOpsAnalyst(BaseAnalyst):
    factor = "docs_devops"
    display_name = "Documentation & DevOps"

    def analyze(self, ctx: AuditContext) -> FactorDraft:
        draft = FactorDraft(factor=self.factor, base_score=55.0)

        self._readme(ctx, draft)
        self._gitignore(ctx, draft)
        self._lockfile(ctx, draft)
        self._docker(ctx, draft)
        self._ci(ctx, draft)
        self._env_docs(ctx, draft)

        draft.note(
            f"{len(ctx.manifest.ci_files)} CI file(s), {len(ctx.manifest.docker_files)} container "
            f"file(s), {len(ctx.manifest.lockfiles)} lockfile(s)."
        )
        return draft

    # ------------------------------------------------------------------ README
    def _readme(self, ctx: AuditContext, draft: FactorDraft) -> None:
        readme = next((f for f in ctx.index.files if Path(f).name in README_CANDIDATES), None)
        if readme is None:
            draft.check(
                "docs_devops.readme",
                ToolRunStatus.OK,
                provenance="STATIC_OBSERVATION",
                detail="no README found",
            )
            draft.add(
                self.finding(
                    severity="HIGH",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.95,
                    rule_id="DOCS-NO-README",
                    title="No README",
                    description="A repository without a README cannot be onboarded or handed over.",
                    remediation="Add a README with overview, prerequisites, install/run steps, env vars, tests and architecture.",
                    tool_source="heuristic-fs",
                )
            )
            return

        text = ctx.index.read(readme)
        present = {name for name, pattern in DOC_SECTIONS if pattern.search(text)}
        missing = [name for name, _ in DOC_SECTIONS if name not in present]
        words = len(re.findall(r"\w+", text))

        draft.check(
            "docs_devops.readme",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"README: {words} words; sections present={sorted(present)}",
        )

        if words < 80:
            draft.add(
                self.finding(
                    severity="MEDIUM",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.9,
                    rule_id="DOCS-README-THIN",
                    title=f"README is only {words} words",
                    description="The README lacks enough detail to set up or operate the project.",
                    remediation="Expand the README with setup, environment, run and test instructions.",
                    tool_source="heuristic-text",
                    file_path=readme,
                )
            )
        for section in missing:
            severity = "MEDIUM" if section in {"install", "run", "env"} else "LOW"
            draft.add(
                self.finding(
                    severity=severity,
                    provenance="STATIC_OBSERVATION",
                    confidence=0.85,
                    rule_id=f"DOCS-README-MISSING-{section.upper()}",
                    title=f"README has no {section} section",
                    description=f"Documentation does not cover `{section}`.",
                    remediation=f"Add a `{section}` section to `{readme}`.",
                    tool_source="heuristic-text",
                    file_path=readme,
                )
            )
        if not missing and words >= 120:
            draft.bonus("complete README", 10.0)
        elif len(missing) <= 2 and words >= 80:
            draft.bonus("usable README", 5.0)

    # --------------------------------------------------------------- gitignore
    def _gitignore(self, ctx: AuditContext, draft: FactorDraft) -> None:
        gitignore = next((f for f in ctx.index.files if Path(f).name == ".gitignore"), None)
        if gitignore is None:
            draft.check(
                "docs_devops.gitignore",
                ToolRunStatus.OK,
                provenance="STATIC_OBSERVATION",
                detail="no .gitignore",
            )
            draft.add(
                self.finding(
                    severity="HIGH",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.95,
                    rule_id="DEVOPS-NO-GITIGNORE",
                    title="No .gitignore",
                    description="Without a .gitignore, secrets, dependencies and build output get committed.",
                    remediation="Add a .gitignore covering .env*, node_modules/, dist/, build/, __pycache__/, coverage/.",
                    tool_source="heuristic-fs",
                )
            )
            return

        text = ctx.index.read(gitignore)
        missing = [name for name, pattern in GITIGNORE_MUST.items() if not pattern.search(text)]
        draft.check(
            "docs_devops.gitignore",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"missing ignore patterns: {missing or 'none'}",
        )
        for name in missing:
            severity = "HIGH" if name == ".env" else "MEDIUM"
            draft.add(
                self.finding(
                    severity=severity,
                    provenance="STATIC_OBSERVATION",
                    confidence=0.9,
                    rule_id=f"DEVOPS-GITIGNORE-MISSING-{name.split()[0].upper().lstrip('.')}",
                    title=f".gitignore does not exclude {name}",
                    description=f"`{name}` can be committed accidentally.",
                    remediation=f"Add `{name}` to `.gitignore` and purge it from history if already committed.",
                    tool_source="heuristic-text",
                    file_path=gitignore,
                )
            )
        if not missing:
            draft.bonus(".gitignore covers secrets and build output", 4.0)

    # ---------------------------------------------------------------- lockfile
    def _lockfile(self, ctx: AuditContext, draft: FactorDraft) -> None:
        lockfiles = ctx.manifest.lockfiles
        draft.check(
            "docs_devops.lockfile",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"lockfiles={lockfiles or 'none'}",
        )
        if not lockfiles:
            draft.add(
                self.finding(
                    severity="HIGH",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.92,
                    rule_id="DEVOPS-NO-LOCKFILE",
                    title="No dependency lockfile",
                    description=(
                        "Builds are not reproducible: two installs can resolve different transitive "
                        "versions, and dependency CVEs cannot be audited deterministically."
                    ),
                    remediation="Commit package-lock.json (or pnpm-lock.yaml / poetry.lock / uv.lock) and use `npm ci` in CI.",
                    tool_source="heuristic-fs",
                )
            )
        else:
            draft.bonus("dependency versions pinned by a lockfile", 8.0)

    # ------------------------------------------------------------------ docker
    def _docker(self, ctx: AuditContext, draft: FactorDraft) -> None:
        dockerfiles = [f for f in ctx.manifest.docker_files if Path(f).name.startswith("Dockerfile")]
        if not dockerfiles:
            draft.check(
                "docs_devops.dockerfile",
                ToolRunStatus.SKIPPED,
                skip_reason="no Dockerfile (deployment may be platform-managed)",
                applicable=False,
            )
            return

        for relative in dockerfiles[:3]:
            text = ctx.index.read(relative)
            if DOCKERFILE_LATEST.search(text):
                draft.add(
                    self.file_finding(
                        ctx,
                        match_path=relative,
                        line=_line_of(text, DOCKERFILE_LATEST),
                        severity="MEDIUM",
                        rule_id="DEVOPS-DOCKER-LATEST-TAG",
                        title="Dockerfile uses an unpinned `:latest` base image",
                        description="`:latest` makes builds non-reproducible and can silently pull a breaking base.",
                        remediation="Pin a specific minor/digest (e.g. `node:20.19-alpine`).",
                        confidence=0.9,
                    )
                )
            if not DOCKERFILE_ROOT_USER.search(text):
                severity = "HIGH" if DOCKERFILE_ROOT.search(text) else "MEDIUM"
                draft.add(
                    self.finding(
                        severity=severity,
                        provenance="STATIC_OBSERVATION",
                        confidence=0.85,
                        rule_id="DEVOPS-DOCKER-ROOT-USER",
                        title="Container runs as root (no non-root USER)",
                        description=(
                            "The image never switches to an unprivileged user, so a container escape "
                            "gains root on the node."
                        ),
                        remediation="Create a user (UID 1000) and add `USER 1000:1000` before the entrypoint.",
                        tool_source="heuristic-text",
                        file_path=relative,
                    )
                )
            if DOCKERFILE_ADD.search(text):
                draft.add(
                    self.file_finding(
                        ctx,
                        match_path=relative,
                        line=_line_of(text, DOCKERFILE_ADD),
                        severity="LOW",
                        rule_id="DEVOPS-DOCKER-ADD",
                        title="Dockerfile uses `ADD` instead of `COPY`",
                        description="`ADD` can silently unpack archives and fetch URLs.",
                        remediation="Use `COPY` unless you explicitly need archive auto-extraction.",
                        confidence=0.7,
                    )
                )

        draft.check(
            "docs_devops.dockerfile",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"{len(dockerfiles)} Dockerfile(s) inspected",
        )

    # ---------------------------------------------------------------------- CI
    def _ci(self, ctx: AuditContext, draft: FactorDraft) -> None:
        ci_files = ctx.manifest.ci_files
        draft.check(
            "docs_devops.ci",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"CI files: {ci_files or 'none'}",
        )
        if not ci_files:
            draft.add(
                self.finding(
                    severity="HIGH",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.9,
                    rule_id="DEVOPS-NO-CI",
                    title="No continuous-integration pipeline",
                    description="Nothing runs tests, typechecks or builds automatically, so regressions merge freely.",
                    remediation="Add a GitHub Actions workflow running install → typecheck → build → test on every PR.",
                    tool_source="heuristic-fs",
                )
            )
            return

        runs_tests = any(CI_TEST_STEP.search(ctx.index.read(f)) for f in ci_files)
        if not runs_tests:
            draft.add(
                self.finding(
                    severity="MEDIUM",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.8,
                    rule_id="DEVOPS-CI-NO-TESTS",
                    title="CI pipeline does not run tests or builds",
                    description="A workflow exists but never invokes the test or build commands.",
                    remediation="Add explicit `npm run build` and `npm test` (or `pytest`) steps and make them required.",
                    tool_source="heuristic-text",
                    file_path=ci_files[0],
                )
            )
        else:
            draft.bonus("CI runs build/tests", 6.0)

    # --------------------------------------------------------------- env docs
    def _env_docs(self, ctx: AuditContext, draft: FactorDraft) -> None:
        env_examples = ctx.manifest.env_example_files
        draft.check(
            "docs_devops.env-example",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"env examples: {env_examples or 'none'}",
        )
        if not env_examples:
            draft.add(
                self.finding(
                    severity="MEDIUM",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.9,
                    rule_id="DEVOPS-NO-ENV-EXAMPLE",
                    title="No `.env.example`",
                    description="Operators have no reference for required configuration keys.",
                    remediation="Commit `.env.example` with every key and a comment per key.",
                    tool_source="heuristic-fs",
                )
            )
            return

        documented = 0
        for relative in env_examples:
            documented += len(re.findall(r"^[A-Z][A-Z0-9_]*=", ctx.index.read(relative), re.MULTILINE))
        if documented:
            draft.bonus(f"{documented} environment keys documented", 3.0)


def _line_of(text: str, pattern: re.Pattern[str]) -> int:
    match = pattern.search(text)
    if not match:
        return 1
    return text[: match.start()].count("\n") + 1
