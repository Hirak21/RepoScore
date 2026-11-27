"""Polyglot stack discovery — builds the typed ``DiscoveryManifest``.

Everything here is deterministic: no network access, no execution, no LLM.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..schemas.discovery import (
    DetectedStack,
    DiscoveryManifest,
    EntryPoint,
    LanguageStat,
    RouteFile,
)
from ..schemas.evidence import ToolRun, ToolRunStatus
from .repo_loader import LOCKFILES, LoadedRepo
from .source_index import CODE_SUFFIXES, SourceIndex

# ---------------------------------------------------------------- signal tables
JS_FRAMEWORK_SIGNALS: dict[str, tuple[str, str, list[str]]] = {
    # dep name -> (display name, kind, capabilities)
    "vite": ("Vite", "frontend", ["spa_bundler", "dev_server", "production_build"]),
    "react": ("React", "frontend", ["component_ui"]),
    "react-dom": ("React DOM", "frontend", ["component_ui"]),
    "next": ("Next.js", "fullstack", ["ssr", "api_routes"]),
    "nuxt": ("Nuxt", "fullstack", ["ssr"]),
    "vue": ("Vue", "frontend", ["component_ui"]),
    "svelte": ("Svelte", "frontend", ["component_ui"]),
    "@angular/core": ("Angular", "frontend", ["component_ui"]),
    "tailwindcss": ("Tailwind CSS", "frontend", ["utility_css"]),
    "express": ("Express", "backend", ["rest_routes", "middleware"]),
    "fastify": ("Fastify", "backend", ["rest_routes"]),
    "@nestjs/core": ("NestJS", "backend", ["rest_routes", "di"]),
    "koa": ("Koa", "backend", ["rest_routes"]),
    "@hapi/hapi": ("hapi", "backend", ["rest_routes"]),
    "mongoose": ("Mongoose", "database", ["mongodb_odm"]),
    "mongodb": ("MongoDB driver", "database", ["mongodb"]),
    "firebase": ("Firebase", "database", ["firestore", "auth", "storage"]),
    "firebase-admin": ("Firebase Admin", "backend", ["firestore_admin", "auth_admin"]),
    "firebase-functions": ("Firebase Functions", "backend", ["serverless"]),
    "@prisma/client": ("Prisma", "database", ["orm", "migrations"]),
    "prisma": ("Prisma CLI", "database", ["orm", "migrations"]),
    "@supabase/supabase-js": ("Supabase", "database", ["postgres", "auth", "storage"]),
    "sequelize": ("Sequelize", "database", ["orm"]),
    "typeorm": ("TypeORM", "database", ["orm"]),
    "pg": ("PostgreSQL driver", "database", ["postgres"]),
    "mysql2": ("MySQL driver", "database", ["mysql"]),
    "sqlite3": ("SQLite driver", "database", ["sqlite"]),
    "multer": ("Multer", "backend", ["file_upload"]),
    "busboy": ("Busboy", "backend", ["file_upload"]),
    "formidable": ("Formidable", "backend", ["file_upload"]),
    "passport": ("Passport", "backend", ["auth"]),
    "jsonwebtoken": ("jsonwebtoken", "backend", ["jwt_auth"]),
    "bcrypt": ("bcrypt", "backend", ["password_hashing"]),
    "bcryptjs": ("bcryptjs", "backend", ["password_hashing"]),
    "helmet": ("Helmet", "backend", ["security_headers"]),
    "cors": ("CORS middleware", "backend", ["cors"]),
    "vitest": ("Vitest", "testing", ["unit_tests"]),
    "jest": ("Jest", "testing", ["unit_tests"]),
    "@playwright/test": ("Playwright", "testing", ["e2e_tests"]),
    "cypress": ("Cypress", "testing", ["e2e_tests"]),
    "mocha": ("Mocha", "testing", ["unit_tests"]),
    "typescript": ("TypeScript", "other", ["static_typing"]),
}

PY_FRAMEWORK_SIGNALS: dict[str, tuple[str, str, list[str]]] = {
    "fastapi": ("FastAPI", "backend", ["rest_routes", "openapi"]),
    "django": ("Django", "backend", ["orm", "admin", "migrations"]),
    "flask": ("Flask", "backend", ["rest_routes"]),
    "starlette": ("Starlette", "backend", ["asgi"]),
    "sqlalchemy": ("SQLAlchemy", "database", ["orm"]),
    "alembic": ("Alembic", "database", ["migrations"]),
    "pydantic": ("Pydantic", "other", ["validation"]),
    "pytest": ("pytest", "testing", ["unit_tests"]),
    "celery": ("Celery", "backend", ["task_queue"]),
    "boto3": ("boto3", "other", ["aws_sdk"]),
}

DEVOPS_FILES: dict[str, tuple[str, list[str]]] = {
    "Dockerfile": ("Docker", ["container_build"]),
    "docker-compose.yml": ("Docker Compose", ["multi_service"]),
    "docker-compose.yaml": ("Docker Compose", ["multi_service"]),
    "vercel.json": ("Vercel", ["deployment"]),
    "netlify.toml": ("Netlify", ["deployment"]),
    "render.yaml": ("Render", ["deployment"]),
    "fly.toml": ("Fly.io", ["deployment"]),
    "Procfile": ("Heroku Procfile", ["deployment"]),
    "firebase.json": ("Firebase Hosting", ["deployment"]),
}

ROUTE_PATTERNS_JS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:app|router|server|api)\.(get|post|put|patch|delete|all|use)\s*\("),
    re.compile(r"\b(?:app|router)\.route\s*\(\s*['\"]"),
)
ROUTE_PATTERNS_PY: tuple[re.Pattern[str], ...] = (
    re.compile(r"@(?:app|router)\.(get|post|put|patch|delete|api_route)\s*\("),
    re.compile(r"@(?:app|bp|blueprint)\.route\s*\(\s*['\"]"),
)
MUTATION_VERBS = {"post", "put", "patch", "delete"}

AUTH_GUARD_PATTERN = re.compile(
    r"(requireAuth|require_auth|isAuthenticated|is_authenticated|authenticate|verifyToken|"
    r"verify_token|verifyIdToken|verifyJwt|ensureLoggedIn|loginRequired|login_required|"
    r"Depends\(\s*(?:get_current_user|require_token|verify_token|auth)|"
    r"authMiddleware|auth_middleware|jwt_required|@PreAuthorize|passport\.authenticate)",
    re.IGNORECASE,
)

UPLOAD_PATTERN = re.compile(
    r"(multer\s*\(|multer\.|busboy|formidable|multipart/form-data|UploadFile|File\[|"
    r"request\.files|req\.file|req\.files|FileField|ImageField)",
    re.IGNORECASE,
)

TEST_RUNNER_CONFIGS: tuple[tuple[str, str], ...] = (
    ("vitest.config", "vitest"),
    ("jest.config", "jest"),
    ("playwright.config", "playwright"),
    ("cypress.config", "cypress"),
    ("karma.conf", "karma"),
    ("pytest.ini", "pytest"),
    ("conftest.py", "pytest"),
    ("tox.ini", "tox"),
    ("phpunit.xml", "phpunit"),
)

TEST_FILE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\.(test|spec)\.[a-z0-9]+$"),
    re.compile(r"(^|/)tests?/.*\.py$"),
    re.compile(r"(^|/)__tests__/"),
    re.compile(r"(^|/)e2e/"),
    re.compile(r"(^|/)test_[^/]*\.py$"),
    re.compile(r"_test\.py$"),
)

ENTRY_POINT_CANDIDATES: tuple[tuple[str, str], ...] = (
    ("src/main.tsx", "frontend_entry"),
    ("src/main.ts", "frontend_entry"),
    ("src/index.tsx", "frontend_entry"),
    ("src/index.ts", "frontend_entry"),
    ("src/App.tsx", "frontend_entry"),
    ("client/src/main.tsx", "frontend_entry"),
    ("frontend/src/main.tsx", "frontend_entry"),
    ("index.js", "server_entry"),
    ("server/index.js", "server_entry"),
    ("server/index.ts", "server_entry"),
    ("server.js", "server_entry"),
    ("app.js", "server_entry"),
    ("src/server.ts", "server_entry"),
    ("src/server.js", "server_entry"),
    ("main.py", "server_entry"),
    ("app/main.py", "server_entry"),
    ("src/main.py", "server_entry"),
    ("manage.py", "cli"),
    ("wsgi.py", "server_entry"),
    ("asgi.py", "server_entry"),
)


def _read_package_jsons(index: SourceIndex) -> list[tuple[str, dict]]:
    out: list[tuple[str, dict]] = []
    for relative in index.matching(lambda f: Path(f).name == "package.json"):
        if relative.count("/") > 3:  # ignore deeply vendored copies
            continue
        try:
            data = json.loads(index.read(relative) or "{}")
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            out.append((relative, data))
    return out


def _read_python_requirements(index: SourceIndex) -> list[str]:
    names: list[str] = []
    for relative in index.matching(
        lambda f: Path(f).name in {"requirements.txt", "requirements-dev.txt", "Pipfile"}
    ):
        for line in index.lines(relative):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            name = re.split(r"[\[=<>!~;\s]", stripped, maxsplit=1)[0]
            if name:
                names.append(name.lower().replace("_", "-"))
    for relative in index.matching(lambda f: Path(f).name == "pyproject.toml"):
        text = index.read(relative)
        for match in re.finditer(r"^\s*[\"']?([A-Za-z0-9_.\-]+)[\"']?\s*[><=~!]", text, re.MULTILINE):
            names.append(match.group(1).lower().replace("_", "-"))
        for match in re.finditer(r"^\s*([A-Za-z0-9_.\-]+)\s*=\s*[\"'][\^~>=]", text, re.MULTILINE):
            names.append(match.group(1).lower().replace("_", "-"))
    return sorted(set(names))


def _detect_secrets_of_stack(
    index: SourceIndex,
    package_jsons: list[tuple[str, dict]],
    python_requirements: list[str],
) -> list[DetectedStack]:
    stacks: list[DetectedStack] = []
    seen: set[tuple[str, str]] = set()

    for relative, data in package_jsons:
        root = str(Path(relative).parent.as_posix())
        if root == "":
            root = "."
        deps: dict[str, str] = {}
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            section = data.get(key) or {}
            if isinstance(section, dict):
                deps.update({str(k): str(v) for k, v in section.items()})

        for dep, version in deps.items():
            signal = JS_FRAMEWORK_SIGNALS.get(dep)
            if not signal:
                continue
            name, kind, capabilities = signal
            key = (name, root)
            if key in seen:
                continue
            seen.add(key)
            stacks.append(
                DetectedStack(
                    name=name,
                    kind=kind,  # type: ignore[arg-type]
                    ecosystem="js",
                    package_root=root,
                    version=version,
                    signals=[f"{relative}:dependencies.{dep}"],
                    capabilities=capabilities,
                )
            )

    # Config-file-only signals (e.g. tsconfig without the dep listed).
    if index.files and any(Path(f).name.startswith("tsconfig") for f in index.files):
        if ("TypeScript", ".") not in seen:
            seen.add(("TypeScript", "."))
            stacks.append(
                DetectedStack(
                    name="TypeScript",
                    kind="other",
                    ecosystem="js",
                    signals=["tsconfig.json"],
                    capabilities=["static_typing"],
                )
            )

    for req in python_requirements:
        signal = PY_FRAMEWORK_SIGNALS.get(req)
        if not signal:
            continue
        name, kind, capabilities = signal
        if (name, ".") in seen:
            continue
        seen.add((name, "."))
        stacks.append(
            DetectedStack(
                name=name,
                kind=kind,  # type: ignore[arg-type]
                ecosystem="python",
                signals=[f"requirements:{req}"],
                capabilities=capabilities,
            )
        )

    # Django manage.py heuristic
    if index.exists("manage.py") and ("Django", ".") not in seen:
        stacks.append(
            DetectedStack(
                name="Django",
                kind="backend",
                ecosystem="python",
                signals=["manage.py"],
                capabilities=["orm", "admin"],
            )
        )

    for filename, (display, capabilities) in DEVOPS_FILES.items():
        matching = index.matching(lambda f, n=filename: Path(f).name == n)
        if matching:
            stacks.append(
                DetectedStack(
                    name=display,
                    kind="devops",
                    ecosystem="docker" if display.startswith("Docker") else "config",
                    signals=matching[:3],
                    capabilities=capabilities,
                )
            )

    if any(f.startswith(".github/workflows/") for f in index.files):
        stacks.append(
            DetectedStack(
                name="GitHub Actions",
                kind="devops",
                ecosystem="config",
                signals=[f for f in index.files if f.startswith(".github/workflows/")][:3],
                capabilities=["ci_cd"],
            )
        )

    return stacks


def _language_stats(index: SourceIndex) -> list[LanguageStat]:
    buckets: dict[str, LanguageStat] = {}
    for relative in index.files:
        suffix = Path(relative).suffix.lower()
        language = CODE_SUFFIXES.get(suffix)
        if not language:
            continue
        size = index.byte_size(relative)
        loc = len(index.lines(relative)) if suffix in CODE_SUFFIXES else 0
        stat = buckets.get(language)
        if stat is None:
            stat = LanguageStat(language=language)
            buckets[language] = stat
        stat.files += 1
        stat.bytes += size
        stat.loc += loc
    return sorted(buckets.values(), key=lambda s: (s.loc, s.bytes), reverse=True)


def _route_files(index: SourceIndex) -> list[RouteFile]:
    results: list[RouteFile] = []
    for ecosystem, patterns in (("js", ROUTE_PATTERNS_JS), ("python", ROUTE_PATTERNS_PY)):
        for relative in index.by_ecosystem(ecosystem):
            text = index.read(relative)
            if not text:
                continue
            total = 0
            mutations = 0
            for pattern in patterns:
                for match in pattern.finditer(text):
                    total += 1
                    verb = (match.group(1) or "").lower()
                    if verb in MUTATION_VERBS:
                        mutations += 1
            if total == 0:
                continue
            guards = sorted({m.group(1) for m in AUTH_GUARD_PATTERN.finditer(text)})
            results.append(
                RouteFile(
                    path=relative,
                    ecosystem=ecosystem,  # type: ignore[arg-type]
                    routes_found=total,
                    mutation_routes=mutations,
                    auth_guarded=bool(guards),
                    auth_signals=guards[:6],
                )
            )
    return sorted(results, key=lambda r: r.path)


def _entry_points(index: SourceIndex) -> list[EntryPoint]:
    found: list[EntryPoint] = []
    seen: set[str] = set()
    for candidate, kind in ENTRY_POINT_CANDIDATES:
        for relative in index.files:
            if relative == candidate or relative.endswith("/" + candidate):
                if relative in seen:
                    continue
                seen.add(relative)
                found.append(EntryPoint(path=relative, kind=kind, evidence=f"conventional path {candidate}"))  # type: ignore[arg-type]
    return found


def _collect(index: SourceIndex, predicate) -> list[str]:
    return [f for f in index.files if predicate(f)]


def discover(
    loaded: LoadedRepo,
    index: SourceIndex | None = None,
) -> tuple[DiscoveryManifest, SourceIndex, ToolRun]:
    """Run discovery and return ``(manifest, shared index, tool_run)``."""
    index = index or SourceIndex(loaded.root, loaded.files)
    package_jsons = _read_package_jsons(index)
    python_requirements = _read_python_requirements(index)
    stacks = _detect_secrets_of_stack(index, package_jsons, python_requirements)
    languages = _language_stats(index)

    databases = sorted(
        {
            stack.name
            for stack in stacks
            if stack.kind == "database"
            or "firestore" in stack.capabilities
            or "postgres" in stack.capabilities
        }
    )

    package_roots = sorted(
        {
            (str(Path(relative).parent.as_posix()) or ".")
            for relative in index.matching(
                lambda f: Path(f).name in {"package.json", "pyproject.toml", "requirements.txt", "go.mod"}
            )
            if relative.count("/") <= 3
        }
    )

    test_files = _collect(index, lambda f: any(p.search(f) for p in TEST_FILE_PATTERNS))
    test_runners = sorted(
        {
            runner
            for prefix, runner in TEST_RUNNER_CONFIGS
            if index.matching(lambda f, p=prefix: Path(f).name.startswith(p))
        }
    )
    # pytest is frequently configured inline inside pyproject.toml.
    for relative in index.matching(lambda f: Path(f).name == "pyproject.toml"):
        if "[tool.pytest" in index.read(relative):
            test_runners.append("pytest")
    for stack in stacks:
        if stack.kind == "testing":
            test_runners.append(stack.name.lower())
    if test_files and not test_runners:
        suffixes = {Path(f).suffix for f in test_files}
        if ".py" in suffixes:
            test_runners.append("pytest")
        if suffixes & {".ts", ".tsx", ".js", ".jsx"}:
            test_runners.append("js-test")
    test_runners = sorted(set(test_runners))

    lockfiles = _collect(index, lambda f: Path(f).name in LOCKFILES and f.count("/") <= 2)
    env_examples = _collect(
        index,
        lambda f: Path(f).name in {
            ".env.example",
            ".env.sample",
            ".env.template",
            "env.example",
            "example.env",
        },
    )
    ci_files = _collect(
        index,
        lambda f: f.startswith(".github/workflows/")
        or Path(f).name in {".gitlab-ci.yml", "azure-pipelines.yml", "Jenkinsfile", ".travis.yml", "bitbucket-pipelines.yml", "circle.yml"}
        or f.startswith(".circleci/"),
    )
    docker_files = _collect(
        index,
        lambda f: Path(f).name.startswith("Dockerfile")
        or Path(f).name.startswith("docker-compose")
        or Path(f).name == ".dockerignore",
    )
    migrations = _collect(
        index,
        lambda f: "migrations/" in f
        or "prisma/migrations" in f
        or Path(f).name.endswith(".sql"),
    )

    code_pool = index.code_files()
    upload_handlers = sorted(
        {
            match.path
            for match in index.grep(UPLOAD_PATTERN, files=code_pool, max_matches=400)
        }
    )
    auth_candidates = sorted(
        {
            match.path
            for match in index.grep(AUTH_GUARD_PATTERN, files=code_pool, max_matches=600)
        }
    )

    manifest = DiscoveryManifest(
        root=str(loaded.root),
        target_name=loaded.target_name,
        total_files=len(loaded.files),
        analyzed_files=len(loaded.files),
        total_bytes=loaded.total_bytes,
        total_loc=sum(stat.loc for stat in languages),
        languages=languages,
        stacks=stacks,
        databases=databases,
        package_roots=package_roots or ["."],
        entry_points=_entry_points(index),
        route_files=_route_files(index),
        auth_candidates=auth_candidates[:40],
        upload_handlers=upload_handlers[:40],
        test_runners=test_runners,
        test_files=test_files,
        lockfiles=lockfiles,
        env_example_files=env_examples,
        ci_files=ci_files,
        docker_files=docker_files,
        migrations=migrations[:40],
        top_level_dirs=index.top_level(),
        ignored_paths=sorted(loaded.ignored_counts)[:12],
        truncated=loaded.truncated,
    )

    tool_run = ToolRun(
        check_id="discovery.manifest",
        status=ToolRunStatus.OK,
        provenance="STATIC_OBSERVATION",
        detail=(
            f"{len(languages)} languages, {len(stacks)} stack signals, "
            f"{len(manifest.route_files)} route files, {len(test_files)} test files"
        ),
    )
    return manifest, index, tool_run
