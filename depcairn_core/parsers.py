from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass

from packaging.requirements import InvalidRequirement, Requirement


@dataclass(frozen=True)
class ParsedDependency:
    ecosystem: str
    name: str
    version: str | None
    raw_spec: str
    pinned: bool


@dataclass(frozen=True)
class ParsedBaseImage:
    raw_image: str
    product: str
    cycle: str | None
    tag: str
    is_latest: bool


_IMAGE_PRODUCT_MAP = {
    "python": "python",
    "node": "nodejs",
    "nodejs": "nodejs",
    "alpine": "alpine",
    "debian": "debian",
    "ubuntu": "ubuntu",
    "nginx": "nginx",
    "postgres": "postgresql",
    "postgresql": "postgresql",
    "redis": "redis",
}

_SEMVER_PREFIX_RE = re.compile(r"^[~^=v]+")
_VERSION_RE = re.compile(r"(\d+(?:\.\d+){0,2})")
_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([^\s]+))?",
    re.IGNORECASE,
)


def _extract_req_entry(line: str) -> ParsedDependency | None:
    try:
        req = Requirement(line)
    except InvalidRequirement:
        return None

    exact_version: str | None = None
    pinned = False
    for spec in req.specifier:
        if spec.operator in {"==", "==="}:
            exact_version = spec.version
            pinned = True
            break
    if exact_version is None:
        for spec in req.specifier:
            match = _VERSION_RE.search(spec.version)
            if match:
                exact_version = match.group(1)
                break

    return ParsedDependency(
        ecosystem="PyPI",
        name=req.name.lower(),
        version=exact_version,
        raw_spec=line,
        pinned=pinned,
    )


def parse_requirements_txt(content: str) -> list[ParsedDependency]:
    dependencies: list[ParsedDependency] = []
    seen: set[tuple[str, str]] = set()
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        dep = _extract_req_entry(line)
        if dep is None:
            continue
        pkg_key = (dep.name, dep.version or "")
        if pkg_key in seen:
            continue
        seen.add(pkg_key)
        dependencies.append(dep)
    return dependencies


def parse_pyproject_toml(content: str) -> list[ParsedDependency]:
    """Parse PEP 621 [project.dependencies] and [tool.poetry.dependencies] from pyproject.toml."""
    if not content.strip():
        return []
    data = tomllib.loads(content)
    dependencies: list[ParsedDependency] = []
    seen: set[tuple[str, str]] = set()

    project_deps = data.get("project", {}).get("dependencies", [])
    if isinstance(project_deps, list):
        for entry in project_deps:
            if not isinstance(entry, str) or not entry.strip():
                continue
            dep = _extract_req_entry(entry.strip())
            if dep is None:
                continue
            pkg_key = (dep.name, dep.version or "")
            if pkg_key not in seen:
                seen.add(pkg_key)
                dependencies.append(dep)

    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    if isinstance(poetry_deps, dict):
        for name, spec in poetry_deps.items():
            if not isinstance(name, str) or name.lower() == "python":
                continue
            ver_str = spec.get("version", "") if isinstance(spec, dict) else (spec if isinstance(spec, str) else "")
            ver_str = ver_str.strip()
            cleaned = _SEMVER_PREFIX_RE.sub("", ver_str)
            m = _VERSION_RE.search(cleaned)
            version = m.group(1) if m else None
            pinned = bool(re.fullmatch(r"(?:==)?\d+(?:\.\d+){1,2}", ver_str))
            pkg_key = (name.lower(), version or "")
            if pkg_key not in seen:
                seen.add(pkg_key)
                dependencies.append(
                    ParsedDependency(
                        ecosystem="PyPI",
                        name=name.lower(),
                        version=version,
                        raw_spec=f"{name}{ver_str}" if ver_str else name,
                        pinned=pinned,
                    )
                )

    return dependencies


def parse_package_json(content: str) -> list[ParsedDependency]:
    if not content.strip():
        return []
    data = json.loads(content)
    if not isinstance(data, dict):
        raise ValueError("package.json root must be a JSON object.")  # noqa: TRY004

    merged: dict[str, str] = {}
    for section in ("dependencies", "devDependencies"):
        block = data.get(section)
        if isinstance(block, dict):
            for name, spec in block.items():
                if isinstance(name, str) and isinstance(spec, str):
                    merged[name] = spec.strip()

    dependencies: list[ParsedDependency] = []
    for name, ver_spec in merged.items():
        lower_spec = ver_spec.lower()
        if lower_spec.startswith(("file:", "workspace:", "git+", "http://", "https://", "link:")):
            continue

        is_exact = bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?", ver_spec))
        if lower_spec in {"*", "latest", "x", ""}:
            version = None
            is_exact = False
        else:
            cleaned = _SEMVER_PREFIX_RE.sub("", ver_spec)
            m = _VERSION_RE.search(cleaned)
            version = m.group(1) if m else None

        dependencies.append(
            ParsedDependency(
                ecosystem="npm",
                name=name,
                version=version,
                raw_spec=ver_spec,
                pinned=is_exact,
            )
        )
    return dependencies


def _extract_cycle(product: str, tag: str) -> str | None:
    if product in {"nodejs", "postgresql"}:
        m = re.match(r"^(\d+)", tag)
        return m.group(1) if m else None
    if product in {"ubuntu", "debian", "alpine", "python", "nginx", "redis"}:
        m = re.match(r"^(\d+\.\d+)", tag)
        if m:
            return m.group(1)
        m_single = re.match(r"^(\d+)", tag)
        return m_single.group(1) if m_single else None
    return None


def parse_dockerfile(content: str) -> list[ParsedBaseImage]:
    images: list[ParsedBaseImage] = []
    aliases: set[str] = set()

    for line in content.splitlines():
        match = _FROM_RE.match(line)
        if not match:
            continue
        image_ref = match.group(1).strip()
        stage_alias = match.group(2).strip().lower() if match.group(2) else None
        ref_lower = image_ref.lower()

        # Multi-stage builds can reference an earlier alias or scratch; skip those from EOL checks.
        if ref_lower == "scratch" or ref_lower in aliases or ref_lower.startswith("$"):
            if stage_alias:
                aliases.add(stage_alias)
            continue
        if stage_alias:
            aliases.add(stage_alias)

        no_digest = image_ref.split("@", 1)[0]
        if ":" in no_digest.rsplit("/", 1)[-1]:
            repo_part, tag = no_digest.rsplit(":", 1)
            is_latest = tag.lower() == "latest"
        else:
            repo_part = no_digest
            tag = "latest"
            is_latest = True
        short = repo_part.rsplit("/", 1)[-1].lower()
        product = _IMAGE_PRODUCT_MAP.get(short, short)
        cycle = None if is_latest else _extract_cycle(product, tag)
        images.append(
            ParsedBaseImage(
                raw_image=image_ref,
                product=product,
                cycle=cycle,
                tag=tag,
                is_latest=is_latest,
            )
        )
    return images
