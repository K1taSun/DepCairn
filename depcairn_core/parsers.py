from __future__ import annotations

import json
import re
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
_FROM_RE = re.compile(r"^\s*FROM\s+([^\s]+)(?:\s+AS\s+([^\s]+))?", re.IGNORECASE)


def parse_requirements_txt(content: str) -> list[ParsedDependency]:
    dependencies: list[ParsedDependency] = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement:
            continue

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

        dependencies.append(
            ParsedDependency(
                ecosystem="PyPI",
                name=req.name.lower(),
                version=exact_version,
                raw_spec=line,
                pinned=pinned,
            )
        )
    return dependencies


def parse_package_json(content: str) -> list[ParsedDependency]:
    if not content.strip():
        return []
    data = json.loads(content)
    if not isinstance(data, dict):
        raise ValueError("package.json root must be a JSON object.")

    merged: dict[str, str] = {}
    for section in ("dependencies", "devDependencies"):
        block = data.get(section)
        if isinstance(block, dict):
            for name, spec in block.items():
                if isinstance(name, str) and isinstance(spec, str):
                    merged[name] = spec.strip()

    dependencies: list[ParsedDependency] = []
    for name, ver_spec in merged.items():
        cleaned = _SEMVER_PREFIX_RE.sub("", ver_spec)
        m = _VERSION_RE.search(cleaned)
        version = m.group(1) if m else None
        is_exact = bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?", ver_spec))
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
    for line in content.splitlines():
        match = _FROM_RE.match(line)
        if not match:
            continue
        image_ref = match.group(1).strip()
        if ":" in image_ref.rsplit("/", 1)[-1]:
            repo_part, tag = image_ref.rsplit(":", 1)
            is_latest = tag.lower() == "latest"
        else:
            repo_part = image_ref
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
