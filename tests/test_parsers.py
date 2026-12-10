import json
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from depcairn_core.parsers import (
    parse_dockerfile,
    parse_package_json,
    parse_pyproject_toml,
    parse_requirements_txt,
)


class TestParsers(unittest.TestCase):
    def test_requirements_empty_comments_and_duplicates(self):
        raw = """
        # comment only
        -r base.txt
        --index-url https://pypi.org/simple
        Jinja2==2.4.1  # pinned
        jinja2==2.4.1
        requests>=2.31.0
        flask
        """
        deps = parse_requirements_txt(raw)
        self.assertEqual(len(deps), 3)
        self.assertEqual(deps[0].name, "jinja2")
        self.assertEqual(deps[0].version, "2.4.1")
        self.assertTrue(deps[0].pinned)

        self.assertEqual(deps[1].name, "requests")
        self.assertEqual(deps[1].version, "2.31.0")
        self.assertFalse(deps[1].pinned)

        self.assertEqual(deps[2].name, "flask")
        self.assertIsNone(deps[2].version)
        self.assertFalse(deps[2].pinned)
        self.assertEqual(parse_requirements_txt(""), [])

    def test_package_json_semver_local_refs_and_invalid_json(self):
        raw = """
        {
          "dependencies": {
            "lodash": "4.17.15",
            "axios": "^0.21.0",
            "wildcard-pkg": "*",
            "local-pkg": "file:../local",
            "git-pkg": "git+https://github.com/org/repo.git"
          },
          "devDependencies": {
            "minimist": "~1.2.0"
          }
        }
        """
        deps = parse_package_json(raw)
        by_name = {d.name: d for d in deps}
        self.assertNotIn("local-pkg", by_name)
        self.assertNotIn("git-pkg", by_name)
        self.assertTrue(by_name["lodash"].pinned)
        self.assertEqual(by_name["lodash"].version, "4.17.15")
        self.assertFalse(by_name["axios"].pinned)
        self.assertEqual(by_name["axios"].version, "0.21.0")
        self.assertIsNone(by_name["wildcard-pkg"].version)
        self.assertEqual(by_name["minimist"].version, "1.2.0")

        self.assertEqual(parse_package_json("   "), [])
        with self.assertRaises(json.JSONDecodeError):
            parse_package_json("{bad json")

    def test_dockerfile_multistage_platform_digest_and_latest(self):
        raw = """
        ARG BASE_IMG=python:3.12-slim
        FROM $BASE_IMG AS arg_stage
        FROM --platform=linux/amd64 python:3.8-slim AS builder
        RUN pip install flask
        FROM builder AS middle
        FROM scratch
        FROM node:16-alpine@sha256:abcdef123456
        FROM nginx
        """
        images = parse_dockerfile(raw)
        self.assertEqual(len(images), 3)

        self.assertEqual(images[0].product, "python")
        self.assertEqual(images[0].cycle, "3.8")
        self.assertFalse(images[0].is_latest)

        self.assertEqual(images[1].product, "nodejs")
        self.assertEqual(images[1].cycle, "16")
        self.assertFalse(images[1].is_latest)

        self.assertEqual(images[2].product, "nginx")
        self.assertTrue(images[2].is_latest)

    def test_pyproject_toml_pep621_poetry_and_errors(self):
        raw = """
        [project]
        name = "demo"
        dependencies = [
          "Flask>=3.0.0",
          "requests==2.19.0",
        ]

        [tool.poetry.dependencies]
        python = "^3.12"
        pyyaml = { version = "^5.3" }
        jinja2 = "2.4.1"
        """
        deps = parse_pyproject_toml(raw)
        by_name = {d.name: d for d in deps}
        self.assertNotIn("python", by_name)
        self.assertEqual(by_name["requests"].version, "2.19.0")
        self.assertTrue(by_name["requests"].pinned)
        self.assertEqual(by_name["flask"].version, "3.0.0")
        self.assertFalse(by_name["flask"].pinned)
        self.assertEqual(by_name["pyyaml"].version, "5.3")
        self.assertEqual(by_name["jinja2"].version, "2.4.1")
        self.assertTrue(by_name["jinja2"].pinned)

        self.assertEqual(parse_pyproject_toml("   "), [])
        with self.assertRaises(tomllib.TOMLDecodeError):
            parse_pyproject_toml("[project\nbad =")


if __name__ == "__main__":
    unittest.main()
