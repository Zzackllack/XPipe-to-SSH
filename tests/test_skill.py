"""Keep the published Agent Skill valid and in sync with its references."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "skills" / "xpipe-to-ssh"
SKILL_FILE = SKILL_DIR / "SKILL.md"
NAME_PATTERN = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
MARKDOWN_LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


def split_frontmatter(text: str) -> tuple[dict[str, object], str]:
    """Parse the YAML frontmatter and return it alongside the Markdown body."""
    if not text.startswith("---\n"):
        raise AssertionError("SKILL.md must start with a YAML frontmatter block")
    end = text.find("\n---\n", 4)
    if end == -1:
        raise AssertionError("SKILL.md frontmatter is missing its closing delimiter")
    raw = text[4:end]
    parsed = yaml.safe_load(raw)
    if not isinstance(parsed, dict):
        raise AssertionError("SKILL.md frontmatter must be a mapping")
    return parsed, text[end + len("\n---\n") :]


class SkillTests(unittest.TestCase):
    def test_frontmatter_matches_agent_skills_spec(self) -> None:
        frontmatter, _ = split_frontmatter(SKILL_FILE.read_text(encoding="utf-8"))
        allowed = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
        self.assertLessEqual(set(frontmatter), allowed)
        self.assertIn("name", frontmatter)
        self.assertIn("description", frontmatter)
        name = frontmatter.get("name")
        description = frontmatter.get("description")
        self.assertEqual(name, SKILL_DIR.name)
        self.assertIsInstance(name, str)
        assert isinstance(name, str)
        self.assertLessEqual(len(name), 64)
        self.assertRegex(name, NAME_PATTERN)
        self.assertIsInstance(description, str)
        assert isinstance(description, str)
        self.assertTrue(description.strip())
        self.assertLessEqual(len(description), 1024)
        if "compatibility" in frontmatter:
            compatibility = frontmatter["compatibility"]
            self.assertIsInstance(compatibility, str)
            assert isinstance(compatibility, str)
            self.assertLessEqual(len(compatibility), 500)
        if "metadata" in frontmatter:
            metadata = frontmatter["metadata"]
            self.assertIsInstance(metadata, dict)
            assert isinstance(metadata, dict)
            for key, value in metadata.items():
                self.assertIsInstance(key, str)
                self.assertIsInstance(value, str)

    def test_referenced_files_exist_one_level_deep(self) -> None:
        _, body = split_frontmatter(SKILL_FILE.read_text(encoding="utf-8"))
        links = MARKDOWN_LINK.findall(body)
        self.assertIn("references/cli-reference.md", links)
        for link in links:
            if "://" in link or link.startswith("#"):
                continue
            target = (SKILL_DIR / link).resolve()
            self.assertTrue(target.is_file(), f"missing skill reference: {link}")
            self.assertTrue(
                target.is_relative_to(SKILL_DIR.resolve()), f"reference escapes skill: {link}"
            )
        self.assertEqual(
            [
                path.relative_to(SKILL_DIR).as_posix()
                for path in SKILL_DIR.rglob("*")
                if path.is_file()
            ],
            ["SKILL.md", "references/cli-reference.md"],
        )


if __name__ == "__main__":
    unittest.main()
