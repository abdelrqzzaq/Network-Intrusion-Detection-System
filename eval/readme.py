"""Copies results into the README, so its numbers can't drift from the evaluation."""
from pathlib import Path


def fill_readme(name, text):
    """Replace the part of the README between two markers."""
    readme = Path(__file__).parent.parent / "README.md"
    before, rest = readme.read_text(encoding="utf-8").split(f"<!-- {name} -->\n")
    after = rest.split(f"<!-- end {name} -->")[1]
    readme.write_text(f"{before}<!-- {name} -->\n{text}\n<!-- end {name} -->{after}", encoding="utf-8", newline="\n")
