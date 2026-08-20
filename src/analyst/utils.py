"""Shared helpers."""

import json
from pathlib import Path
from typing import Any, List

import yaml
from box import ConfigBox


def read_yaml(path: Any) -> ConfigBox:
    with open(Path(path), "r", encoding="utf-8") as f:
        return ConfigBox(yaml.safe_load(f))


def create_directories(paths: List[Any]) -> None:
    for p in paths:
        Path(p).mkdir(parents=True, exist_ok=True)


def save_json(path: Any, data: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


def load_json(path: Any) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_jsonl(path: Any) -> List[dict]:
    rows = []
    for lineno, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        raw = raw.strip()
        if not raw or raw.startswith("//"):
            continue
        try:
            rows.append(json.loads(raw))
        except json.JSONDecodeError as e:
            raise ValueError(f"{path}:{lineno} is not valid JSON: {e}") from e
    return rows
