"""The committed JSON Schemas in docs/formats must match the core models (rerun generate.py if this fails)."""

import importlib.util
import json
from pathlib import Path

FORMATS = Path(__file__).parents[2] / "docs/formats"


def load_generator():
    spec = importlib.util.spec_from_file_location("formats_generate", FORMATS / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_schemas_are_up_to_date():
    generator = load_generator()
    for name, model in generator.SCHEMAS.items():
        committed = json.loads((FORMATS / f"{name}.schema.json").read_text())
        assert committed["$schema"].endswith("2020-12/schema")
        committed.pop("$schema"), committed.pop("$id")
        assert committed == model.model_json_schema(), f"{name}.schema.json is stale: run docs/formats/generate.py"
