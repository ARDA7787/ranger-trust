"""Generate JSON Schemas for warpy's wire and evidence formats from the core Pydantic models.

Run from the repo root:  uv run python docs/formats/generate.py

The schemas are generated, never hand-edited, so they cannot drift from
``warpy.core``. Two shapes have no core model yet (the data receipt and the
evidence export); they are described here from CONTRACTS.md §4 and §6.
"""

import json
from pathlib import Path

from pydantic import BaseModel

from warpy.core.behavior import AnomalyRecord, AnomalyReport
from warpy.core.bundle import PolicyBundle
from warpy.core.claims import GrantClaims, OperationClaims
from warpy.core.evidence import DecisionRecord, Outcome

OUT = Path(__file__).parent


class DataReceipt(BaseModel):
    """Receipt the data boundary returns with every allowed read (CONTRACTS §6), also stored in Outcome.receipt."""

    read_operation_id: str
    parent_operation_id: str
    query_id: str
    dataset: str
    row_count: int
    masked_fields: list[str]
    decided_at: float


class Checkpoint(BaseModel):
    """Signed evidence checkpoint (CONTRACTS §4 POST /v1/evidence/checkpoints)."""

    checkpoint_id: str
    count: int
    head_hash: str
    signed_at: float
    signature: str
    public_key: str


class ExportBundle(BaseModel):
    """Evidence export (CONTRACTS §4 GET /v1/evidence/export): verifiable offline with public_key."""

    tenant: str
    exported_at: float
    records: list[DecisionRecord]
    outcomes: list[Outcome]
    checkpoints: list[Checkpoint]
    public_key: str


SCHEMAS: dict[str, type[BaseModel]] = {
    "grant-token-claims": GrantClaims,
    "operation-credential": OperationClaims,
    "decision-record": DecisionRecord,
    "outcome": Outcome,
    "data-receipt": DataReceipt,
    "policy-bundle": PolicyBundle,
    "export-bundle": ExportBundle,
    "anomaly-report": AnomalyReport,
    "anomaly-record": AnomalyRecord,
}


def main() -> None:
    for name, model in SCHEMAS.items():
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": f"https://github.com/ARDA7787/ranger-trust/docs/formats/{name}.schema.json",
            **model.model_json_schema(),
        }
        path = OUT / f"{name}.schema.json"
        path.write_text(json.dumps(schema, indent=2, sort_keys=False) + "\n")
        print(f"wrote {path.relative_to(OUT.parents[1])}")


if __name__ == "__main__":
    main()
