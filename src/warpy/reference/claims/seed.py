"""Seed data for the claims reference case (CONTRACTS §1).

Two halves:

* ``seed_trino_claims(database_url)`` seeds the PostgreSQL schema that Trino reads
  through Ranger. ``seed_claims_db(path)`` supplies reference business state and
  the independent, opt-in legacy credential exercise.
* ``seed_control(control_url, operator_token, keys)`` registers the scenario in
  warpy-control through its REST API (CONTRACTS §4): tenants, people,
  agents/versions/deployments with their public keys, the claims-system issuer,
  the two boundaries, and the routes (one enforced, one legacy shared-key route).

``Keys.generate()`` makes fresh dev keys at start-up; nothing secret is committed.
All names, phone numbers and emails below are fictional (555 numbers, example.com).
"""

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from sqlalchemy import create_engine, text

from warpy.core.canonical import digest
from warpy.core.tokens import generate_private_key_pem, make_jwks, public_jwk

TENANT = "acme"
OTHER_TENANT = "globex"
CLAIMS_ISSUER = "claims-system"
GATEWAY_BOUNDARY = "gateway-1"
DATA_BOUNDARY = "claims-data-1"
LEGACY_ROUTE_ID = "direct:claims-shared-key"
GATEWAY_ROUTE_ID = "gateway:claims-mcp"

# deployment ID -> (tenant, agent ID, agent name, version ID)
DEPLOYMENTS = {
    "dep-claims-assistant": (TENANT, "claims-assistant", "Claims assistant", "claims-assistant@1"),
    "dep-doc-specialist": (TENANT, "doc-specialist", "Document specialist", "doc-specialist@1"),
    "dep-claim-reader": (TENANT, "claim-reader", "Claim document reader", "claim-reader@1"),
    "dep-globex-bot": (OTHER_TENANT, "globex-bot", "Globex bot", "globex-bot@1"),
}
BOUNDARIES = {GATEWAY_BOUNDARY: "gateway", DATA_BOUNDARY: "data"}

# principal ID -> (tenant, groups)
PEOPLE = {
    "maya": (TENANT, ["claims-adjusters", "claims-quality"]),
    "dev": (TENANT, ["claims-adjusters"]),
    "sam": (TENANT, ["claims-quality"]),
    "gina": (OTHER_TENANT, ["globex-staff"]),
}

CLAIMS = [
    {
        "case_id": "C-184", "claimant_name": "Ana Ruiz", "claimant_phone": "+1-555-0142",
        "claimant_email": "ana.ruiz@example.com", "policy_number": "POL-778120", "amount": 4820.0,
        "status": "open", "description": "Water damage to kitchen ceiling after an upstairs pipe burst.",
    },
    {
        "case_id": "C-185", "claimant_name": "Tomas Okafor", "claimant_phone": "+1-555-0177",
        "claimant_email": "t.okafor@example.com", "policy_number": "POL-778455", "amount": 12650.5,
        "status": "in_review", "description": "Rear-end collision at a junction; bumper and tailgate replaced.",
    },
    {
        "case_id": "C-200", "claimant_name": "Priya Natarajan", "claimant_phone": "+1-555-0109",
        "claimant_email": "priya.n@example.com", "policy_number": "POL-781002", "amount": 3150.0,
        "status": "open", "description": "Laptop and camera stolen from a locked car; police report filed.",
    },
    {
        "case_id": "C-201", "claimant_name": "Liam Chen", "claimant_phone": "+1-555-0190",
        "claimant_email": "liam.chen@example.com", "policy_number": "POL-781377", "amount": 9800.0,
        "status": "new", "description": "Hail damage to roof tiles and gutters after the March storm.",
    },
]

ATTACHMENTS = [
    ("A-1841", "C-184", "plumber-invoice.txt", "Invoice #8812: emergency pipe repair, 2 hours labour, $640."),
    ("A-1842", "C-184", "adjuster-photos.txt", "Photos 1-6: stained ceiling panels, swollen cabinets, wet insulation."),
    ("A-1851", "C-185", "police-report.txt", "Report 24-1187: vehicle B struck vehicle A from behind at low speed."),
    ("A-1852", "C-185", "repair-estimate.txt", "Body shop estimate: bumper, tailgate, sensor recalibration, $12,650.50."),
    ("A-2001", "C-200", "police-report.txt", "Report 24-2210: window forced, laptop and camera taken from rear seat."),
    ("A-2002", "C-200", "receipts.txt", "Purchase receipts: laptop $2,400 (2024), camera $750 (2023)."),
    ("A-2011", "C-201", "roofer-quote.txt", "Quote: replace 140 tiles and two gutter runs, $9,800."),
]

# case ID -> assigned adjuster (None = unassigned)
ASSIGNMENTS = {"C-184": "maya", "C-185": "maya", "C-200": "dev", "C-201": None}

SCHEMA = """
CREATE TABLE IF NOT EXISTS claims (
    case_id TEXT PRIMARY KEY, claimant_name TEXT, claimant_phone TEXT, claimant_email TEXT,
    policy_number TEXT, amount REAL, status TEXT, description TEXT);
CREATE TABLE IF NOT EXISTS attachments (
    attachment_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, filename TEXT, content TEXT);
CREATE TABLE IF NOT EXISTS assignments (case_id TEXT PRIMARY KEY, assignee TEXT);
CREATE TABLE IF NOT EXISTS sent_messages (
    message_id TEXT PRIMARY KEY, case_id TEXT, recipient TEXT, summary TEXT,
    operation_id TEXT, sent_at REAL);
"""


class SeedError(Exception):
    """warpy-control rejected one of the seed registrations."""


@dataclass
class Keys:
    """Dev private keys (PEM) for every deployment, boundary and the claims system."""

    deployments: dict[str, str] = field(default_factory=dict)
    boundaries: dict[str, str] = field(default_factory=dict)
    claims_system: str = ""

    @classmethod
    def generate(cls) -> "Keys":
        return cls(
            deployments={dep: generate_private_key_pem() for dep in DEPLOYMENTS},
            boundaries={boundary: generate_private_key_pem() for boundary in BOUNDARIES},
            claims_system=generate_private_key_pem(),
        )

    def claims_system_jwks(self) -> dict:
        return make_jwks(public_jwk(self.claims_system, CLAIMS_ISSUER))


def seed_claims_db(db_path: str | Path) -> None:
    """Create the claims tables and (re)load the reference rows. Safe to call twice."""
    with sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA)
        columns = list(CLAIMS[0])
        conn.executemany(
            f"INSERT OR REPLACE INTO claims ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})",
            [tuple(claim[c] for c in columns) for claim in CLAIMS],
        )
        conn.executemany("INSERT OR REPLACE INTO attachments VALUES (?, ?, ?, ?)", ATTACHMENTS)
        conn.executemany("INSERT OR REPLACE INTO assignments VALUES (?, ?)", list(ASSIGNMENTS.items()))


def seed_trino_claims(database_url: str) -> None:
    """Populate the claims catalog's PostgreSQL schema and grant access to Trino's connector."""
    engine = create_engine(database_url)
    try:
        with engine.begin() as connection:
            connection.execute(text("CREATE SCHEMA IF NOT EXISTS acme"))
            connection.execute(text(
                "CREATE TABLE IF NOT EXISTS acme.claims (case_id TEXT PRIMARY KEY, claimant_name TEXT, "
                "claimant_phone TEXT, claimant_email TEXT, policy_number TEXT, amount DOUBLE PRECISION, "
                "status TEXT, description TEXT)"
            ))
            connection.execute(text(
                "CREATE TABLE IF NOT EXISTS acme.attachments ("
                "attachment_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, filename TEXT, content TEXT)"
            ))
            connection.execute(text("CREATE TABLE IF NOT EXISTS acme.warpy_policy_probe (marker TEXT NOT NULL)"))
            connection.execute(text(
                "INSERT INTO acme.warpy_policy_probe SELECT 'unmasked Ranger probe' "
                "WHERE NOT EXISTS (SELECT 1 FROM acme.warpy_policy_probe)"
            ))
            connection.execute(text(
                "INSERT INTO acme.claims "
                "(case_id, claimant_name, claimant_phone, claimant_email, policy_number, amount, status, description) "
                "VALUES (:case_id, :claimant_name, :claimant_phone, :claimant_email, "
                ":policy_number, :amount, :status, :description) ON CONFLICT (case_id) DO NOTHING"
            ), CLAIMS)
            connection.execute(text(
                "INSERT INTO acme.attachments (attachment_id, case_id, filename, content) "
                "VALUES (:attachment_id, :case_id, :filename, :content) ON CONFLICT (attachment_id) DO NOTHING"
            ), [dict(zip(("attachment_id", "case_id", "filename", "content"), row, strict=True)) for row in ATTACHMENTS])
            connection.execute(text("GRANT USAGE ON SCHEMA acme TO trino_reader"))
            connection.execute(text("GRANT SELECT ON acme.claims, acme.attachments, acme.warpy_policy_probe TO trino_reader"))
    finally:
        engine.dispose()


def seed_control(
    control_url: str,
    operator_token: str,
    keys: Keys,
    *,
    gateway_url: str = "",
    data_service_url: str = "",
    http: httpx.Client | None = None,
) -> None:
    """Register the whole reference scenario in warpy-control (needs a responder token).

    ``gateway_url`` and ``data_service_url`` go into the route inventory so
    ``warpy routes`` and ``warpy cutover verify`` know where to probe.
    """
    http = http or httpx.Client(timeout=10.0)
    base = control_url.rstrip("/")
    headers = {"Authorization": f"Bearer {operator_token}"}

    def post(path: str, body: dict) -> None:
        response = http.post(f"{base}{path}", json=body, headers=headers)
        if response.status_code >= 300:
            raise SeedError(f"POST {path} failed: {response.status_code} {response.text[:300]}")

    for tenant in (TENANT, OTHER_TENANT):
        post("/v1/tenants", {"id": tenant})
    for person, (tenant, groups) in PEOPLE.items():
        post("/v1/principals", {"id": person, "tenant": tenant, "kind": "person", "groups": groups, "status": "active"})
    for deployment_id, (tenant, agent_id, name, version_id) in DEPLOYMENTS.items():
        post("/v1/agents", {"id": agent_id, "tenant": tenant, "name": name, "owner": "platform-team"})
        post(f"/v1/agents/{agent_id}/versions", {"id": version_id, "digest": digest({"agent": agent_id, "version": version_id})})
        jwk = public_jwk(keys.deployments[deployment_id], deployment_id)
        post("/v1/deployments", {"id": deployment_id, "tenant": tenant, "agent_id": agent_id, "version_id": version_id, "jwk": jwk})
    post("/v1/issuers", {"id": CLAIMS_ISSUER, "tenant": TENANT, "jwks": keys.claims_system_jwks()})
    for boundary_id, kind in BOUNDARIES.items():
        post("/v1/boundaries", {"id": boundary_id, "kind": kind, "jwk": public_jwk(keys.boundaries[boundary_id], boundary_id)})
    post("/v1/routes", {
        "id": GATEWAY_ROUTE_ID, "tenant": TENANT, "kind": "gateway", "target": f"{gateway_url}/mcp/claims",
        "credential": "warpy-grant", "coverage": "enforced",
        "evidence": f"every call decided and recorded by {GATEWAY_BOUNDARY}; reads by {DATA_BOUNDARY}",
    })
    post("/v1/routes", {
        "id": LEGACY_ROUTE_ID, "tenant": TENANT, "kind": "direct", "target": f"{data_service_url}/legacy/claims/C-184",
        "credential": "claims-shared-key", "coverage": "unknown",
        "evidence": "shared API key: calls cannot be attributed to a person, purpose or grant; retire at cutover",
    })
