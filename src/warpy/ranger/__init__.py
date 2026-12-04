"""warpy-ranger: governance as code, compiled for Apache Ranger.

Loads governance.yaml, compiles it into a PolicyBundle (warpy.core.bundle) and into
Ranger policies (agent-tools, agent-data, Trino row filters and masks), shows a
readable plan diff, and syncs/drift-checks a Ranger Admin.
"""
