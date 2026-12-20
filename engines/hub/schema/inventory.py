"""Record exact fresh/upgrade differences and their fixture provenance.

Lazy/optional family DDL itself is captured in `lazy-v51.json` by
`lockstep.py --capture-lazy`; this inventory records their snapshot differences
from the lazy fixture just like any other upgrade layout.
"""

import json
import pathlib
import runpy
import tempfile

root = pathlib.Path(__file__).resolve().parents[3]
module = runpy.run_path(str(root / "engines/hub/schema/lockstep.py"))
with tempfile.TemporaryDirectory() as d:
    snapshots = {name: module["snapshot"](c) for name, c in module["databases"](pathlib.Path(d))}
fresh = snapshots.pop("fresh")
inventory = {}
for source, snap in snapshots.items():
    for kind in ["tables", "triggers"]:
        for name, value in snap[kind].items():
            if value == fresh[kind].get(name):
                continue
            entries = inventory.setdefault(name, [])
            fields = (
                {
                    k: {"fresh": fresh[kind].get(name, {}).get(k), "upgraded": v}
                    for k, v in value.items()
                    if fresh[kind].get(name, {}).get(k) != v
                }
                if kind == "tables"
                else {"ddl": value}
            )
            for entry in entries:
                if entry["differences"] == fields:
                    entry["sources"].append(source)
                    break
            else:
                entries.append({"sources": [source], "differences": fields})
# Record convergence for the required findings family as well as differences.
for name in ("fleet_findings", "fleet_finding_grants"):
    inventory.setdefault(name, [{"sources": ["fresh", *snapshots], "differences": {}}])
inventory.setdefault(
    "fleet_master_roster_revisions", [{"sources": ["fresh", "master-roster-after"], "differences": {}}]
)
for source, name, value in module["repair_variants"](pathlib.Path(d)):
    fresh_table = fresh["tables"].get(name)
    if value == fresh_table:
        continue
    entries = inventory.setdefault(name, [])
    fields = {
        k: {"fresh": fresh_table.get(k) if fresh_table else None, "upgraded": v}
        for k, v in value.items()
        if (fresh_table or {}).get(k) != v
    }
    for entry in entries:
        if entry["differences"] == fields:
            entry["sources"].append(source)
            break
    else:
        entries.append({"sources": [source], "differences": fields})
(root / "engines/hub/schema/variant-inventory.json").write_text(
    json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
for name, entries in inventory.items():
    print(name, len(entries), sorted(set(k for e in entries for k in e["differences"])))
