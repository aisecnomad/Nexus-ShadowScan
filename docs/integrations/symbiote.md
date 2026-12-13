# SymBiote (AgentBOM) integration

[Nexus SymBiote](https://github.com/aisecnomad/Nexus-Symbiote) describes one
agent as a bill of materials: the MCP servers, models, instructions, retrieval
sources, A2A cards and other components the agent is assembled from. ShadowScan
uses AgentBOM 0.1 for approved inventory. For native SymBiote 1.2.0 files,
use the [offline tool comparison](#compare-native-mcp-fingerprints) or export a
reviewed project to a [scoped inventory](#the-other-direction).

| Question | Tool |
|---|---|
| What agents exist across the estate, who owns them, are they inventoried? | ShadowScan |
| What exactly is *this* agent made of and permitted to do, and what evidence records it? | SymBiote |

## Compatibility

The [two-product workflow](https://github.com/aisecnomad/Nexus-ShadowScan/blob/main/.github/workflows/symbiote-interop.yml)
pins Nexus SymBiote 0.3.0 at
[`76c28beb`](https://github.com/aisecnomad/Nexus-Symbiote/tree/76c28bebd417f8ea55000740bf7dd1e762b40a1a).
The two CLIs run in separate environments with their own hash-locked dependencies.
The test uses a synthetic local project and a tool list. It checks project-only
approval, direct discovery import and verification, and the native MCP comparison
for unchanged and changed definitions. It runs on Thursdays and on manual dispatch.
To run it from a development checkout with that companion installed separately,
set `SHADOWSCAN_SYMBIOTE_BIN` to the absolute path of its trusted
`nexus-symbiote` executable and run `python -m pytest -q tests/test_symbiote_interop.py`.
Without this environment variable only the cross-product test skips.

ShadowScan accepts AgentBOM documents with `specVersion: "0.1"` and no other
version. That is the format of the test fixture
`tests/fixtures/symbiote/agentbom.claims-assistant.json`, whose `producer`
field names `symbiote` version 0.1.0: a Merkle-committed bill of materials with
per-claim assurance and tool-descriptor digests.

The checked commit does not write that format. Its `scan` and
`import-shadowscan` commands write a native AIBOM document
(`metadata.spec_version: "1.2.0"` with `components` and `dependencies` lists)
or a CycloneDX, SPDX or SARIF export. None of these has the top-level
`specVersion`, `snapshot` and `subject` fields of an AgentBOM 0.1 document.
`--inventory` refuses such a file with an inventory validation error (exit 1);
it never reads it as an empty inventory. Keep discovery reports, native files and sanctioned inventory in separate directories.

## AgentBOM documents as inventory

Importing an AgentBOM is an explicit **operator trust decision**, like importing
a Capability Card. Verify the document with the SymBiote build that produced it
(the checked commit has no reader or verifier for AgentBOM 0.1, so a document's
provenance rests on the producing build and on your review) and review the
subject identities before passing its JSON (or a directory of
documents) to `--inventory`. A seal or producer claim alone never approves an
agent:

```bash
shadowscan inventory check boms/      # structural check of AgentBOM 0.1 documents
shadowscan scan -c shadowscan.yaml --inventory boms/
```

Here `boms/` holds AgentBOM 0.1 documents. Older Nexus AIBOM documents and the
native AIBOM that `nexus-symbiote scan` writes are different formats (see
[Compatibility](#compatibility)).

Keep one document per subject in the directory you pass. Two snapshots of the
same agent (serial 1 and serial 2 kept side by side) load as two entries with
identical bindings; the matcher reports their resource as ambiguous and neither
entry approves it. Remove superseded snapshots before scanning.

A document carrying at least two of the top-level `specVersion`, `snapshot`
and `subject` fields is read as an AgentBOM. All three are required, with
`specVersion: "0.1"`, and the validation error names a missing one. A
Capability Card (`metadata` without `agents`) with only two of them keeps the
card shape. A valid document contributes **one entry: the subject agent**. An
AgentBOM's `agents` list contains its own entity records, not inventory
entries. The mapping, implemented in `shadowscan/agentbom.py`:

| Inventory field | AgentBOM source |
|---|---|
| `agent_id`, `name`, `names` | `subject` and its agent entity |
| `owner` | the agent's `ownerRef` party |
| `autonomy_level` | the `automationLevel` claim, via the table below |
| `resources` | complete `k8s:<cluster>/<namespace>/<kind>/<name>` deployment identities, subject external refs and A2A card URL; all matched literally |
| `frameworks` | the agent's declared framework (`framework.<name>`, with the name lowercased) |
| `card` | provenance: spec version, snapshot id/digest/serial, `verification: not-verified`, descriptive `component_resources` and `workload_uids`, and `tool_pins` ([pinned tool digests](#pinned-tool-digests)) |

The loader checks consumed object/list types, bounded collection sizes, unique
entity IDs, subject membership and snapshot subject/digest/serial/id consistency.
Malformed fields raise an inventory validation error. A missing cluster, namespace,
kind or workload name does not generate a guessed Kubernetes identity. Generated
resource bindings escape glob metacharacters, so a URL containing `*`, `?` or `[`
cannot approve another resource.

Tool-server endpoints and package purls describe dependencies, including shared
and floating components. They stay in `card.component_resources`; they never
inherit the subject's sanctioned status, owner or autonomy. Bare workload UIDs
stay in `card.workload_uids`. Subject names remain review suggestions.

Structural checks do **not** recompute the Merkle tree, authenticate a signer or
verify approval, expiry or deployment acceptance. `card.verification` explicitly
remains `not-verified`, even when snapshot and Merkle headers agree. Supply-chain
verification remains SymBiote's responsibility.

Only a `present` automation claim supplies a declared level. The producer
schema defaults an omitted claim state to `present`; explicit `unknown` and
`absent-verified` claims supply no level, and malformed claim states or values
fail validation. Unknown never counts as low.

## Pinned tool digests

An AgentBOM 0.1 tool can pin a digest of its definition (`tools[].digest`, with
an `algorithm`, a `value` and a `status`). The loader keeps each pin in the
entry's `card.tool_pins` with the tool's name and its server's name and
endpoint. A scan then compares it with the definition the `endpoint.mcp`
connector observes for that server and tool, and records the result in the
finding's `metadata.tool_pin`. A served definition that differs from its pin
carries the tag `tool-definition-drift`, so a tool rewritten after approval is
flagged by one scan, without an earlier report to compare against
([pinned tool definitions](../connectors/endpoint.md#pinned-tool-definitions)
has the statuses and the matching rule).

ShadowScan computes one digest profile, `rfc8785-jcs-v2`: the tool fingerprint
that SymBiote records as `definition_hash` with `definition_hash_version` in its
native AIBOM. The fingerprint was checked against SymBiote's own
`hash_tool_definition` at commit
[`c64451d`](https://github.com/aisecnomad/Nexus-Symbiote/tree/c64451dc7d52b5120e4dd2977faab733ac114bb6)
on nine descriptors, and those digests are the test vectors in
`tests/unit/test_tool_pins.py`. Pins under other algorithms, including the
fixture's `tooldef/v1`, prevent a `match` verdict. A confirmed difference
against any comparable pin still produces `mismatch`.

What this does not do:

- A pin approves nothing. A tool is shadow with or without a matching digest.
- A malformed pin (a digest that is not `sha256:` and 64 lowercase hexadecimal
  digits, a missing algorithm or tool name, a server that is not among the
  document's `toolServers`) fails inventory validation (exit 1).
- The in-scan comparison uses only AgentBOM 0.1 pins. For a native SymBiote
  baseline, run the separate check below.
- The comparison covers the offline MCP tool-list export. MCP registrations
  found in source code carry no fingerprint and are not compared.

## Compare native MCP fingerprints

Use a reviewed, independently authenticated native inventory from
`nexus-symbiote scan`. Obtain its exact file SHA-256 (64 lowercase hex digits)
from the trusted review record. Keep that value outside the scanned project.
Generate a fresh, unfiltered tool-list report for the same scope. From a
ShadowScan source checkout with dependencies installed, run

```bash
shadowscan run endpoint.mcp --set input=tools.json --format json -o observed.json
python -m tools.interop reviewed.json observed.json --baseline-sha256 "$REVIEWED_SHA256"
```

`tools.interop` is repository tooling. It reads the two files locally and
prints one `shadowscan.symbiote-tool-comparison/v1` JSON object. It never loads
the native file as approvals or changes a finding. Check the exit code before
interpreting counts.

| Exit | Meaning |
|---|---|
| 0 | Every named definition in both files has the same `rfc8785-jcs-v2` digest. |
| 2 | A complete comparison found changed or additional definitions. |
| 3 | A pinned tool was unobserved, inputs were unreadable or the comparison was unsupported or incomplete. |

On a comparison, `changed_findings` and `added_findings` contain zero-based
positions in the report's `findings` array. `unobserved_components` points into
the pinned file's `components`. A missing observation takes precedence over exit
2 and does not prove removal. The file hashes bind the positions to exact bytes.

The supported profile requires a native 1.2.0 repository scan with complete MCP
collection, no reported scan failures, and a nonempty set of statically declared
tools on every MCP server. It checks both directions of the tool references and
the corresponding `provides-tool` edges. Server and tool names are literal,
case-sensitive ASCII letters, digits, dots, underscores or hyphens (1–128
characters). Names must be unique per scope. URLs and redacted identifiers cannot
bind tools. Only the original `definition_hash` is compared. The check accepts
one complete `endpoint.mcp` report with no warnings or omissions and at most
500 tools. Input limits are 8 MiB for the baseline, 10,000 components and
64 MiB for the report. Unsupported profiles and missing fingerprints exit 3.

The check covers descriptor equality for these two inputs only. Independently
verify the producer, coverage, freshness and association between each exported
server name and its actual endpoint. A matching digest cannot establish those
facts, grant access or establish runtime behaviour.

## Autonomy vocabulary

AgentBOM 0.1 records autonomy on the ISO/IEC 22989 ladder (the SPDX 3.1
`isoAutomationLevel` names); ShadowScan uses L0–L5
([autonomy tiers](../concepts/autonomy.md)):

| `isoAutomationLevel` | ShadowScan level |
|---|---|
| `notAutomated` | L0 chatbot |
| `assistiveAutomation` | L1 copilot |
| `partialAutomation` | L2 supervised |
| `conditionalAutomation` | L3 semi-autonomous |
| `highAutomation` | L4 high-autonomy |
| `fullAutomation`, `autonomous` | L5 fully-autonomous |

As with Capability Cards, the declared level is compared against the scan's
observed floor; a declaration never lowers an observed level.

## Related

The outbound path, exporting a *scan* as CycloneDX for BOM pipelines, is
[`--format cyclonedx`](../operations/ai-bom.md) and is unchanged by this
integration.

## The other direction

ShadowScan reports reach SymBiote through `nexus-symbiote import-shadowscan`.
For a ShadowScan native JSON report, the two CLI commands are

```bash
nexus-symbiote import-shadowscan shadowscan.json -o imported.json --report-only
nexus-symbiote verify-discovery imported.json shadowscan.json --projection
```

Use a new output path. A direct import stays partial even when the source
report completed. The second command compares the report bytes and rebuilds
the direct import. To verify the producer, supply the report bundle, expected
signer and issuer using the companion's
[discovery verification guide](https://github.com/aisecnomad/Nexus-Symbiote/blob/76c28bebd417f8ea55000740bf7dd1e762b40a1a/docs/shadowscan-integration.md).
The isolated test explicitly allows unsigned synthetic discovery and checks
that assurance remains unverified. CI normally requires verified discovery.

To send a reviewed repository agent in the other direction, export a simple
list from the approved baseline. Choose the exact resource that the ShadowScan
project finding uses, such as `github:acme/support-triager` for a GitHub scan.

```bash
nexus-symbiote export-inventory reviewed.json --format shadowscan-simple \
  --resource-prefix github:acme/support-triager -o approved.json
shadowscan inventory check approved.json
```

The export binds a single `code` surface, `project` observation. MCP
configurations and nested projects remain separate. It carries no tool pins
or autonomy level. Review and authenticate the exported file before giving it
to `--inventory`, and keep it out of the scanned checkout. See the
[export contract](https://github.com/aisecnomad/Nexus-Symbiote/blob/76c28bebd417f8ea55000740bf7dd1e762b40a1a/docs/shadowscan-inventory-export.md).

## Drift classes side by side

`shadowscan diff` compares two scan reports and `nexus-symbiote diff` compares
two inventories, so neither replaces the other. Where both report the same kind
of change, the classes line up as follows. The companion's ratings are those of
its [drift gate guide](https://github.com/aisecnomad/Nexus-Symbiote/blob/c64451dc7d52b5120e4dd2977faab733ac114bb6/docs/drift-gate.md)
at commit `c64451d`; ShadowScan's classes are in [drift](../operations/drift.md).

| `shadowscan diff` class and field | `nexus-symbiote diff` change | Companion rating |
|---|---|---|
| `inventory`: a new finding | Component added | at least medium |
| `inventory`: a resolved finding (drift, not adverse) | Component removed | high for MCP servers, tools and models; medium otherwise |
| `capability`: `metadata.tool_definition_sha256` changed, or tag `tool-definition-drift` added | Tool definition, input schema, description or annotations changed | critical |
| `capability`: `permissions`, `capabilities`, `model_providers` or `models` gained an item | Security field changed (capabilities, authorizations, provider and others) | high |
| `autonomy`: the observed floor or ceiling rose | Declared autonomy level changed | high |
| `coverage`: the comparison is incomplete (always exit 3) | Coverage regressed | see the companion's guide |

Two rows differ in what they measure. ShadowScan's `autonomy` class compares
the interval a scan observes, and the companion compares the level `agent.yaml`
declares. ShadowScan's `governance` class (`owner`, `shadow`, `registry_match`
and registry reconciliation) has no counterpart in the companion's table. The
mapping is for reading the two reports together; neither tool reads the other's
comparison.

## Remaining limits

The native comparison is a separate check. A native AIBOM alone cannot act
as a sanctioned inventory for an ordinary scan. MCP tool registrations in
source code still have no definition fingerprint. See
[#334](https://github.com/aisecnomad/Nexus-ShadowScan/issues/334).
