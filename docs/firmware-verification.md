# Firmware claim and evidence verification

This flow is a firmware-oriented verification boundary beside ARTEX's existing
HTTP finding verification. It prevents one confirmed observation from being
expanded into a stronger conclusion than the evidence supports.

For example, a confirmed stack-buffer write does not by itself confirm command
execution or RCE. A private key that matches a certificate proves control of
that key, not that clients trust the corresponding CA. Static configuration may
explain a route, but it does not prove that an external entry point is
reachable.

## Claims

Each firmware finding has one or more versioned claims. A claim has a fixed
kind:

| Kind | What it asserts | Confirmation requirement |
| --- | --- | --- |
| `defect_exists` | The defect is present in the analyzed artifact | Static analysis, a passed cryptographic check, or laboratory execution |
| `trigger_condition` | The inputs and state needed to reach the defect | Static analysis, a passed cryptographic check, or laboratory execution |
| `entrypoint_reachable` | An untrusted entry point can reach the claimed path | Laboratory execution |
| `demonstrated_impact` | A specific security impact was observed | Laboratory execution |

The Claim text must state the narrow proposition being verified. Put
preconditions such as "requires an authenticated session" in `conditions`
rather than hiding them in prose.

## Evidence and verdicts

Evidence is immutable after import. Every artifact gets a SHA-256 integrity
check. Cryptographic checks can additionally prove that a private key matches a
certificate or an authorized SSH key, but the check result never returns the
private material.

Evidence `kind` and `proof_basis` must agree: `file_snapshot`,
`static_analysis`, and `configuration` use `static_analysis`;
`cryptographic_material` uses `cryptographic_check`; and `lab_execution`,
`command_output`, and `control` use `lab_execution`. Import rejects any other
combination, so a static file cannot relabel itself as laboratory execution.

The verifier is a single-shot model call with no shell, MCP, target, or
evidence-write tools. It sees a frozen snapshot and proposes an assessment for
every current claim. Deterministic rules run after the model and cannot be
overridden by it.

Before each run calls the model, ARTEX opens and authenticates every artifact
referenced by the frozen snapshot, including every input to a deterministic
check, and compares each decrypted SHA-256 with the saved metadata. Missing or
changed files fail the run rather than reusing an old integrity result. The
complete snapshot is framed with per-call random markers so evidence text is
presented to the model as untrusted data.

Each claim receives one verdict:

- `confirmed`: the evidence proves the exact claim and its stated conditions.
- `refuted`: integrity-checked contradictory evidence, with no failed relevant
  deterministic check, rules the claim out.
- `inconclusive`: relevant evidence exists but cannot support a conclusion.
- `blocked`: a required class of evidence is missing.

A verdict also records its Proof Basis:

- `static_analysis`
- `cryptographic_check`
- `lab_execution`
- `independent_reproduction`
- `none`

Imported laboratory material can produce `lab_execution`, never
`independent_reproduction`. The current verifier does not execute targets, so
it cannot produce `independent_reproduction`. The deterministic gates also
reject a model's attempt to upgrade a static observation, invent a refutation
without contradictory evidence, or confirm an impact without laboratory
evidence.

## Frozen snapshots and staleness

Starting verification freezes the current claims, evidence metadata, checks,
and artifact hashes into a run snapshot. The database stores hashes of the
whole snapshot and each claim.

The Finding detail page and generated report retain recent verification runs
with their status and failure reason, so a failed attempt is not mistaken for
an unverified claim.

Revising a claim creates a new version rather than editing history. Evidence
links are copied to the new version, but machine and human conclusions are not:
the revised proposition must be assessed again. Old verdicts remain in the
database as history. A run can also become stale if the current claim
fingerprint no longer matches the snapshot.

Only one queued or running verification run may exist per finding.
Across server processes, only the holder of the database worker lease may
recover interrupted runs or claim queued work.

## Operator decisions

An authenticated operator can start verification from the Finding detail page.
Workers cannot start runs, write evidence, alter claims, or write verdicts:
there are no such worker tools, and the HTTP mutation routes require a user
session that cannot be supplied by a spoofed proxy header.

An operator may override a machine verdict only for the matching Finding,
Claim, and latest run. The rationale and the override's own Proof Basis are
mandatory. A later machine verdict supersedes the earlier override for display
while keeping it in history. Overriding does not erase the machine verdict: the
API, UI, and report retain both records and their separate Proof Bases.
Because the operator's basis is an explicit human attestation rather than an
automated verifier result, it may also record `independent_reproduction`.

Claim revision uses the same operator boundary. A superseded claim cannot be
revised or used for another override.

## Local evidence package

Evidence is imported locally with the CLI. The browser is not an upload path
for firmware artifacts, private keys, certificates, or execution logs.

Run the import against the same database, master key, and data directory as the
server:

```bash
./artex \
  -data /var/lib/artex/data \
  -import-verification-evidence /path/to/evidence-package
```

The command prints the created Finding, Claim, and Evidence IDs as JSON, then
exits without starting the HTTP server. The corresponding server must have
received its database connection through the normal `ARTEX_PG_DSN` or
`ARTEX_PG_*` configuration.

Keep packages outside the repository. A manifest looks like this:

```json
{
  "format_version": 1,
  "task_id": 12,
  "finding_id": 34,
  "claims": [
    {
      "key": "parser-write",
      "kind": "defect_exists",
      "statement": "The packet parser writes beyond the stack buffer",
      "conditions": "The UDP management parser receives a length field above 512"
    },
    {
      "key": "parser-command",
      "kind": "demonstrated_impact",
      "statement": "The parser defect executes the supplied command",
      "conditions": "The firmware starts with the vulnerable service enabled"
    }
  ],
  "evidence": [
    {
      "key": "static-parser",
      "kind": "static_analysis",
      "proof_basis": "static_analysis",
      "description": "Decompiler output for the packet parser",
      "file": "static/parser.txt",
      "media_type": "text/plain",
      "sensitivity": "normal"
    },
    {
      "key": "lab-command",
      "kind": "lab_execution",
      "proof_basis": "lab_execution",
      "description": "Controlled QEMU run for the command-execution claim",
      "file": "lab/command-run.txt",
      "media_type": "text/plain",
      "sensitivity": "normal"
    }
  ],
  "links": [
    {
      "claim": "parser-write",
      "evidence": "static-parser",
      "role": "supports"
    },
    {
      "claim": "parser-command",
      "evidence": "lab-command",
      "role": "supports"
    }
  ],
  "checks": []
}
```

Every referenced file must be a regular file inside the package directory.
Absolute paths, `..` traversal, symlinks, unknown fields, duplicate keys,
oversized artifacts, and unsupported checks are rejected before database
commit.

Use `sensitivity: "secret"` for private keys, credentials, authorization
material, and other sensitive artifacts. Secret evidence is encrypted at rest
and is not included in model prompts; only its metadata and deterministic check
results are shown.

## Encryption and storage

The database stores evidence metadata, hashes, check results, snapshot hashes,
and verdicts. Artifact bytes remain outside PostgreSQL in the server's
`data/verification` directory.

Each artifact is encrypted with AES-256-GCM under its own random 32-byte data
key. The data key is wrapped with the ARTEX master key before it is stored in
PostgreSQL. Normal secret rotation re-wraps these data keys, so artifact bytes
do not need to be rewritten. Evidence imports hold the same PostgreSQL
serialization as rotation and reject a process that is still using a retired
master key, so an import cannot commit a key wrapped under the previous key
after rotation completes.

The API returns metadata, hashes, descriptions, and check summaries only. It
does not return artifact contents.

Back up the database, the `data/verification` vault, and the configured master
key together. A database-only backup retains hashes and conclusions but cannot
recover or revalidate the evidence bytes.

## Current scope

This first vertical slice deliberately stops at claim, evidence, and
verification semantics. It does not yet automate firmware extraction, IDA
analysis, QEMU simulation, or independent reproduction. Those workflows may
produce local evidence packages, but the verifier records the proof basis that
the imported evidence actually supports.
