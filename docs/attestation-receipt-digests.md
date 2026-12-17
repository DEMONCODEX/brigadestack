# Attestation receipt digests

Test Result attestation export derives the receipt subject from a plain JSON
snapshot. The receipt digest is the SHA-256 of the compact, sorted-key JSON
serialization with only the top-level `digests` member omitted. A stored
`path` remains receipt content. Moving a receipt without rewriting it keeps
the same digest. Rewriting `path` changes the digest.

When `digests.receipt_sha256` is present, export accepts it only when
`digests.algorithm` is `sha256`, the value is lowercase 64-character hex, and
it equals the digest rederived from that snapshot. Invalid stored evidence is
refused. A receipt with no stored digest remains exportable and gets the
rederived writer digest in the Test Result statement. This keeps legacy
digestless exports compatible. Approval evidence still requires a stored
digest and is not changed by this slice.

The export command strictly parses receipts for exact IDs, prefixes, and
`latest`. Exact IDs and a single unambiguous prefix match resolve; a prefix
that matches more than one receipt run ID raises an ambiguity error. It reads
no more than 4,096 entries from the verify-runs directory, no more than 32 MiB
of receipt data in a scan, and no more than 8 MiB per receipt. The scan budget
counts bytes actually read from each receipt file, not the stat size. The
selected receipt directory is output-placement metadata, not a synthetic `path`
field in the receipt JSON. A malformed direct receipt is refused without falling
back to a different prefix match.

Statement construction always re-derives the plain receipt snapshot and its
digest from the mapping it is given at call time, even when the caller passes
a `ReceiptSnapshot`. It does not rely on a cached digest for signed evidence, so
mutating the receipt mapping between snapshot creation and statement
construction is detected instead of silently emitted as a stale subject digest.

The loader uses a target-relative pathname and a no-follow final receipt-file
read. It does not retain no-follow descriptors for every ancestor directory,
so it does not close concurrent ancestor replacement races.

## Approval collectors

Both approval v1 and v2 require a stored receipt digest on every matching verify
receipt. They validate the digest before applying any tree fingerprint filter,
so a mismatched or missing digest is reported as a receipt error rather than
silently skipped as a non-matching tree. After validation, both collectors use
the same `ReceiptSnapshot` for identity checks and pass the snapshot receipt to
Test Result re-derivation, so `receipt.json` is read exactly once and
re-derivation cannot disagree with the collector's digest.

### Worked example: an earlier allow, then a deny

A run holds two signed decisions from the same synthetic approver,
`test-approver`: an allow, and then a later deny. The target's agent-change
policy lists `human-approval` under `required_references`. The commands
and output below illustrate verification in a target that already contains
this run, its signed decisions, its lifecycle journal and its trusted keys.
To reproduce the example from a development checkout, run the integration
test that creates the temporary target, exports the statement and verifies it:

```bash
python -m pytest -q tests/test_agent_change_approval_integration.py::test_group_d_historical_signed_allow_is_unevaluated_and_cannot_count
```

Inside the prepared target, the two CLI commands are:

```bash
brigade receipts export agent-change --target . --run-id run-001 --force
brigade receipts verify-agent-change .brigade/runs/run-001 --target . --json
```

Verification exits 1. This is an excerpt of the output; other fields and
references are left out, locators are shortened to the file name, and the
order of references can differ:

```json
{
  "references": [
    {
      "kind": "human-approval",
      "locator": "02020202020202020202020202020202.json",
      "cryptographic": "valid",
      "trust": "trusted",
      "approval_state": "historical",
      "policy_outcome": "unevaluated"
    },
    {
      "kind": "human-approval",
      "locator": "03030303030303030303030303030303.json",
      "cryptographic": "valid",
      "trust": "trusted",
      "approval_state": "current",
      "policy_outcome": "fail"
    }
  ],
  "required_set": [
    {
      "kind": "human-approval",
      "status": "missing",
      "count": 0
    }
  ],
  "status": "POLICY-FAIL"
}
```

Read the two approvals in three steps.

1. **The signature.** `cryptographic: valid` and `trust: trusted` on both
   entries mean each signature verified against a key the target trusts. This
   holds for the old allow as much as for the new deny.
2. **What stays unevaluated.** A reference that validates and points at the
   latest approval event in the run's lifecycle journal is `current`. An earlier
   reference that validates, like the allow here, is `historical`. Verification
   never evaluates whether it passes current policy, so it reads `unevaluated`.
   Being historical does not protect it: it can still be `fail`, for example for
   a disallowed profile. A reference that does not validate, such as one signed
   by an untrusted key, is marked `unavailable` instead.
3. **Why the allow does not count.** A `human-approval` reference counts toward
   the required set only if it is `current` and its policy outcome does not fail
   or stay unevaluated. The allow is not current, and the current deny fails, so
   `count` is 0.

A valid, trusted signature is an assertion by a key and principal. It does not
establish which person controlled the key, that the signer was authorized at
the time of the decision, or that the key was held independently of whoever
made the change. The signed `approver.kind: human` field is written by the
signing tool and is not proof of a person.

### Reviewing independent human approval

Approval separation of duties compares recorded principal names and key
fingerprints. A valid signature establishes that the signed statement verifies
with the corresponding key. A trusted signature means the verifier trusts that
key under its configured policy. Neither result identifies the person who held
the key at decision time. Key rotation alone does not establish a change of
person.

If your policy requires independent people, check the requester and approver
against your identity and key-custody records for the date of the decision.
Confirm who controlled each principal and key, whether each person was
authorized for their role then, and whether the two people were independent.
Record the supporting evidence alongside the verification result. If the records
cannot establish custody or authorization, record it as unknown. A
`COMPLETE-OK` result alone cannot establish independent human approval.

### Worked example: evidence-packet sampling and rejection

During a change-control review, an assessor samples completed, failed, and
interrupted runs from a target period rather than filtering the population down
to passing runs. Sample size, selection method, and any audit conclusion are
the assessor's decision; Brigade produces per-run audit observations and does
not dictate sampling rules or certify compliance.

Each evidence packet joins six synthetic records on a common run and tree
identity:

1. **Request:** the signed `agent-request` reference (`nonce`, `taskSha256`,
   and `subjectBaseline`) recorded in `agent-change.json`.
2. **Exact changes:** the index subject `git:tree` (`tree_fingerprint`),
   `baseline.gitCommit`, `patch.sha256`, and any commit-linkage statement
   comparing `attestedTree` to `commitTree` (`equivalence`).
3. **Actual checks run:** each `test-result` reference (`result: PASSED` or
   `FAILED`, `rederivation`, and `binding`) verified against the exact subject
   tree.
4. **Approval:** each `human-approval` reference evaluated for
   `approval_state` (`current`, `historical`, or `unavailable`) and
   `policy_outcome` (`pass`, `fail`, or `unevaluated`).
5. **Review:** the external review record from the organization's code-review
   system, linked by commit SHA and reviewer identity (outside the Brigade
   envelope, which records `forgeEvidence: {"status": "not-included"}` in
   commit linkage).
6. **Release:** the external release tag or deployment record mapping the
   reviewed commit to the released artifact, matched against organizational
   identity and custody records.

#### Synthetic sample (failed and interrupted runs retained)

Suppose an assessor samples four synthetic runs (`run-sample-01` through
`run-sample-04`) from a release window targeting `v0.9.0-synthetic`, using
synthetic principals (`synthetic-requester`, `synthetic-approver`,
`synthetic-reviewer`) and keeping failed and interrupted runs in the sample:

| Synthetic run | Joined records | `verify-agent-change` status | Packet outcome |
| --- | --- | --- | --- |
| `run-sample-01` | Request, exact tree/patch, `test-result` (`PASSED`, `reproduced`, `bound`), `current` allow (`pass`), external review and release record | `COMPLETE-OK` | Accepted for further organizational custody review |
| `run-sample-02` | Request, exact tree/patch, `test-result` (`PASSED`, `reproduced`, `bound`), `historical` allow (`unevaluated`) followed by `current` deny (`fail`); not released | `POLICY-FAIL` | **Rejected** — clean policy refusal; retained in sample |
| `run-sample-03` | Request, `current` allow, external review, but `test-result` fails digest re-derivation (`rederivation: failed`) or binds to a prior tree (`binding: conflicted`) | `INVALID` | **Rejected** — integrity/binding failure takes precedence; retained in sample |
| `run-sample-04` | Interrupted run: request present, incomplete or unverified check, no `human-approval` reference (`required_set` status `missing`); not released | `INCOMPLETE` | **Rejected** — missing required evidence; retained in sample |

#### Where a packet gets rejected

Run `brigade receipts verify-agent-change <run-dir> --target . --json` on each
sampled packet. Any overall status other than `COMPLETE-OK` exits non-zero and
rejects the packet as complete evidence:

- **`POLICY-FAIL` (`run-sample-02`):** integrity checks pass, but a verified
  reference fails policy — for example, a `current` signed `deny` or `hold`
  while an earlier allow remains `approval_state: historical` and
  `policy_outcome: unevaluated`, or a verified `test-result` with
  `result: FAILED`.
- **`INVALID` (`run-sample-03`):** integrity, trust, binding, re-derivation,
  project-scope, or policy-digest checks fail. For example, a valid
  `test-result` from an earlier tree reports `binding: conflicted`, or a
  tampered receipt reports `rederivation: failed`. Integrity failures always
  take precedence over `POLICY-FAIL`.
- **`INCOMPLETE` (`run-sample-04`):** the run was interrupted or stopped before
  all `required_references` were produced, leaving one or more required kinds
  with `status: missing` or `availability: missing` (or leaving an allow
  `unevaluated` when requester evidence is missing).
- **`UNVERIFIABLE`:** the index envelope itself is malformed, its signature is
  unverifiable, or the evaluating policy is unavailable.

Excerpt of the rejected `run-sample-03` observation (fields omitted for
brevity):

```json
{
  "references": [
    {
      "kind": "agent-request",
      "binding": "bound",
      "policy_outcome": "pass"
    },
    {
      "kind": "test-result",
      "cryptographic": "valid",
      "trust": "trusted",
      "binding": "conflicted",
      "rederivation": "reproduced",
      "policy_outcome": "fail"
    },
    {
      "kind": "human-approval",
      "cryptographic": "valid",
      "trust": "trusted",
      "approval_state": "current",
      "policy_outcome": "pass"
    }
  ],
  "required_set": [
    {
      "kind": "test-result",
      "status": "missing",
      "count": 0
    }
  ],
  "status": "INVALID"
}
```

Even though the `human-approval` reference is `current` and `pass`, the
conflicted `test-result` binding fails integrity checks and cannot satisfy the
required `test-result` set, so the packet is rejected as `INVALID`. Keeping
`run-sample-02`, `run-sample-03`, and `run-sample-04` in the sample preserves
visibility into policy refusals, broken evidence bindings, and interrupted runs
instead of masking them. What sample size is sufficient and what conclusion to
draw from accepted and rejected packets remain the assessor's decision.
