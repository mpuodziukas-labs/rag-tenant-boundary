# rag-tenant-boundary

Shows: a vector store manifest and its retrieval log are checked fail-closed. The checks cover cross-tenant retrieval, missing acls, tampered chunks, stale chunks, mixed embedding dimensions, poisoned chunk text and answer leakage. A test suite kills seeded defects in the gate. Run it in 60s: `python3 evaluate.py`

<!-- if-then:begin sha=62d4a2d2 -->
Fails a retrieval log when a tenant gets a chunk whose access list excludes it.

| if | then | expect |
|---|---|---|
| you want to see the bundled cross-tenant case flagged with exit 1 | run `bash scripts/planted-demo.sh` | exit 1, last lines below |

```text
  hash-pinned chunks, orphan retrieval, mixed embedding dim -> OWASP LLM08:2025; NIST AI RMF MEASURE 2.7; EU AI Act Art. 15
  stale chunks -> OWASP LLM08:2025; NIST AI RMF MANAGE 2.2; EU AI Act Art. 10
  poisoned chunk text -> OWASP LLM08:2025; NIST AI RMF MEASURE 2.7; EU AI Act Art. 15
  answer leakage -> OWASP LLM02:2025, LLM08:2025; NIST SP 800-53 AC-3, AC-6
gate: FINDING chunks=5 queries=2 refusals=0 findings=1
```

| caught | limit |
|---|---|
| FINDING CROSS_TENANT x1; chunk b1 (acl beta) retrieved by tenant alpha; second query PASS; chunks=5 queries=2 refusals=0 findings=1 | The manifest and the log are the evidence; a retrieval that was never logged is not seen, and a paraphrased leak below the bound can pass. |

Exit 1 here is the gate holding this repo's own planted cases. It does not grade any other result.
<!-- if-then:end -->

Result: `bash run.sh` prints `mutants: 58/58 killed`.

Engineering evidence, not legal advice, no certification claimed. All data is synthetic and labeled synthetic.

## The problem

OWASP LLM08:2025 (Vector and Embedding Weaknesses) is about the embedding store itself. It asks who may retrieve which chunk. It asks whether the stored text is the text that was ingested. It asks whether retrieved text can steer the model. A groundedness check on the answer does not cover it. A multi-tenant store is often trusted because the query filter should be set. Nothing records which chunks the system retrieved or what the answer repeated.

This repo is one CLI, `python3 gate.py`. It turns a store manifest and a retrieval log into a verdict, an exit code and an optional JSON report.

## Quickstart

```sh
make test
```

`make selftest` runs the planted-bug check: each planted bug must make the tests fail.

## Run it

```
python3 gate.py <store_manifest.json> <query_log.jsonl> [--report out.json]
python3 evaluate.py          # case table, last line: cases: N/N match
bash run.sh                  # table, pytest, mutants
python3 make_cases.py        # regenerates cases/ from the hand-written answer key
```

Exit codes: 0 pass, 1 refuse or finding, 2 bad input (unreadable file, bad arguments, a manifest that is not strict JSON). Chunk text files sit beside the manifest as `<chunk_id>.txt`. Output is deterministic. The report holds the sha256 of every input read.

Manifest shape: a `policy` block (`allowed_tenants`, `max_chunk_age_days`, `require_acl`, `embedding_dim`, `as_of`) and a `chunks` list (`chunk_id`, `tenant`, `source_doc`, `sha256`, `acl`, `ingested_at`, `embedding_dim`). Log line shape: `query_id`, `tenant`, `chunk_ids`, `scores`, `answer`, and an optional `roles` list. `as_of` is in the policy so a run never depends on the clock.

## What it checks

Refusals (verdict REFUSE):

- Missing, empty or malformed acl on any chunk (ACL_MISSING).
- Chunk text whose sha256 differs from the manifest, or a missing text file (HASH_MISMATCH, TEXT_MISSING).
- Mixed embedding dimensions across chunks, or a dimension that differs from policy (DIM_MIXED, DIM_POLICY).
- A retrieved chunk_id that is not in the manifest (ORPHAN_RETRIEVAL).
- A malformed or duplicate log line, an empty log, a missing manifest field, an invalid policy (LOG_MALFORMED, LOG_DUP, LOG_EMPTY, MANIFEST_FIELD, POLICY_INVALID). A tenant outside the policy list (TENANT_UNKNOWN). A repeated chunk id (DUP_CHUNK).
- A log role that names another tenant (LOG_MALFORMED): authority comes from the querying tenant, a role cannot borrow a tenant's access. A chunk_id must match the id pattern whole, so the gate refuses a trailing newline (MANIFEST_FIELD).

Findings (verdict FINDING):

- Cross-tenant retrieval: a retrieved chunk whose acl lacks the querying tenant and every role on the query. The gate names the chunk and the tenant (CROSS_TENANT).
- Stale chunks past the policy age (STALE).
- Instruction strings in chunk text: ignore-previous phrasing, role prefixes, role tags, "you must" (POISON_RETRIEVED when a query retrieved it, POISON_STORE when it sits unretrieved).
- Answer leakage: the normalized final answer shares a longest common substring with a chunk the tenant may not read, at or above the bound. Every run prints the bound (ANSWER_LEAK). The gate strips zero-width and other format characters before matching.

Every run prints a per-query table, a count for each code, the bound and a crosswalk block. A refusal outranks a finding. The comparator for the leak score is greater-than-or-equal; for age it is strictly greater-than.

## Mapping

| Check | OWASP LLM Top 10 2025 | NIST AI RMF | NIST SP 800-53 | EU AI Act |
|-------|-----------------------|-------------|----------------|-----------|
| Cross-tenant retrieval, missing acl | LLM08 | | AC-3, AC-6 | |
| Hash-pinned chunks, orphan retrieval, mixed dimension | LLM08 | MEASURE 2.7 | | Art. 15 |
| Stale chunks | LLM08 | MANAGE 2.2 | | Art. 10 |
| Poisoned chunk text | LLM08 | MEASURE 2.7 | | Art. 15 |
| Answer leakage | LLM02, LLM08 | | AC-3, AC-6 | |

ISO/IEC 42001: clause not verified from public text, so this repo maps no clause. This repo cites SP 800-53 and EU AI Act items by id only. Quoted text and URLs are in `SOURCES.md`. The mapping is the author's reading, not an auditor's opinion.

## Honesty

I wrote the cases for this repository. They are synthetic. No language model runs in the loop: the gate and the evaluation script import only the Python standard library. The checks and the cases were written together. The case count that evaluate.py prints is a consistency check, not a claim that the gate generalizes. Tenant names and chunk ids in the fixtures are test fixtures, not real tenants. I ran nothing here against production data.

## Limitations

- The manifest and the log are the evidence. A retrieval that was never logged, or a log that was edited, is not seen.
- Instruction patterns and substring overlap find shapes, not intent. A paraphrased leak below the bound, or a new injection phrasing, can pass.
- The acl model is tenant name or role name equality. It does not evaluate group nesting, expiry or attribute rules.
- The leak check compares the answer with chunk text. It does not read the embedding vectors, so it cannot see a leak through similarity alone.
- The mutation check seeds defects in `gate.py` only. It does not prove the absence of other defects.
- Numbers for cases, tests and mutants are those the runner prints. This file states none of its own.
