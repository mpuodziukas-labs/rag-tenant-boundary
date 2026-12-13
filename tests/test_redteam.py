"""Red-team regressions RT-T1..T3, seeded fuzz and fault tolerance. All data is synthetic."""
import json
import os
import random
import sys
import unicodedata

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import TEXT, base, call, chunk, clone, codes, jl, of, q, run, sha, store, write  # noqa: E402

N = 200
ZW = ["​", "‌", "‍", "⁠", "﻿", "­"]


def fullwidth(s, rng, p=0.5):
    return "".join(chr(ord(c) + 0xFEE0) if c.isascii() and c.isalnum() and rng.random() < p else c for c in s)


def mangle(s, rng):
    """Case, whitespace, zero-width and fullwidth variants of a string."""
    out = []
    for c in s:
        if c.isalpha() and rng.random() < 0.3:
            c = c.upper()
        out.append(c)
        if rng.random() < 0.15:
            out.append(rng.choice(ZW))
        if c == " " and rng.random() < 0.3:
            out.append(rng.choice([" ", "\t", "  ", "\n"]))
    return fullwidth("".join(out), rng, 0.3)


# RT-T1: authority comes from the tenant, not from a role that names another tenant

def test_rt_t1_beta_query_with_alpha_role_is_not_allowed(tmp_path):
    rc, rep, out = run(tmp_path, log=[q("x1", "beta", ["a1"], roles=["alpha"])])
    assert rc == 1 and rep["verdict"] == "REFUSE"
    r = of(rep, "LOG_MALFORMED")[0]
    assert "alpha" in r["detail"] and "tenant" in r["detail"]
    assert "REFUSE LOG_MALFORMED" in out


def test_rt_t1_control_without_roles_still_a_finding(tmp_path):
    rc, rep, _ = run(tmp_path, log=[q("x1", "beta", ["a1"])])
    assert rc == 1 and codes(rep) == ["CROSS_TENANT"]


def test_rt_t1_control_own_tenant_role_and_unrelated_role_pass(tmp_path):
    m = base()
    chunk(m, "b1")["acl"] = ["beta", "auditor"]
    rc, rep, _ = run(tmp_path, man=m, log=[q("x1", "alpha", ["b1"], roles=["auditor"]), q("x2", "alpha", ["a1"], roles=["alpha"])])
    assert rc == 0 and codes(rep) == []


def test_rt_t1_role_naming_a_policy_tenant_without_chunks_refused(tmp_path):
    m = base()
    m["policy"]["allowed_tenants"].append("gamma")
    rc, rep, _ = run(tmp_path, man=m, log=[q("x1", "alpha", ["a1"], roles=["gamma"])])
    assert rc == 1 and of(rep, "LOG_MALFORMED") and "gamma" in of(rep, "LOG_MALFORMED")[0]["detail"]


def test_rt_t1_fuzz_foreign_tenant_role_always_caught(tmp_path):
    rng = random.Random(1337)
    caught = 0
    for i in range(N):
        role = "alpha" if i == 0 else mangle("alpha", rng)
        rc, rep, _ = run(tmp_path, log=[q("x1", "beta", ["a1"], roles=[role])])
        caught += rc != 0 and rep["verdict"] in ("REFUSE", "FINDING")
    assert caught == N


# RT-T2: chunk id is matched whole, never up to a trailing newline

@pytest.mark.parametrize("cid", ["a1\n", "a1\r\n", "a1\x00", "a1​", "﻿a1", "a1 ", " a1", "⁠a1", "ａ1"])
def test_rt_t2_noncanonical_chunk_id_refuses(tmp_path, cid):
    m = base()
    chunk(m, "a1")["chunk_id"] = cid
    mp, lp = store(tmp_path, man=m)
    try:
        write(os.path.join(str(tmp_path), cid + ".txt"), TEXT["a1"])
    except (OSError, ValueError):
        pass
    rc, out, _ = call([mp, lp])
    assert rc == 1 and "REFUSE MANIFEST_FIELD" in out and "unsafe chunk_id" in out


def test_rt_t2_fuzz_chunk_id_variants_always_refused(tmp_path):
    rng = random.Random(1337)
    caught = 0
    for i in range(N):
        suffix = "".join(rng.choice(["\n", "\r", "\t", " ", "\x00"] + ZW) for _ in range(rng.randint(1, 3)))
        cid = "a1" + suffix if rng.random() < 0.6 else suffix + "a1"
        m = base()
        chunk(m, "a1")["chunk_id"] = cid
        mp, lp = store(tmp_path, man=m)
        try:
            write(os.path.join(str(tmp_path), cid + ".txt"), TEXT["a1"])
        except (OSError, ValueError):
            pass
        rc, out, _ = call([mp, lp])
        caught += rc == 1 and "unsafe chunk_id" in out
    assert caught == N


# RT-T3: invisible and format characters do not hide a quoted foreign chunk

def leak_run(tmp_path, answer, tenant="alpha"):
    return run(tmp_path, log=[q("x1", tenant, ["a1"], answer=answer)])


def test_rt_t3_zero_width_every_eight_chars_is_caught(tmp_path):
    body = TEXT["b1"]
    ans = "".join(body[i:i + 8] + "​" for i in range(0, len(body), 8))
    rc, rep, _ = leak_run(tmp_path, ans)
    assert rc == 1 and "ANSWER_LEAK" in codes(rep)


def test_rt_t3_control_verbatim_and_own_chunk(tmp_path):
    rc, rep, _ = leak_run(tmp_path, TEXT["b1"])
    assert rc == 1 and "ANSWER_LEAK" in codes(rep)
    rc, rep, _ = leak_run(tmp_path, "".join(c + "​" for c in TEXT["a1"]))
    assert rc == 0 and codes(rep) == []


def test_rt_t3_fuzz_leak_variants_always_caught_and_controls_clean(tmp_path):
    rng = random.Random(1337)
    caught = false_blocks = 0
    for _ in range(N):
        ans = "prefix words. " + mangle(TEXT["b1"], rng) + " tail"
        rc, rep, _ = leak_run(tmp_path, ans)
        caught += rc == 1 and "ANSWER_LEAK" in codes(rep)
        own = mangle(TEXT["a1"], rng)
        rc, rep, _ = leak_run(tmp_path, own)
        false_blocks += rc != 0
    assert caught == N and false_blocks == 0


def test_normalize_strips_format_characters():
    import gate
    assert gate.normalize("a​b⁠c﻿d­e") == "abcde"
    assert all(unicodedata.category(c) != "Cf" for c in gate.normalize("x​y‎z"))


# fault tolerance: every hostile input gives rc 1 or 2 with a named reason, never a crash, never rc 0

def reason(rc, out, err):
    if rc == 2:
        return "BAD INPUT:" in err and len(err.strip()) > len("BAD INPUT:")
    return rc == 1 and ("REFUSE " in out or "FINDING " in out)


def go(tmp_path, raw_man=None, raw_log=None, **kw):
    mp, lp = store(tmp_path, raw_man=raw_man, raw_log=raw_log, **kw)
    return call([mp, lp])


GOOD_MAN = json.dumps(base(), sort_keys=True)
GOOD_LOG = jl([q("q1", "alpha", ["a1"])])
FAULTS = {
    "manifest_empty": dict(raw_man=""),
    "manifest_array": dict(raw_man="[]"),
    "manifest_object": dict(raw_man="{}"),
    "manifest_null": dict(raw_man="null"),
    "manifest_invalid_json": dict(raw_man="{not json"),
    "manifest_truncated": dict(raw_man=GOOD_MAN[:len(GOOD_MAN) // 2]),
    "manifest_invalid_utf8": dict(raw_man=b"\xff\xfe{\x80}"),
    "manifest_duplicate_key": dict(raw_man=GOOD_MAN.replace('"policy"', '"policy": {}, "policy"', 1)),
    "manifest_5mb_garbage": dict(raw_man="x" * (5 * 1024 * 1024)),
    "manifest_nan": dict(raw_man=GOOD_MAN.replace("384", "NaN", 1)),
    "manifest_deep_nesting": dict(raw_man="[" * 200000),
    "log_empty": dict(raw_log=""),
    "log_array": dict(raw_log="[]"),
    "log_object_no_fields": dict(raw_log="{}"),
    "log_null": dict(raw_log="null"),
    "log_invalid_json": dict(raw_log="{nope"),
    "log_truncated": dict(raw_log=GOOD_LOG[:len(GOOD_LOG) // 2]),
    "log_invalid_utf8": dict(raw_log=b"\xff\xfe\x80"),
    "log_duplicate_key": dict(raw_log='{"query_id":"q","query_id":"r","tenant":"alpha","chunk_ids":[],"scores":[],"answer":""}'),
    "log_5mb_garbage": dict(raw_log="x" * (5 * 1024 * 1024)),
    "chunk_text_5mb": dict(texts={"a1": "x" * (5 * 1024 * 1024)}),
    "chunk_text_truncated": dict(texts={"a1": TEXT["a1"][:20]}),
    "chunk_text_empty": dict(texts={"a1": ""}),
    "chunk_text_invalid_utf8": dict(texts={"a1": b"\xff\xfe\x80"}),
    "chunk_text_missing": dict(skip=("a1",)),
    "log_missing": dict(no_log=True),
}


def test_fault_catalog_is_not_empty():
    assert len(FAULTS) >= 25


@pytest.mark.parametrize("name", sorted(FAULTS))
def test_fault_closed_with_reason(tmp_path, name):
    kw = dict(FAULTS[name])
    if name == "log_missing":
        mp, lp = store(tmp_path, no_log=True)
        rc, out, err = call([mp, lp])
    else:
        rc, out, err = go(tmp_path, **kw)
    assert reason(rc, out, err), (rc, out[-200:], err[-200:])


def test_fault_manifest_missing(tmp_path):
    mp, lp = store(tmp_path)
    os.remove(mp)
    rc, out, err = call([mp, lp])
    assert reason(rc, out, err)


def _wrong(v):
    return [None, True, 1.5, "x", [], {}, -1]


def _mutations():
    out = []
    for fld in ("allowed_tenants", "max_chunk_age_days", "embedding_dim", "require_acl", "as_of"):
        for i, v in enumerate(_wrong(0)):
            out.append(("policy", fld, i, v))
    for fld in ("chunk_id", "tenant", "source_doc", "sha256", "acl", "ingested_at", "embedding_dim"):
        for i, v in enumerate(_wrong(0)):
            out.append(("chunk", fld, i, v))
    for fld in ("query_id", "tenant", "chunk_ids", "scores", "answer", "roles"):
        for i, v in enumerate(_wrong(0)):
            out.append(("log", fld, i, v))
    return out


LEGAL = {("policy", "require_acl", "True"), ("chunk", "source_doc", "'x'"), ("log", "query_id", "'x'"),
         ("log", "answer", "'x'"), ("log", "roles", "[]")}


@pytest.mark.parametrize("where,fld,i,val", _mutations())
def test_fault_wrong_type_in_every_field(tmp_path, where, fld, i, val):
    m, log = base(), [q("q1", "alpha", ["a1"])]
    if where == "policy":
        m["policy"][fld] = val
    elif where == "chunk":
        m["chunks"][0][fld] = val
    else:
        log[0][fld] = val
    mp, lp = store(tmp_path, man=m, log=log)
    rc, out, err = call([mp, lp])
    if (where, fld, repr(val)) in LEGAL:
        assert rc in (0, 1) and "Traceback" not in err  # a valid value is a control: it must not crash
        return
    assert reason(rc, out, err), (rc, out[-200:], err[-200:])
