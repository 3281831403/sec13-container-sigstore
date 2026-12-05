"""Public acceptance tests for sigstore bundle review."""

from __future__ import annotations

import hashlib
import json

import pytest

from sigbundle import (
    STAGES,
    canonical_json,
    match_identity,
    parse_bundle,
    profile,
    run_verification,
    verify_chain,
    verify_inclusion,
)

DIGEST = "a" * 64
OTHER = "b" * 64
NOW = 1_700_000_000
START = NOW - 500
END = NOW + 500
LOG_ID = "c" * 64
ANCHOR = "root.example.test"
OIDC = "https://token.actions.example.test"
SUBJECT = "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main"
SAN_PATTERN = "https://github.com/acme/repo/.github/workflows/*"


def leaf_hash(index, digest):
    body = json.dumps(
        {"digest": digest, "index": index}, sort_keys=True, separators=(",", ":")
    ).encode("ascii")
    return hashlib.sha256(b"\x00" + body).digest()


def pair_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def proof_for(index, size, digest):
    leaves = [leaf_hash(item, digest if item == index else "0" * 64) for item in range(size)]
    levels = [leaves]
    while len(levels[-1]) > 1:
        current = levels[-1]
        levels.append(
            [pair_hash(current[item], current[item + 1]) for item in range(0, len(current), 2)]
        )
    path = []
    at = index
    for level in levels[:-1]:
        path.append(level[at ^ 1].hex())
        at //= 2
    return {"treeSize": size, "rootHash": levels[-1][0].hex(), "hashes": path}


def cert(ident, subject, issuer, san=SUBJECT, eku=("code-signing",), oidc=OIDC, start=START, end=END):
    return {
        "id": ident,
        "subject": subject,
        "issuer": issuer,
        "oidc": oidc,
        "san": san,
        "notBefore": start,
        "notAfter": end,
        "eku": list(eku),
    }


def chain_certs(leaf_end=END, leaf_eku=("code-signing",), leaf_oidc=OIDC, san=SUBJECT):
    leaf = cert("1" * 32, "leaf.example.test", ANCHOR, san=san, eku=leaf_eku, oidc=leaf_oidc, end=leaf_end)
    root = cert("2" * 32, ANCHOR, "anchor.example.test")
    return [leaf, root]


def entry(index=2, size=4, digest=DIGEST, integrated=NOW - 10, log_id=LOG_ID):
    return {
        "index": index,
        "logId": log_id,
        "digest": digest,
        "integratedTime": integrated,
        "proof": proof_for(index, size, digest),
    }


def bundle(certs=None, entries=None, digest=DIGEST):
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.3",
        "verificationMaterial": {
            "certificates": chain_certs() if certs is None else certs,
            "tlogEntries": [entry()] if entries is None else entries,
        },
        "messageSignature": {
            "algorithm": "sha256",
            "digest": digest,
            "signature": "d" * 64,
        },
    }


POLICY = {"issuers": [OIDC], "identities": [SAN_PATTERN]}


def test_profile_and_canonical_bytes():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["algs"] == ["sha256"]
    assert front["max_certs"] == 3 and front["max_entries"] == 4
    assert front["tree_sizes"] == [2, 4, 8, 16, 32, 64]
    assert canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    assert b" " not in canonical_json({"z": [1, 2], "a": "x"})
    with pytest.raises(ValueError):
        parse_bundle(bundle(certs=[]))


def test_bundle_shape_and_hex_hygiene():
    shouty = bundle(digest=DIGEST.upper())
    with pytest.raises(ValueError):
        parse_bundle(shouty)

    extra = bundle()
    extra["messageSignature"]["algorithm"] = "sha1"
    with pytest.raises(ValueError):
        parse_bundle(extra)

    crowded = bundle(certs=[cert(str(n) * 32, "leaf.example.test", ANCHOR) for n in (1, 2, 3, 4)])
    with pytest.raises(ValueError):
        parse_bundle(crowded)

    doubled = bundle(certs=[chain_certs()[0], chain_certs()[0]])
    with pytest.raises(ValueError):
        parse_bundle(doubled)

    stale = bundle()
    stale["messageSignature"]["digest"] = DIGEST[:63]
    with pytest.raises(ValueError):
        parse_bundle(stale)


def test_chain_links_anchors_and_windows():
    keys_ok = parse_bundle(bundle())
    chained = verify_chain(keys_ok, (ANCHOR,), NOW)
    assert chained["state"] == "chained" and chained["stages"] == list(STAGES[:2])
    assert chained["chain"] == ["1" * 32, "2" * 32]
    assert chained["anchor"] == ANCHOR

    for bad_now in (END, START - 1):
        with pytest.raises(ValueError):
            verify_chain(parse_bundle(bundle(certs=chain_certs(leaf_end=END))), (ANCHOR,), bad_now)

    with pytest.raises(ValueError):
        verify_chain(parse_bundle(bundle()), (), NOW)

    with pytest.raises(ValueError):
        verify_chain(parse_bundle(bundle()), ("other.example.test",), NOW)

    with pytest.raises(ValueError):
        verify_chain(parse_bundle(bundle(certs=chain_certs(leaf_eku=("server-auth",)))), (ANCHOR,), NOW)


def test_inclusion_paths_and_log_keys():
    keys = {LOG_ID: "rekor.example.test"}
    logged = verify_inclusion(verify_chain(parse_bundle(bundle()), (ANCHOR,), NOW), keys, NOW)
    assert logged["state"] == "logged" and logged["stages"] == list(STAGES[:3])
    assert logged["indices"] == [2] and logged["logs"] == [LOG_ID]

    future = bundle(entries=[entry(index=1, integrated=NOW + 1)])
    with pytest.raises(ValueError):
        verify_inclusion(verify_chain(parse_bundle(future), (ANCHOR,), NOW), keys, NOW)

    tampered = bundle()
    tampered["verificationMaterial"]["tlogEntries"][0]["proof"]["rootHash"] = OTHER
    with pytest.raises(ValueError):
        verify_inclusion(verify_chain(parse_bundle(tampered), (ANCHOR,), NOW), keys, NOW)

    with pytest.raises(ValueError):
        verify_inclusion(verify_chain(parse_bundle(bundle()), (ANCHOR,), NOW), {}, NOW)

    with pytest.raises(ValueError):
        verify_inclusion(verify_chain(parse_bundle(bundle()), (ANCHOR,), NOW), {"e" * 64: "other"}, NOW)


def test_identity_policy_and_full_verdict():
    keys = {LOG_ID: "rekor.example.test"}
    logged = verify_inclusion(verify_chain(parse_bundle(bundle()), (ANCHOR,), NOW), keys, NOW)
    identified = match_identity(logged, POLICY)
    assert identified["state"] == "identified" and identified["stages"] == list(STAGES[:4])
    assert identified["identity"] == SAN_PATTERN and identified["issuer"] == OIDC

    with pytest.raises(ValueError):
        match_identity(logged, {"issuers": [OIDC], "identities": [SUBJECT + "x"]})

    with pytest.raises(ValueError):
        match_identity(logged, {"issuers": ["https://other.example.test"], "identities": [SAN_PATTERN]})

    with pytest.raises(ValueError):
        match_identity(logged, {"issuers": [OIDC], "identities": ["*"]})

    good = run_verification(bundle(), (ANCHOR,), keys, POLICY, now=NOW, expected=DIGEST)
    assert good["state"] == "verified" and good["stages"] == list(STAGES)
    assert good["digest"] == DIGEST and good["identity"] == SAN_PATTERN

    wrong = run_verification(bundle(), (ANCHOR,), keys, POLICY, now=NOW, expected=OTHER)
    assert wrong["state"] == "rejected" and wrong["stage"] == "verdict"
    assert wrong["stages"] == list(STAGES) and wrong["identity"] == ""

    stopped = run_verification(bundle(certs=chain_certs(leaf_eku=("timestamping",))), (ANCHOR,), keys, POLICY, now=NOW)
    assert stopped["state"] == "rejected" and stopped["stage"] == "chain"
    assert stopped["stages"] == list(STAGES[:2]) and stopped["chain"] == []
