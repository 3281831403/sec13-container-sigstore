"""Sigstore bundle review: certificate chain, transparency log, identity policy."""

from __future__ import annotations

import hashlib
import hmac
import json

ERROR = "invalid sigstore bundle"
STAGES = ("parse", "chain", "tlog", "identity", "verdict")
MEDIA_TYPES = (
    "application/vnd.dev.sigstore.bundle+json;version=0.2",
    "application/vnd.dev.sigstore.bundle+json;version=0.3",
)
# Lowercase hex only: comparisons are case sensitive.
HEX = frozenset("0123456789abcdef")
ALGS = ("sha256",)
TREE_SIZES = (2, 4, 8, 16, 32, 64)
EKU = ("code-signing", "server-auth", "timestamping")
MAX_CERTS = 3
MAX_ENTRIES = 4
MAX_ROOTS = 6
MAX_LOGS = 4
MAX_PATH = 6
MAX_NAME = 96

CERT_FIELDS = frozenset(
    {"id", "subject", "issuer", "oidc", "san", "notBefore", "notAfter", "eku"}
)
ENTRY_FIELDS = frozenset({"index", "logId", "digest", "integratedTime", "proof"})
PROOF_FIELDS = frozenset({"treeSize", "rootHash", "hashes"})


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def canonical_json(value):
    """Serialize a value into the exact bytes this verifier hashes."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _leaf_hash(entry):
    body = canonical_json({"digest": entry["digest"], "index": entry["index"]})
    return hashlib.sha256(b"\x00" + body).digest()


def _pair_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _root_from(index, size, leaf, path):
    if index >= size:
        raise ValueError(ERROR)
    node = leaf
    for sibling in path:
        sibling = bytes.fromhex(sibling)
        # The side determines the order of the pair; trailing nodes climb left.
        if index & 1:
            node = _pair_hash(sibling, node)
        else:
            node = _pair_hash(node, sibling)
        index >>= 1
    return node


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "digest": "",
        "identity": "",
        "issuer": "",
        "subject": "",
        "indices": [],
        "roots": [],
        "logs": [],
        "chain": [],
    }


def profile():
    """Report the bundle vocabulary and the verification budgets."""
    return {
        "stages": list(STAGES),
        "media_types": list(MEDIA_TYPES),
        "algs": list(ALGS),
        "tree_sizes": list(TREE_SIZES),
        "eku": list(EKU),
        "max_certs": MAX_CERTS,
        "max_entries": MAX_ENTRIES,
        "max_path": MAX_PATH,
    }


def _parse_cert(raw):
    if not isinstance(raw, dict) or set(raw) != CERT_FIELDS:
        raise ValueError(ERROR)
    eku = raw["eku"]
    if not isinstance(eku, list) or not 1 <= len(eku) <= len(EKU):
        raise ValueError(ERROR)
    seen = []
    for item in eku:
        if item not in EKU or item in seen:
            raise ValueError(ERROR)
        seen.append(item)
    start = _int(raw["notBefore"], 0, 10**10)
    end = _int(raw["notAfter"], 0, 10**10)
    if end <= start:
        raise ValueError(ERROR)
    return {
        "id": _hex(raw["id"], 32),
        "subject": _text(raw["subject"], MAX_NAME),
        "issuer": _text(raw["issuer"], MAX_NAME),
        "oidc": _text(raw["oidc"], MAX_NAME),
        "san": _text(raw["san"], MAX_NAME),
        "notBefore": start,
        "notAfter": end,
        "eku": seen,
    }


def _parse_entry(raw):
    if not isinstance(raw, dict) or set(raw) != ENTRY_FIELDS:
        raise ValueError(ERROR)
    proof = raw["proof"]
    if not isinstance(proof, dict) or set(proof) != PROOF_FIELDS:
        raise ValueError(ERROR)
    hashes = proof["hashes"]
    # The path may be empty when a log's tree spans a single leaf; a size of
    # two or more needs at least one sibling on the way to the root.
    if not isinstance(hashes, list) or len(hashes) > MAX_PATH:
        raise ValueError(ERROR)
    return {
        "index": _int(raw["index"], 0, 2**20),
        "logId": _hex(raw["logId"], 64),
        "digest": _hex(raw["digest"], 64),
        "integratedTime": _int(raw["integratedTime"], 0, 10**10),
        "treeSize": _int(proof["treeSize"], 2, 64),
        "rootHash": _hex(proof["rootHash"], 64),
        "hashes": [_hex(item, 64) for item in hashes],
    }


def parse_bundle(document):
    """Validate one bundle envelope and normalize its nested records."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"mediaType", "verificationMaterial", "messageSignature"}:
        raise ValueError(ERROR)
    if document["mediaType"] not in MEDIA_TYPES:
        raise ValueError(ERROR)
    material = document["verificationMaterial"]
    if not isinstance(material, dict):
        raise ValueError(ERROR)
    if set(material) != {"certificates", "tlogEntries"}:
        raise ValueError(ERROR)
    certs = material["certificates"]
    if not isinstance(certs, list) or not 1 <= len(certs) <= MAX_CERTS:
        raise ValueError(ERROR)
    entries = material["tlogEntries"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ENTRIES:
        raise ValueError(ERROR)
    signature = document["messageSignature"]
    if not isinstance(signature, dict):
        raise ValueError(ERROR)
    if set(signature) != {"algorithm", "digest", "signature"}:
        raise ValueError(ERROR)
    if signature["algorithm"] not in ALGS:
        raise ValueError(ERROR)
    digest = _hex(signature["digest"], 64)
    body = _hex(signature["signature"], 64)
    chain = []
    ids = []
    for item in certs:
        cert = _parse_cert(item)
        if cert["id"] in ids:
            raise ValueError(ERROR)
        ids.append(cert["id"])
        chain.append(cert)
    parsed = [_parse_entry(item) for item in entries]
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "media": document["mediaType"],
        "certs": chain,
        "entries": parsed,
        "digest": digest,
        "signature": body,
    }


def verify_chain(parsed, roots, now):
    """Link the chain, anchor the root and honour the validity window."""
    if parsed.get("state") != "parsed":
        return parsed
    if not isinstance(roots, (list, tuple)) or len(roots) > MAX_ROOTS:
        raise ValueError(ERROR)
    anchors = [_text(item, MAX_NAME) for item in roots]
    # An empty anchor set trusts nothing at all.
    if not anchors:
        raise ValueError(ERROR)
    chain = parsed["certs"]
    for position in range(len(chain) - 1):
        # Each certificate must name its parent: issuer of this one = subject of the next.
        if chain[position]["issuer"] != chain[position + 1]["subject"]:
            raise ValueError(ERROR)
    if chain[-1]["subject"] not in anchors:
        raise ValueError(ERROR)
    for cert in chain:
        # Half-open windows: notBefore is inclusive, notAfter is exclusive.
        if not cert["notBefore"] <= now < cert["notAfter"]:
            raise ValueError(ERROR)
    if "code-signing" not in chain[0]["eku"]:
        raise ValueError(ERROR)
    state = dict(parsed)
    state["state"] = "chained"
    state["stage"] = "chain"
    state["stages"] = list(STAGES[:2])
    state["chain"] = [cert["id"] for cert in chain]
    state["anchor"] = chain[-1]["subject"]
    return state


def verify_inclusion(chained, log_keys, now):
    """Check every entry against the trusted logs and its Merkle path."""
    if chained.get("state") != "chained":
        return chained
    if not isinstance(log_keys, dict) or not 1 <= len(log_keys) <= MAX_LOGS:
        raise ValueError(ERROR)
    keys = {}
    for keyid, label in log_keys.items():
        keys[_hex(keyid, 64)] = _text(label, MAX_NAME)
    leaf = chained["certs"][0]
    indices = []
    roots = []
    seen = set()
    for entry in chained["entries"]:
        if entry["logId"] not in keys:
            raise ValueError(ERROR)
        if entry["treeSize"] not in TREE_SIZES:
            raise ValueError(ERROR)
        if entry["index"] in seen:
            raise ValueError(ERROR)
        seen.add(entry["index"])
        # Integrated inside the leaf's half-open window, and not in the future.
        if not leaf["notBefore"] <= entry["integratedTime"] < leaf["notAfter"]:
            raise ValueError(ERROR)
        if entry["integratedTime"] > now:
            raise ValueError(ERROR)
        computed = _root_from(
            entry["index"], entry["treeSize"], _leaf_hash(entry), entry["hashes"]
        )
        if not hmac.compare_digest(computed, bytes.fromhex(entry["rootHash"])):
            raise ValueError(ERROR)
        if entry["digest"] != chained["digest"]:
            raise ValueError(ERROR)
        indices.append(entry["index"])
        roots.append(entry["rootHash"])
    state = dict(chained)
    state["state"] = "logged"
    state["stage"] = "tlog"
    state["stages"] = list(STAGES[:3])
    state["indices"] = sorted(indices)
    state["roots"] = sorted(set(roots))
    state["logs"] = sorted({entry["logId"] for entry in chained["entries"]})
    return state


def _identity_match(pattern, san):
    # A lone "*" is never a valid identity pattern.
    if pattern == "*":
        return False
    if pattern.endswith("*"):
        return san.startswith(pattern[:-1])
    return pattern == san


def match_identity(logged, policy):
    """Decide whether the leaf certificate satisfies the issuer policy."""
    if logged.get("state") != "logged":
        return logged
    if not isinstance(policy, dict) or set(policy) != {"issuers", "identities"}:
        raise ValueError(ERROR)
    issuers = policy["issuers"]
    if not isinstance(issuers, (list, tuple)) or not 1 <= len(issuers) <= MAX_ROOTS:
        raise ValueError(ERROR)
    identities = policy["identities"]
    if not isinstance(identities, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(identities) <= MAX_ROOTS:
        raise ValueError(ERROR)
    leaf = logged["certs"][0]
    allowed = [_text(item, MAX_NAME) for item in issuers]
    if leaf["oidc"] not in allowed:
        raise ValueError(ERROR)
    matched = ""
    for pattern in identities:
        text = _text(pattern, MAX_NAME)
        if text == "*":
            raise ValueError(ERROR)
        if _identity_match(text, leaf["san"]):
            matched = text
            break
    if not matched:
        raise ValueError(ERROR)
    state = dict(logged)
    state["state"] = "identified"
    state["stage"] = "identity"
    state["stages"] = list(STAGES[:4])
    state["identity"] = matched
    state["issuer"] = leaf["oidc"]
    state["subject"] = leaf["san"]
    return state


def run_verification(bundle, roots, log_keys, policy, now=0, expected=""):
    """Drive parse, chain, tlog, identity and verdict over one bundle."""
    if not isinstance(expected, str):
        raise ValueError(ERROR)
    try:
        parsed = parse_bundle(bundle)
    except ValueError:
        return _reject("parse", "malformed_bundle")
    try:
        chained = verify_chain(parsed, roots, now)
    except ValueError:
        return _reject("chain", "untrusted_chain")
    try:
        logged = verify_inclusion(chained, log_keys, now)
    except ValueError:
        return _reject("tlog", "log_mismatch")
    try:
        identified = match_identity(logged, policy)
    except ValueError:
        return _reject("identity", "identity_denied")
    if not expected:
        # Nothing to settle against: stop after the four checked stages.
        return identified
    if _hex(expected, 64) != identified["digest"]:
        return _reject("verdict", "digest_mismatch")
    return {
        "state": "verified",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "digest": identified["digest"],
        "identity": identified["identity"],
        "issuer": identified["issuer"],
        "subject": identified["subject"],
        "indices": identified["indices"],
        "roots": identified["roots"],
        "logs": sorted(identified["logs"]),
        "chain": identified["chain"],
    }
