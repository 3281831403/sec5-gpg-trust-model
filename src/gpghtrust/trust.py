"""OpenPGP trust model helpers: keyring parsing, trust propagation, revocation
and expiry checks, and batch evaluation of independent keyrings.

Contract summary
----------------
* Records sharing a fingerprint are merged field by field, always keeping the
  strongest value.  The merged result is independent of record order.
* Unrecognized ownertrust levels count as no trust.
* Repeated user IDs keep the higher validity value.
* Revocation is a logical OR: a revoked subkey makes the whole key unusable.
* Expiry times are merged by keeping the latest one; ``0`` (or an absent /
  invalid value) means "never expires" and therefore wins over concrete times.
* Trust only propagates from full-trust, non-revoked, non-expired anchors at
  depth zero.  A full signature grants full trust; marginal signatures grant
  marginal trust only when the number of distinct eligible signers reaches the
  policy threshold (equality is enough).
* A key may only sign further down while its depth is strictly below
  ``max_depth``.  Self signatures are ignored; expired signatures do not count;
  signatures without an expiry time never expire.
* Signature cycles reject the whole keyring with a ``cycle`` error.
* Batch items evaluate independent keyrings; counts never carry over.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Dict, List

# Canonical ownertrust ranks.  Anything outside this map carries no trust.
_LEVELS = {"unknown": 0, "never": 0, "marginal": 1, "full": 2}


def _rank(ownertrust: Any, levels: Mapping[str, int] | None = None) -> int:
    """Rank of an ownertrust value; unknown/unrecognized values rank at zero."""
    table = _LEVELS if levels is None else {**_LEVELS, **levels}
    value = table.get(ownertrust, 0)
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _as_timestamp(value: Any) -> int:
    """Normalize an expiry timestamp; invalid values mean "never" (0)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def parse_keyring(data: Sequence[Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Merge raw keyring records into one normalized record per fingerprint.

    Every merged field keeps its strongest value so the outcome does not depend
    on the arrival order of the records.
    """
    ring: Dict[str, Dict[str, Any]] = {}
    for record in data:
        if not isinstance(record, Mapping):
            raise ValueError("bad-keyring")
        fingerprint = record.get("fingerprint")
        if not isinstance(fingerprint, str) or not fingerprint:
            raise ValueError("bad-keyring")
        key = ring.get(fingerprint)
        if key is None:
            key = {
                "fingerprint": fingerprint,
                "ownertrust": "unknown",
                "revoked": False,
                # None = no expiry information seen yet; 0 = never expires.
                "expires": None,
                "uids": {},
                "signatures": [],
                "subkeys": [],
            }
            ring[fingerprint] = key

        # Own trust: keep the strongest recognized level.  Unknown or
        # unrecognized values are treated as no trust ("unknown"), so a later
        # weak or garbage value can never downgrade a stronger level.  Only
        # values whose canonical rank exceeds the current one replace it,
        # which makes the merge independent of record order.
        ownertrust = record.get("ownertrust", "unknown")
        if _rank(ownertrust) > _rank(key["ownertrust"]):
            key["ownertrust"] = ownertrust

        # Revocation is a logical OR across records.
        if record.get("revoked"):
            key["revoked"] = True

        # Expiry: a missing field contributes nothing; an explicit zero means
        # "never expires" (the strongest value) and always wins; otherwise the
        # latest concrete timestamp wins.  All branches are commutative, so
        # the merge does not depend on record order.
        raw_expires = record.get("expires")
        if raw_expires is not None:
            expires = _as_timestamp(raw_expires)
            if expires == 0 or key["expires"] == 0:
                key["expires"] = 0
            elif key["expires"] is None:
                key["expires"] = expires
            else:
                key["expires"] = max(key["expires"], expires)

        # Repeated UIDs retain the higher validity.
        for uid in record.get("uids", []) or []:
            if not isinstance(uid, Mapping):
                continue
            name = uid.get("uid")
            valid = uid.get("valid", 0)
            if not isinstance(name, str) or not name:
                continue
            if not isinstance(valid, int) or isinstance(valid, bool):
                valid = 0
            previous = key["uids"].get(name, 0)
            key["uids"][name] = max(previous, valid)

        key["signatures"].extend(list(record.get("signatures", []) or []))
        key["subkeys"].extend(list(record.get("subkeys", []) or []))

    # Normalize: keys without any expiry information never expire (0).
    for key in ring.values():
        if key["expires"] is None:
            key["expires"] = 0
    return ring


def check_revocation(key: Mapping[str, Any]) -> bool:
    """Report whether a key or any of its subkeys has been revoked."""
    if key.get("revoked"):
        return True
    for subkey in key.get("subkeys", []) or []:
        if isinstance(subkey, Mapping) and subkey.get("revoked"):
            return True
    return False


def check_expiry(key: Mapping[str, Any], now: int) -> bool:
    """Report whether a key is still usable at ``now``.

    The boundary is exclusive: a key expiring at ``t`` is usable while
    ``now < t``; reaching ``t`` already means expired.  A zero/absent expiry
    timestamp means the key never expires.  Expiry information may live on
    subkeys as well, and an expired subkey makes the whole key unusable under
    the same comparison rule.
    """
    expires = _as_timestamp(key.get("expires", 0))
    if expires != 0 and now >= expires:
        return False
    for subkey in key.get("subkeys", []) or []:
        if not isinstance(subkey, Mapping):
            continue
        sub_expires = _as_timestamp(subkey.get("expires", 0))
        if sub_expires != 0 and now >= sub_expires:
            return False
    return True


def _signature_alive(signature: Mapping[str, Any], now: int) -> bool:
    """Whether a signature still counts at ``now``.

    A signature without an expiry timestamp is valid forever; one carrying an
    expiry time stops counting once ``now`` reaches that time.
    """
    if not isinstance(signature, Mapping):
        return False
    expires = signature.get("expires", 0)
    if expires is None:
        return True
    if not isinstance(expires, int) or isinstance(expires, bool) or expires <= 0:
        return True
    return now < expires


def _reject_cycles(keyring: Mapping[str, Mapping[str, Any]]) -> None:
    """Raise ``cycle`` when signature edges (ignoring self signatures) loop."""
    state: Dict[str, int] = {}

    def outgoing(fingerprint: str) -> List[str]:
        neighbors: List[str] = []
        for signature in keyring[fingerprint].get("signatures", []) or []:
            if not isinstance(signature, Mapping):
                continue
            signer = signature.get("signer")
            if not isinstance(signer, str) or signer == fingerprint:
                continue
            if signer not in keyring:
                continue
            neighbors.append(signer)
        return neighbors

    def visit(fingerprint: str) -> None:
        state[fingerprint] = 1
        for signer in outgoing(fingerprint):
            mark = state.get(signer, 0)
            if mark == 1:
                raise ValueError("cycle")
            if mark == 0:
                visit(signer)
        state[fingerprint] = 2

    for fingerprint in keyring:
        if state.get(fingerprint, 0) == 0:
            visit(fingerprint)


def compute_trust(
    keyring: Mapping[str, Mapping[str, Any]],
    policy: Mapping[str, Any],
) -> Dict[str, Dict[str, int]]:
    """Propagate ownertrust through signatures within the configured budget."""
    # Structural validation first: a cyclic keyring is rejected wholesale,
    # never evaluated into partial results.
    _reject_cycles(keyring)

    policy_levels = policy.get("levels", {}) or {}
    if not isinstance(policy_levels, Mapping):
        policy_levels = {}
    levels = {**_LEVELS, **policy_levels}
    now = policy.get("now", 0)
    max_depth = policy.get("max_depth", 0)
    marginals_needed = policy.get("marginals_needed", 0)

    trust: Dict[str, int] = {}
    depth: Dict[str, int] = {}

    # Anchors: full-trust keys that are themselves usable.  Their depth is
    # zero.  Unknown or unrecognized ownertrust always ranks as no trust.
    for fingerprint, key in keyring.items():
        usable = not check_revocation(key) and check_expiry(key, now)
        if _rank(key.get("ownertrust"), levels) >= 2 and usable:
            trust[fingerprint] = 2
        else:
            trust[fingerprint] = 0
        depth[fingerprint] = 0

    changed = True
    while changed:
        changed = False
        for fingerprint, key in keyring.items():
            if trust[fingerprint] >= 2:
                continue
            # Revoked or expired keys can never gain trust.
            if check_revocation(key) or not check_expiry(key, now):
                continue

            full_depths: List[int] = []
            marginal_signers = set()
            for signature in key.get("signatures", []) or []:
                if not isinstance(signature, Mapping):
                    continue
                signer = signature.get("signer")
                # Self signatures never count.
                if not isinstance(signer, str) or signer == fingerprint:
                    continue
                if signer not in trust:
                    continue
                # Only full-trust, usable keys are qualified introducers, and
                # they must still be strictly inside the depth budget.
                if trust[signer] < 2:
                    continue
                if depth[signer] >= max_depth:
                    continue
                if not _signature_alive(signature, now):
                    continue
                level = signature.get("level")
                if level == "full":
                    full_depths.append(depth[signer] + 1)
                elif level == "marginal":
                    # A set collapses multiple signatures by the same key.
                    marginal_signers.add(signer)

            candidate = 0
            candidate_depth = None
            if full_depths:
                # A full signature is enough for full trust.
                candidate = 2
                candidate_depth = min(full_depths)
            elif marginals_needed > 0 and len(marginal_signers) >= marginals_needed:
                # Reaching the threshold exactly is sufficient.
                candidate = 1
                candidate_depth = min(depth[signer] + 1 for signer in marginal_signers)

            if candidate > trust[fingerprint]:
                trust[fingerprint] = candidate
                depth[fingerprint] = candidate_depth
                changed = True

    return {
        fingerprint: {"trust": trust[fingerprint], "depth": depth[fingerprint]}
        for fingerprint in keyring
    }


def batch_trust(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Evaluate several independent keyrings against their own policies.

    Each item parses and counts only its own keyring; neither counts nor trust
    results are inherited from a previous item.
    """
    results: List[Dict[str, Any]] = []
    for item in items:
        keyring = parse_keyring(item.get("keyring", []))
        results.append(
            {
                "evaluated": len(keyring),
                "trust": compute_trust(keyring, item.get("policy", {})),
            }
        )
    return results
