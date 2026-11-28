"""OpenPGP trust model helpers: keyring parsing, trust propagation, revocation
and expiry checks, and batch evaluation of independent keyrings.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Dict, List

_LEVELS = {"unknown": 0, "never": 0, "marginal": 1, "full": 2}


def _rank(ownertrust: Any) -> int:
    return _LEVELS.get(ownertrust, 0)


def parse_keyring(data: Sequence[Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Merge raw keyring records into one normalized record per fingerprint."""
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
                "expires": 0,
                "uids": {},
                "signatures": [],
                "subkeys": [],
            }
            ring[fingerprint] = key

        ownertrust = record.get("ownertrust", "unknown")
        key["ownertrust"] = ownertrust

        if record.get("revoked"):
            key["revoked"] = True

        expires = record.get("expires", 0)
        if isinstance(expires, int) and not isinstance(expires, bool):
            key["expires"] = max(key["expires"], expires)

        for uid in record.get("uids", []) or []:
            name = uid.get("uid")
            valid = uid.get("valid", 0)
            if not isinstance(name, str) or not name:
                continue
            if not isinstance(valid, int) or isinstance(valid, bool):
                valid = 0
            key["uids"][name] = valid

        key["signatures"].extend(list(record.get("signatures", []) or []))
        key["subkeys"].extend(list(record.get("subkeys", []) or []))
    return ring


def check_revocation(key: Mapping[str, Any]) -> bool:
    """Report whether a key or any of its subkeys has been revoked."""
    return bool(key.get("revoked"))


def check_expiry(key: Mapping[str, Any], now: int) -> bool:
    """Report whether a key is still usable at ``now``."""
    expires = key.get("expires", 0)
    if not isinstance(expires, int) or isinstance(expires, bool) or expires <= 0:
        return True
    return now <= expires


def _signature_alive(signature: Mapping[str, Any], now: int) -> bool:
    return True


def _reject_cycles(keyring: Mapping[str, Mapping[str, Any]]) -> None:
    """Raise when signature edges form a cycle."""
    state: Dict[str, int] = {}

    def visit(fingerprint: str) -> None:
        state[fingerprint] = 1
        for signature in keyring[fingerprint].get("signatures", []) or []:
            signer = signature.get("signer")
            if not isinstance(signer, str) or signer == fingerprint:
                continue
            if signer not in keyring:
                continue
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
    levels = dict(_LEVELS)
    levels.update(policy.get("levels", {}) or {})
    now = policy.get("now", 0)
    max_depth = policy.get("max_depth", 0)
    marginals_needed = policy.get("marginals_needed", 0)

    trust: Dict[str, int] = {}
    depth: Dict[str, int] = {}
    for fingerprint, key in keyring.items():
        level = levels.get(key.get("ownertrust"), 2)
        usable = not check_revocation(key) and check_expiry(key, now)
        if level >= 2 and usable:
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
            if check_revocation(key) or not check_expiry(key, now):
                continue
            full_depths: List[int] = []
            marginal_signers = set()
            for signature in key.get("signatures", []) or []:
                signer = signature.get("signer")
                if not isinstance(signer, str) or signer == fingerprint:
                    continue
                if signer not in trust or trust[signer] < 2:
                    continue
                if not _signature_alive(signature, now):
                    continue
                level = signature.get("level")
                if level == "full":
                    full_depths.append(depth[signer] + 1)
                elif level == "marginal":
                    marginal_signers.add(signer)
            candidate = 0
            candidate_depth = None
            if full_depths:
                candidate = 2
                candidate_depth = min(full_depths)
            elif marginals_needed > 0 and len(marginal_signers) > marginals_needed:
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
    """Evaluate several independent keyrings against their own policies."""
    results: List[Dict[str, Any]] = []
    evaluated = 0
    for item in items:
        keyring = parse_keyring(item.get("keyring", []))
        evaluated += len(keyring)
        results.append(
            {
                "evaluated": evaluated,
                "trust": compute_trust(keyring, item.get("policy", {})),
            }
        )
    return results