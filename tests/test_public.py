"""Public smoke tests for OpenPGP trust propagation."""

from __future__ import annotations

from gpghtrust import batch_trust, check_expiry, compute_trust, parse_keyring

POLICY = {"now": 0, "max_depth": 2, "marginals_needed": 2}


def test_duplicate_uid_keeps_the_stronger_validity() -> None:
    ring = parse_keyring(
        [
            {"fingerprint": "F1", "uids": [{"uid": "alice@example.org", "valid": 1}]},
            {"fingerprint": "F1", "uids": [{"uid": "alice@example.org", "valid": 0}]},
        ]
    )
    assert ring["F1"]["uids"] == {"alice@example.org": 1}


def test_key_expiry_boundary_is_exclusive() -> None:
    key = {"fingerprint": "F1", "expires": 100}
    assert check_expiry(key, 99) is True
    assert check_expiry(key, 100) is False
    assert check_expiry({"fingerprint": "F1", "expires": 0}, 10**9) is True


def test_marginal_threshold_is_inclusive() -> None:
    ring = parse_keyring(
        [
            {"fingerprint": "R1", "ownertrust": "full"},
            {"fingerprint": "R2", "ownertrust": "full"},
            {
                "fingerprint": "K",
                "signatures": [
                    {"signer": "R1", "level": "marginal"},
                    {"signer": "R2", "level": "marginal"},
                ],
            },
        ]
    )
    trust = compute_trust(ring, POLICY)
    assert trust["K"] == {"trust": 1, "depth": 1}


def test_propagation_stops_at_the_depth_budget() -> None:
    ring = parse_keyring(
        [
            {"fingerprint": "R", "ownertrust": "full"},
            {"fingerprint": "A", "signatures": [{"signer": "R", "level": "full"}]},
            {"fingerprint": "B", "signatures": [{"signer": "A", "level": "full"}]},
        ]
    )
    trust = compute_trust(ring, {"now": 0, "max_depth": 1, "marginals_needed": 1})
    assert trust == {
        "R": {"trust": 2, "depth": 0},
        "A": {"trust": 2, "depth": 1},
        "B": {"trust": 0, "depth": 0},
    }


def test_batch_items_count_only_their_own_keys() -> None:
    items = [
        {"keyring": [{"fingerprint": "F1"}, {"fingerprint": "F2"}], "policy": POLICY},
        {"keyring": [{"fingerprint": "F3"}], "policy": POLICY},
    ]
    results = batch_trust(items)
    assert [item["evaluated"] for item in results] == [2, 1]