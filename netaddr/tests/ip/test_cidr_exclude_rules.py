"""Tests for generating "allow minus deny" prefix lists.

These tests model the rule generator of a dual-stack edge firewall.  It keeps
two pools of prefixes, the allowed supernets (permit candidates) and the
blocked ranges (deny list), and produces the permit rules by removing every
blocked range from the allowed supernets one entry at a time.  The prefixes
that are left over after one removal are the input of the next removal and,
once the whole deny list has been applied, the remaining prefixes are emitted
verbatim as permit rules.

Expectations follow the documented contract of ``cidr_exclude``
("Removes an exclude IP address or subnet from target IP subnet", returning
the `IPNetwork` objects remaining after exclusion) and the difference
operation of ``IPSet`` (all addresses in the first set that are not in the
second).  So for any allow/deny pair the emitted prefixes must:

* cover exactly ``allowed - blocked`` as a set of addresses - no address in
  excess (that would permit traffic the deny list forbids) and no address
  missing (that would break traffic the allow list permits),
* belong to the same address family as the allowed supernet they came from -
  an exclusion of the other family removes nothing,
* not overlap each other,
* be the minimal number of prefixes (merging them again must reproduce the
  very same list),
* be sorted by address, ascending.
"""

import random

import pytest

from netaddr import IPNetwork, IPSet, cidr_exclude, cidr_merge


def _permitted(allowed, blocked):
    """Chain ``cidr_exclude`` over the deny list, feeding every step forward.

    The permit pool denotes a set of addresses, so it is first reduced to its
    canonical, minimal prefix list; that list is the input of the first deny.
    """
    remaining = list(IPSet(allowed).iter_cidrs())
    steps = [list(remaining)]
    for deny in blocked:
        remaining = [prefix for supernet in remaining for prefix in cidr_exclude(supernet, deny)]
        steps.append(list(remaining))
    return steps


def _expected(allowed, blocked):
    """The reference permit rules: the address-set difference, canonicalized."""
    return list((IPSet(allowed) - IPSet(blocked)).iter_cidrs())


def _assert_valid_rules(prefixes, allowed, blocked):
    """Assert the full documented contract for one set of permit rules."""
    allowed = list(IPSet(allowed).iter_cidrs())
    expected = _expected(allowed, blocked)

    # Exactly allowed - blocked, no over-permit and no under-permit.
    assert prefixes == expected
    assert IPSet(prefixes) == IPSet(allowed) - IPSet(blocked)

    # Members of the output are prefixes, not single addresses, and they come
    # from an allowed supernet of the same family.
    for prefix in prefixes:
        assert isinstance(prefix, IPNetwork)
        assert prefix.version == IPNetwork(prefix).version
        assert any(prefix in supernet for supernet in allowed)

    # No emitted prefix may still contain a denied address.
    for prefix in prefixes:
        assert not IPSet([prefix]) & IPSet(blocked)

    # Sorted ascending by address, same-family entries first for v4 then v6.
    assert prefixes == sorted(prefixes, key=lambda prefix: (prefix.version, prefix.first))

    # No duplicates and no overlaps between neighbours of the same family.
    assert len(set(prefixes)) == len(prefixes)
    for previous, current in zip(prefixes, prefixes[1:]):
        if previous.version == current.version:
            assert previous.last < current.first
    assert IPSet(prefixes).size == sum(prefix.size for prefix in prefixes)

    # Minimal prefix count: merging the result again must be a no-op.
    assert cidr_merge(prefixes) == prefixes


V4_SINGLE_CASES = [
    # Deny in the middle of the supernet, at either edge, on a boundary,
    # an exact match, a supernet and an unrelated/adjacent range.
    ('10.0.0.0/24', '10.0.0.64/27'),
    ('10.0.0.0/24', '10.0.0.0/25'),
    ('10.0.0.0/24', '10.0.0.128/25'),
    ('10.0.0.0/24', '10.0.0.0/32'),
    ('10.0.0.0/24', '10.0.0.255/32'),
    ('10.0.0.0/24', '10.0.0.1/32'),
    ('10.0.0.0/24', '10.0.0.0/24'),
    ('10.0.0.0/24', '10.0.0.0/23'),
    ('10.0.0.0/24', '10.0.0.0/8'),
    ('10.0.0.0/24', '10.0.1.0/24'),
    ('10.0.0.0/24', '10.0.1.0/25'),
    ('10.0.0.0/24', '9.255.255.128/25'),
    ('10.0.0.0/8', '10.0.0.0/24'),
    ('10.0.0.0/8', '10.0.0.0/9'),
    ('10.0.0.0/8', '10.128.0.0/9'),
    ('10.0.0.0/8', '10.64.0.0/10'),
    ('0.0.0.0/0', '0.0.0.0/32'),
    ('0.0.0.0/0', '255.255.255.255/32'),
    ('0.0.0.0/0', '128.0.0.0/1'),
    ('192.168.0.0/16', '192.168.128.0/17'),
]

V6_SINGLE_CASES = [
    ('2001:db8::/64', '2001:db8::1/128'),
    ('2001:db8::/64', '2001:db8::/65'),
    ('2001:db8::/64', '2001:db8:0:0:8000::/65'),
    ('2001:db8::/64', '2001:db8::/64'),
    ('2001:db8::/64', '2001:db8::/63'),
    ('2001:db8::/64', '2001:db8:1::/64'),
    ('2001:db8::/48', '2001:db8:1::/64'),
    ('2001:db8::/32', '2001:db8:1::/48'),
    ('::/0', '::1/128'),
    ('::/0', '::/64'),
    ('::/0', '8000::/1'),
]

# A deny entry from the other address family must not be deducted at all, even
# when its numeric span happens to overlap the allowed supernet.
CROSS_FAMILY_SINGLE_CASES = [
    ('10.0.0.0/24', '::/96'),
    ('10.0.0.0/24', '::/64'),
    ('10.0.0.0/24', '::/0'),
    ('10.0.0.0/8', '::/0'),
    ('0.0.0.0/0', '::/0'),
    ('0.0.0.0/0', '::/96'),
    ('0.0.0.0/0', '::/64'),
    ('0.0.0.0/0', '8000::/1'),
    ('10.0.0.0/24', '::1/128'),
    ('10.0.0.0/24', '2001:db8::/64'),
    ('::/64', '10.0.0.0/8'),
    ('::/0', '10.0.0.0/8'),
    ('::/0', '0.0.0.0/0'),
    ('::/96', '10.0.0.0/8'),
    ('::/128', '0.0.0.0/8'),
    ('::10.0.0.0/96', '10.0.0.0/8'),
    ('::192.168.0.0/112', '192.168.0.0/8'),
    ('::/32', '0.0.0.0/0'),
    ('2001:db8::/32', '0.0.0.0/0'),
    ('2001:db8::/64', '10.0.0.0/8'),
]

ALLOWED_V4 = ['10.0.0.0/16', '10.1.0.0/17', '10.128.0.0/17', '192.168.16.0/20']
BLOCKED_V4 = [
    '10.0.0.0/24',
    '10.0.128.0/17',
    '10.1.0.0/18',
    '10.128.64.0/18',
    '10.128.0.0/17',
    '10.0.0.0/25',
    '10.0.0.0/24',
    '10.1.192.0/18',
    '192.168.16.0/22',
    '10.0.0.200/32',
    '172.16.0.0/12',
]

ALLOWED_V6 = ['2001:db8::/48', '2001:db8:1::/48', '2001:db9::/64']
BLOCKED_V6 = [
    '2001:db8::/64',
    '2001:db8:8000::/49',
    '2001:db8::/65',
    '2001:db8:1::/64',
    '2001:db9::/64',
    '2001:db8::1/128',
    '2001:dc0::/64',
]

ALLOWED_DUAL_STACK = ['10.0.0.0/16', '2001:db8::/48', '192.168.16.0/20']
BLOCKED_DUAL_STACK = [
    '10.0.0.0/24',
    '::/0',
    '2001:db8::/64',
    '10.0.128.0/17',
    '::/96',
    '2001:db8:0:0:8000::/65',
    '192.168.16.0/22',
    '10.0.0.0/25',
    '10.0.0.0/24',
    '172.16.0.0/12',
    '2001:db8::1/128',
]

ALLOWED_DUAL_STACK_OVERLAP = ['10.0.0.0/8', '::/0']
BLOCKED_DUAL_STACK_OVERLAP = [
    '::/0',
    '10.0.0.0/9',
    '::/64',
    '10.128.0.0/9',
    '::/96',
    '0.0.0.0/0',
    '::/32',
]

SEQUENCE_CASES = [
    (ALLOWED_V4, BLOCKED_V4),
    (ALLOWED_V6, BLOCKED_V6),
    (ALLOWED_DUAL_STACK, BLOCKED_DUAL_STACK),
    (ALLOWED_DUAL_STACK_OVERLAP, BLOCKED_DUAL_STACK_OVERLAP),
]

SEQUENCE_IDS = [
    '%s__%s' % (','.join(allowed), ','.join(blocked)) for allowed, blocked in SEQUENCE_CASES
]


@pytest.mark.parametrize('allowed,deny', V4_SINGLE_CASES, ids=lambda x: str(x))
def test_single_exclusion_v4(allowed, deny):
    steps = _permitted([allowed], [deny])

    # One deny entry does not change the input of the deduction.
    assert steps[0] == list(IPSet([allowed]).iter_cidrs())
    _assert_valid_rules(steps[-1], [allowed], [deny])


@pytest.mark.parametrize('allowed,deny', V6_SINGLE_CASES, ids=lambda x: str(x))
def test_single_exclusion_v6(allowed, deny):
    steps = _permitted([allowed], [deny])

    assert steps[0] == list(IPSet([allowed]).iter_cidrs())
    _assert_valid_rules(steps[-1], [allowed], [deny])


@pytest.mark.parametrize('allowed,deny', CROSS_FAMILY_SINGLE_CASES, ids=lambda x: str(x))
def test_single_exclusion_other_address_family(allowed, deny):
    """A deny entry of the other family removes nothing and raises nothing."""
    steps = _permitted([allowed], [deny])

    # The allowed supernet survives as-is and keeps its own address family.
    assert steps[-1] == list(IPSet([allowed]).iter_cidrs())
    assert [prefix.version for prefix in steps[-1]] == [IPNetwork(allowed).version]
    _assert_valid_rules(steps[-1], [allowed], [deny])


@pytest.mark.parametrize('allowed,blocked', SEQUENCE_CASES, ids=SEQUENCE_IDS)
def test_whole_deny_list_is_deducted(allowed, blocked):
    steps = _permitted(allowed, blocked)

    # Every intermediate prefix list is exactly the addresses permitted after
    # the deny entries consumed so far, so each one is a valid rule set.
    for index, prefixes in enumerate(steps):
        _assert_valid_rules(prefixes, allowed, blocked[:index])

    # After the complete deny list the emitted prefixes cover exactly the
    # address difference, for both families.
    _assert_valid_rules(steps[-1], allowed, blocked)


@pytest.mark.parametrize('allowed,blocked', SEQUENCE_CASES, ids=SEQUENCE_IDS)
def test_deny_list_order_is_irrelevant(allowed, blocked):
    expected = _expected(allowed, blocked)

    for deny_order in (list(reversed(blocked)), blocked[1:] + blocked[:1]):
        steps = _permitted(allowed, deny_order)
        for index, prefixes in enumerate(steps):
            _assert_valid_rules(prefixes, allowed, deny_order[:index])
        _assert_valid_rules(steps[-1], allowed, deny_order)
        assert steps[-1] == expected


V4_POOL = ['10.0.0.0/24', '10.0.2.0/24', '10.0.4.0/24', '10.0.6.0/24']
V6_POOL = ['2001:db8:0::/64', '2001:db8:2::/64', '2001:db8:4::/64']


@pytest.mark.parametrize(
    'pool,deny',
    [
        (V4_POOL, '10.0.2.0/25'),
        (V4_POOL, '10.0.4.0/28'),
        (V6_POOL, '2001:db8:2::/65'),
        (V6_POOL, '2001:db8:4::1/128'),
    ],
    ids=str,
)
def test_exclusion_reaches_inside_an_multi_supernet_pool(pool, deny):
    """A mid-supernet deny is deducted from its owner only, in either family."""
    steps = _permitted(pool, [deny])

    # The pool is built from non-mergeable prefixes, so every entry is intact
    # before the deduction and the emitted rules must start out identical.
    assert steps[0] == [IPNetwork(supernet) for supernet in pool]

    denied = IPNetwork(deny)
    fractured = [prefix for prefix in steps[-1] if prefix in denied]
    assert fractured == []
    assert [prefix for prefix in steps[-1] if denied in prefix] == []

    # Every other supernet of the pool is still one of the emitted rules.
    for supernet in pool:
        if denied in IPNetwork(supernet):
            continue
        assert IPNetwork(supernet) in steps[-1]

    _assert_valid_rules(steps[-1], pool, [deny])


def _random_prefix(rng, version):
    if version == 4:
        prefixlen = rng.choice([0, 4, 8, 12, 16, 20, 24, 28, 30, 32])
        value = rng.getrandbits(32) & ~((1 << (32 - prefixlen)) - 1) if prefixlen < 32 else 0
        return IPNetwork((value, prefixlen), version=4)

    prefixlen = rng.choice([0, 16, 32, 48, 64, 96, 112, 120, 128])
    value = rng.getrandbits(128) & ~((1 << (128 - prefixlen)) - 1) if prefixlen < 128 else 0
    return IPNetwork((value, prefixlen), version=6)


def _disjoint_minimal(prefixes):
    """Keep a canonical, non-overlapping supernet list (its own emit state)."""
    return list(IPSet(prefixes).iter_cidrs()) if prefixes else []


@pytest.mark.parametrize('seed', [11, 23, 37, 59, 71])
def test_random_dual_stack_deny_lists(seed):
    """Property check: arbitrary dual-stack allow/deny pairs keep the contract."""
    rng = random.Random(seed)

    for _ in range(60):
        allowed = _disjoint_minimal(
            [_random_prefix(rng, rng.choice([4, 4, 6])) for _ in range(rng.randint(0, 3))]
        )
        blocked = [_random_prefix(rng, rng.choice([4, 4, 6, 6])) for _ in range(rng.randint(0, 5))]

        steps = _permitted(allowed, blocked)
        for index, prefixes in enumerate(steps):
            _assert_valid_rules(prefixes, allowed, blocked[:index])

        # Re-feeding the emitted rules through the same deduction is stable:
        # the rule set already avoids every deny entry.
        assert _permitted(steps[-1], blocked)[-1] == steps[-1]
