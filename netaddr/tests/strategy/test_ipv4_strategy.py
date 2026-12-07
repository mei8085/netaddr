import pytest

from netaddr import INET_ATON, INET_PTON, AddrFormatError, ZEROFILL
from netaddr.strategy import ipv4


def test_strategy_ipv4():
    b = '11000000.00000000.00000010.00000001'
    i = 3221225985
    t = (192, 0, 2, 1)
    s = '192.0.2.1'
    bin_val = '0b11000000000000000000001000000001'
    p = b'\xc0\x00\x02\x01'

    assert ipv4.bits_to_int(b) == i
    assert ipv4.int_to_bits(i) == b
    assert ipv4.int_to_str(i) == s
    assert ipv4.int_to_words(i) == t
    assert ipv4.int_to_bin(i) == bin_val
    assert ipv4.int_to_bin(i) == bin_val
    assert ipv4.bin_to_int(bin_val) == i
    assert ipv4.words_to_int(t) == i
    assert ipv4.words_to_int(list(t)) == i
    assert ipv4.valid_bin(bin_val)
    assert ipv4.int_to_packed(i) == p
    assert ipv4.packed_to_int(p) == i


# -----------------------------------------------------------------------------
# Canonical addresses that every parsing mode must accept and round-trip to the
# same integer/canonical string. These are the only presentation forms accepted
# by POSIX inet_pton(AF_INET, ...): exactly four decimal octets, 0-255, no
# leading zeros beyond the single digit '0'.
# -----------------------------------------------------------------------------
CANONICAL_ADDRESSES = [
    '0.0.0.0',
    '10.0.0.1',
    '127.0.0.1',
    '192.0.2.1',
    '10.20.30.40',
    '255.0.255.255',
    '255.255.255.255',
]

ALL_PARSE_FLAGS = [
    0,
    INET_PTON,
    INET_ATON,
    ZEROFILL,
    INET_ATON | ZEROFILL,
    INET_PTON | ZEROFILL,
]


@pytest.mark.parametrize('address', CANONICAL_ADDRESSES)
@pytest.mark.parametrize('flags', ALL_PARSE_FLAGS)
def test_canonical_addresses_parse_identically_under_every_flag_set(address, flags):
    expected_int = ipv4.str_to_int(address)
    assert ipv4.str_to_int(address, flags) == expected_int
    assert ipv4.int_to_str(ipv4.str_to_int(address, flags)) == address
    assert ipv4.valid_str(address, flags) is True


# -----------------------------------------------------------------------------
# INET_PTON semantics (also the default when flags == 0).
#
# POSIX inet_pton(AF_INET, src) accepts only dotted-decimal strings made of
# exactly four decimal octets in the range 0-255. It has no support for:
#   * partial/abbreviated addresses (1-3 octets),
#   * hexadecimal (0x...) or octal (leading zero) octets,
#   * octet values above 255,
#   * empty octets or more than four octets.
# The library rejects leading-zero octets up front regardless of the platform,
# so the same outcome is guaranteed everywhere (see the INET_PTON docs).
# -----------------------------------------------------------------------------
PTON_REJECTED_ADDRESSES = [
    # leading-zero ("zero-filled") octets - never interpreted as octal, always
    # rejected as a format error instead of being silently remapped.
    '010.001.002.003',
    '010.020.030.040',
    '010.0.0.1',
    '10.01.0.1',
    '10.0.00.1',
    '10.0.1.01',
    '0177.0.0.1',
    '000.000.000.000',
    '1.2.3.00',
    # abbreviated / partial addresses - inet_pton requires all four octets.
    '10',
    '10.1',
    '10.1.2',
    '0177',
    '0',
    '0.0',
    '0.0.0',
    # non-decimal octets - inet_pton only understands decimal.
    '0x7f',
    '0x7f.1',
    '0177.1',
    '0x7f.0x1',
    '1.0x0f',
    '1.2.3.0x4',
    # out of range / malformed octet structure.
    '255.255.255.256',
    '999.1.1.1',
    '1.2.3.256',
    '1.2.3.4.5',
    '',
    '...',
    '1.2.3.',
    '.1.2.3',
    '1..2.3',
    '0x',
    '0x0g',
    'abc',
    # other address families and unrelated junk.
    'fe80::',
    '::1',
]


@pytest.mark.parametrize('address', PTON_REJECTED_ADDRESSES)
@pytest.mark.parametrize('flags', [0, INET_PTON])
def test_inet_pton_mode_rejects_non_canonical_addresses(address, flags):
    with pytest.raises(AddrFormatError):
        ipv4.str_to_int(address, flags)
    assert ipv4.valid_str(address, flags) is False


# -----------------------------------------------------------------------------
# INET_ATON semantics (legacy, permissive, following POSIX inet_aton()).
#
# inet_aton accepts one to four parts, each interpreted as a byte (or group of
# bytes for the trailing part), with values given in decimal, octal (leading
# zero) or hexadecimal (0x prefix). Missing octets are treated as zero on the
# left. Leading zeros are therefore *significant* here: they select octal.
# -----------------------------------------------------------------------------
@pytest.mark.parametrize(
    ('address', 'canonical'),
    [
        # single part -> the whole 32-bit value.
        ('127', '0.0.0.127'),
        ('0177', '0.0.0.127'),
        ('0x7f', '0.0.0.127'),
        ('0X7F', '0.0.0.127'),
        ('256', '0.0.1.0'),
        ('0400', '0.0.1.0'),
        ('0x100', '0.0.1.0'),
        ('4294967295', '255.255.255.255'),
        ('0xffffffff', '255.255.255.255'),
        # two parts -> a.b means a.0.0.b with b consuming 24 bits.
        ('127.1', '127.0.0.1'),
        ('0x7f.1', '127.0.0.1'),
        ('0177.1', '127.0.0.1'),
        ('10.1', '10.0.0.1'),
        ('010.02', '8.0.0.2'),
        ('1.65536', '1.1.0.0'),
        ('1.0x10000', '1.1.0.0'),
        # three parts -> a.b.c means a.b.0.c with c consuming 16 bits.
        ('127.0.1', '127.0.0.1'),
        ('10.1.2', '10.1.0.2'),
        ('1.2.256', '1.2.1.0'),
        # four parts -> ordinary dotted decimal, octal and hex allowed.
        ('127.0.0.1', '127.0.0.1'),
        ('010.001.002.003', '8.1.2.3'),
        ('010.020.030.040', '8.16.24.32'),
        ('010.000.000.001', '8.0.0.1'),
        ('0x7f.0x1', '127.0.0.1'),
        ('0x7f.0x0.0x0.0x1', '127.0.0.1'),
        ('0x7f.0.01', '127.0.0.1'),
        ('1.0x0f', '1.0.0.15'),
        ('1.2.3.0x4', '1.2.3.4'),
        ('1.2.3.010', '1.2.3.8'),
        ('1.2.3.0004', '1.2.3.4'),
        ('1.2.3.00', '1.2.3.0'),
        ('000.000.000.000', '0.0.0.0'),
    ],
)
def test_inet_aton_mode_accepts_legacy_forms(address, canonical):
    parsed = ipv4.str_to_int(address, flags=INET_ATON)
    assert ipv4.int_to_str(parsed) == canonical
    assert ipv4.valid_str(address, INET_ATON) is True


@pytest.mark.parametrize(
    'address',
    [
        # values that overflow the 8/16/24-bit slot assigned to their part.
        '256.1.1.1',
        '999.1.1.1',
        '1.2.3.256',
        '4294967296',
        '0x100000000',
        # octal tokens containing 8/9 digits are not valid octal numbers.
        '08.0.0.1',
        '09.0.0.1',
        # malformed number and separator structure.
        '',
        '...',
        '1.2.3.',
        '.1.2.3',
        '1..2.3',
        '1.2.3.4.5',
        '0x',
        '0x0g',
        'abc',
        '1.2.3.0x',
        '+1',
        '-1',
        '1e3',
        '0b1',
        # other address families.
        'fe80::',
        '::1',
    ],
)
def test_inet_aton_mode_rejects_garbage_with_format_error(address):
    with pytest.raises(AddrFormatError):
        ipv4.str_to_int(address, flags=INET_ATON)
    assert ipv4.valid_str(address, INET_ATON) is False


# -----------------------------------------------------------------------------
# ZEROFILL semantics: leading zeros are stripped and every octet is read as a
# plain decimal *before* parsing. Octal/hexadecimal interpretations are
# therefore impossible under any ZEROFILL combination, and the only accepted
# presentation after normalization is the canonical four-decimal-octet form
# (INET_PTON | ZEROFILL) or the inet_aton part/radix rules applied to decimal
# tokens only (INET_ATON | ZEROFILL).
# -----------------------------------------------------------------------------
@pytest.mark.parametrize(
    ('address', 'canonical'),
    [
        # leading zeros are discarded as decimal padding, never read as octal.
        ('010.001.002.003', '10.1.2.3'),
        ('010.020.030.040', '10.20.30.40'),
        ('010.000.000.001', '10.0.0.1'),
        ('000.000.000.000', '0.0.0.0'),
        ('1.2.3.00', '1.2.3.0'),
        ('1.2.3.0004', '1.2.3.4'),
        # an octal-looking 08/09 is a perfectly fine decimal after stripping.
        ('08.0.0.1', '8.0.0.1'),
        ('09.0.0.1', '9.0.0.1'),
        ('010.08.1.2', '10.8.1.2'),
        # already-canonical input is accepted unchanged.
        ('10.0.0.1', '10.0.0.1'),
        ('255.255.255.255', '255.255.255.255'),
    ],
)
@pytest.mark.parametrize(
    'flags', [ZEROFILL, INET_ATON | ZEROFILL, INET_PTON | ZEROFILL]
)
def test_zerofill_modes_normalize_leading_zeros_decimally(address, canonical, flags):
    parsed = ipv4.str_to_int(address, flags)
    assert ipv4.int_to_str(parsed) == canonical
    assert ipv4.valid_str(address, flags) is True


# Partial (1-3 octet) addresses are accepted only when inet_aton semantics are
# explicitly selected alongside ZEROFILL; strict inet_pton modes still require
# all four octets after normalization.
ATON_ZEROFILL_PARTIAL_ADDRESSES = [
    ('10', '0.0.0.10'),
    ('010', '0.0.0.10'),
    ('10.1', '10.0.0.1'),
    ('010.02', '10.0.0.2'),
    ('10.1.2', '10.1.0.2'),
    ('010.000.001', '10.0.0.1'),
    ('256', '0.0.1.0'),
    ('0400', '0.0.1.144'),
    ('1.65536', '1.1.0.0'),
    ('1.2.256', '1.2.1.0'),
    ('4294967295', '255.255.255.255'),
]


@pytest.mark.parametrize(('address', 'canonical'), ATON_ZEROFILL_PARTIAL_ADDRESSES)
def test_inet_aton_zerofill_accepts_decimal_partial_addresses(address, canonical):
    parsed = ipv4.str_to_int(address, flags=INET_ATON | ZEROFILL)
    assert ipv4.int_to_str(parsed) == canonical
    assert ipv4.valid_str(address, INET_ATON | ZEROFILL) is True


@pytest.mark.parametrize(('address', 'canonical'), ATON_ZEROFILL_PARTIAL_ADDRESSES)
@pytest.mark.parametrize('flags', [ZEROFILL, INET_PTON | ZEROFILL])
def test_pton_zerofill_modes_still_require_four_octets(address, canonical, flags):
    with pytest.raises(AddrFormatError):
        ipv4.str_to_int(address, flags)
    assert ipv4.valid_str(address, flags) is False


# Fields that cannot be decimalized or that remain structurally invalid must, in
# every ZEROFILL mode, surface as an address *format* error (so the pipeline can
# route them to quarantine) and as a negative validity verdict - never as an
# unexpected exception that would abort the whole batch.
#
# These fields are already rejected correctly (AddrFormatError + negative
# valid_str): their tokens are decimal-parseable but fail the subsequent
# inet_pton/inet_aton structural and range checks.
ZEROFILL_STRUCTURALLY_REJECTED_ADDRESSES = [
    # more or fewer than the four octets the strict modes require.
    '1.2.3.4.5',
    # values outside the slot width inet_aton assigns to their position.
    '256.1.1.1',
    '999.1.1.1',
    '1.2.3.256',
    '4294967296',
    # other address families are refused before any normalization happens.
    'fe80::',
    '::1',
]


@pytest.mark.parametrize('address', ZEROFILL_STRUCTURALLY_REJECTED_ADDRESSES)
@pytest.mark.parametrize(
    'flags', [ZEROFILL, INET_ATON | ZEROFILL, INET_PTON | ZEROFILL]
)
def test_zerofill_modes_reject_structurally_bad_fields_with_format_error(address, flags):
    with pytest.raises(AddrFormatError):
        ipv4.str_to_int(address, flags)
    assert ipv4.valid_str(address, flags) is False


# These fields trip the decimalization step itself (int() on a hexadecimal,
# empty or otherwise non-decimal token). The documented quarantine contract
# requires AddrFormatError here too, but the implementation currently leaks the
# raw ValueError raised by int() - which would abort the whole batch instead of
# isolating the field.
ZEROFILL_NON_DECIMAL_ADDRESSES = [
    # hexadecimal tokens have no decimal interpretation once zeros are stripped.
    '0x7f',
    '0x7f.1',
    '0x7f.0x1',
    '1.0x0f',
    '1.2.3.0x4',
    '0xffffffff',
    '0x100',
    '0x',
    '0x0g',
    # non-numeric and structurally broken fields.
    '',
    '...',
    '1.2.3.',
    '.1.2.3',
    '1..2.3',
    'abc',
    '1.2.3.0x',
]


@pytest.mark.xfail(
    strict=True,
    reason=(
        'documented quarantine contract: non-decimal fields must fail with '
        'AddrFormatError and a negative valid_str() verdict, but the current '
        'ZEROFILL implementation lets int() raise a raw ValueError (from '
        'ipv4.str_to_int) instead. Remove this xfail once that is fixed.'
    ),
)
@pytest.mark.parametrize('address', ZEROFILL_NON_DECIMAL_ADDRESSES)
@pytest.mark.parametrize(
    'flags', [ZEROFILL, INET_ATON | ZEROFILL, INET_PTON | ZEROFILL]
)
def test_zerofill_modes_reject_non_decimal_fields_with_format_error(address, flags):
    with pytest.raises(AddrFormatError):
        ipv4.str_to_int(address, flags)
    assert ipv4.valid_str(address, flags) is False


# A dirty field must never be silently reinterpreted onto a real device: octal
# and decimal readings of the same input land on different addresses, and the
# ZEROFILL modes must consistently pick the decimal reading whenever they accept
# the field at all.
@pytest.mark.parametrize(
    ('address', 'octal_reading', 'decimal_reading'),
    [
        ('010.001.002.003', '8.1.2.3', '10.1.2.3'),
        ('010.020.030.040', '8.16.24.32', '10.20.30.40'),
        ('010.000.000.001', '8.0.0.1', '10.0.0.1'),
        ('1.2.3.010', '1.2.3.8', '1.2.3.10'),
    ],
)
def test_zerofill_never_uses_octal_interpretation(address, octal_reading, decimal_reading):
    assert (
        ipv4.int_to_str(ipv4.str_to_int(address, flags=INET_ATON)) == octal_reading
    )
    for flags in (ZEROFILL, INET_ATON | ZEROFILL, INET_PTON | ZEROFILL):
        assert ipv4.int_to_str(ipv4.str_to_int(address, flags)) == decimal_reading


def test_str_to_int_correctly_rejects_ipv6_with_zerofill():
    with pytest.raises(AddrFormatError):
        ipv4.str_to_int('fe80::', flags=ZEROFILL)


def test_strategy_inet_pton_behaviour():
    # inet_pton() is a newer system call that supports both IPv4 and IPv6.
    # It is a lot more strict about what it deems to be a valid IPv4 address
    # and doesn't support many of the features found in inet_aton() such as
    # support for non- decimal octets, partial numbers of octets, etc.

    with pytest.raises(AddrFormatError):
        ipv4.str_to_int('127', flags=INET_PTON)

    with pytest.raises(AddrFormatError):
        ipv4.str_to_int('0x7f', flags=INET_PTON)

    with pytest.raises(AddrFormatError):
        ipv4.str_to_int('0177', flags=INET_PTON)

    with pytest.raises(AddrFormatError):
        ipv4.str_to_int('127.1', flags=INET_PTON)

    with pytest.raises(AddrFormatError):
        ipv4.str_to_int('0x7f.1', flags=INET_PTON)

    with pytest.raises(AddrFormatError):
        ipv4.str_to_int('0177.1', flags=INET_PTON)

    assert ipv4.str_to_int('127.0.0.1', flags=INET_PTON) == 2130706433


@pytest.mark.parametrize(
    ('address', 'flags', 'valid'),
    [
        ['', 0, False],
        ['192', 0, False],
        ['192', INET_ATON, True],
        ['127.0.0.1', 0, True],
    ],
)
def test_valid_str(address, flags, valid):
    assert ipv4.valid_str(address, flags) is valid


@pytest.mark.parametrize(
    'str_value',
    (
        [],
        (),
        {},
        True,
        False,
        192,
    ),
)
def test_valid_str_unexpected_types(str_value):
    with pytest.raises(TypeError):
        ipv4.valid_str(str_value)
