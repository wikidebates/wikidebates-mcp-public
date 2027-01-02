"""Offline account registry contract (candidate; deliberately not wired to I/O).

All input is trusted operator configuration, never an MCP request. No token,
filesystem, database, network, approval or publishing operations are provided.
"""
from dataclasses import dataclass
import re
from typing import Optional

from social_publication import HEX64, SLUG, REMOTE_ID, _check, _integer, _digest

X_ID = re.compile(r"[0-9]{1,19}\Z")
LANG = re.compile(r"[a-z]{2}(?:-[A-Z]{2})?\Z")
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
MASTODON_ID = re.compile(r"[0-9]{1,24}\Z")
PLATFORMS = frozenset({"x", "mastodon", "bluesky", "instagram", "linkedin", "substack"})
MODES = frozenset({"paid", "free_candidate", "assisted"})


def fields(value, expected):
    if not isinstance(value, dict) or set(value) != set(expected.split()):
        raise ValueError("invalid profile fields")


def boolean(value):
    if type(value) is not bool:
        raise ValueError("invalid activation")


def identity(platform, value):
    _check(value, REMOTE_ID, "identity")
    if platform == "x":
        _check(value, X_ID, "X identity")
    elif platform == "mastodon":
        host, sep, account = value.partition(":")
        labels = host.split(".")
        if (not sep or len(host) > 100 or len(labels) < 2
                or not all(HOST_LABEL.fullmatch(label) for label in labels)
                or not labels[-1][0].isalpha()):
            raise ValueError("invalid Mastodon instance identity")
        _check(account, MASTODON_ID, "Mastodon identity")


@dataclass(frozen=True)
class Account:
    platform: str
    account: str
    identity: str
    language: str
    suspended: bool
    cost_mode: str
    monthly_cap_microusd: int
    reserve_per_attempt_microusd: int
    image: Optional[tuple]

    @property
    def target(self):
        return self.platform, self.account, self.identity


@dataclass(frozen=True)
class Registry:
    owner: str
    accounts: tuple
    suspended_platforms: frozenset
    legacy_profile_digest: Optional[str]

    def resolve(self, owner, platform, account, expected_identity):
        """Exact identity resolution only; does not authorize an operation."""
        _check(owner, HEX64, "owner")
        if owner != self.owner:
            raise LookupError("account unavailable")
        _check(platform, SLUG, "platform")
        _check(account, SLUG, "account")
        _check(expected_identity, REMOTE_ID, "identity")
        for entry in self.accounts:
            if entry.target == (platform, account, expected_identity):
                return entry
        raise LookupError("account unavailable")

    def is_suspended(self, entry):
        # A foreign or stale object is not a trusted registry binding.
        if entry not in self.accounts:
            raise LookupError("account unavailable")
        return entry.suspended or entry.platform in self.suspended_platforms


def parse_registry(value):
    """Version 3 is a planning-only profile. Active configurations are refused."""
    fields(value, "version owner enabled accounts suspended_platforms legacy_profile_digest")
    if type(value["version"]) is not int or value["version"] != 3 or value["enabled"] is not False:
        raise ValueError("candidate registry must remain disabled")
    _check(value["owner"], HEX64, "owner")
    legacy = value["legacy_profile_digest"]
    if legacy is not None:
        _check(legacy, HEX64, "legacy digest")
    suspended = value["suspended_platforms"]
    if not isinstance(suspended, list) or len(suspended) > len(PLATFORMS):
        raise ValueError("invalid platform suspension")
    if any(not isinstance(p, str) or p not in PLATFORMS for p in suspended) or len(set(suspended)) != len(suspended):
        raise ValueError("invalid platform suspension")
    raw = value["accounts"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= 64:
        raise ValueError("invalid accounts")
    entries, aliases, identities = [], set(), set()
    for entry in raw:
        fields(entry, "platform account identity language suspended cost_mode monthly_cap_microusd reserve_per_attempt_microusd image")
        platform = entry["platform"]
        if not isinstance(platform, str) or platform not in PLATFORMS:
            raise ValueError("unsupported platform")
        _check(entry["account"], SLUG, "alias")
        identity(platform, entry["identity"])
        _check(entry["language"], LANG, "language")
        boolean(entry["suspended"])
        mode = entry["cost_mode"]
        if not isinstance(mode, str) or mode not in MODES:
            raise ValueError("invalid cost mode")
        cap, reserve = entry["monthly_cap_microusd"], entry["reserve_per_attempt_microusd"]
        _integer(cap, "cap", 0, 10**12)
        _integer(reserve, "reserve", 0, 10**9)
        if platform == "x":
            if mode != "paid" or reserve < 210000:
                raise ValueError("X reservation cannot be weakened")
        elif mode == "paid":
            if reserve < 1:
                raise ValueError("paid reservation required")
        elif cap or reserve:
            raise ValueError("candidate/assisted costs must be zero")
        if platform == "substack" and mode != "assisted":
            raise ValueError("Substack candidate is assisted only")
        img = entry["image"]
        if img is not None:
            if platform != "x":
                raise ValueError("unsupported image profile")
            fields(img, "enabled reserve_microusd cost_reviewed_until")
            boolean(img["enabled"])
            _integer(img["reserve_microusd"], "image reserve", 210000, 10**9)
            _integer(img["cost_reviewed_until"], "image expiry", 0, 2**40)
            img = (img["enabled"], img["reserve_microusd"], img["cost_reviewed_until"])
        alias = (platform, entry["account"])
        immutable = (platform, entry["identity"])
        if alias in aliases or immutable in identities:
            raise ValueError("duplicate account or provider identity")
        aliases.add(alias)
        identities.add(immutable)
        entries.append(Account(platform, entry["account"], entry["identity"],
                               entry["language"], entry["suspended"], mode, cap, reserve, img))
    return Registry(value["owner"], tuple(entries), frozenset(suspended), legacy)


def plan_legacy_profile(config, *, language):
    """Pure v1/v2 -> disabled v3 projection; never writes or activates anything.

    The caller keeps the original profile and ledger unchanged. The existing
    runtime deliberately cannot load v3. A verified copy/rollback is a future
    separate integration gate, not implemented here.
    """
    if not isinstance(config, dict) or type(config.get("version")) is not int or config["version"] not in (1, 2):
        raise ValueError("unsupported legacy profile")
    expected = "version owner account x_user_id enabled monthly_cap_microusd reserve_per_attempt_microusd"
    fields(config, expected + (" image" if config["version"] == 2 else ""))
    boolean(config["enabled"])
    if config["version"] == 2 and config["image"] is None:
        raise ValueError("invalid legacy image profile")
    img = None if config["version"] == 1 else dict(config["image"]) if isinstance(config["image"], dict) else config["image"]
    value = {"version": 3, "enabled": False, "owner": config["owner"],
             "suspended_platforms": [], "legacy_profile_digest": _digest(config),
             "accounts": [{"platform": "x", "account": config["account"],
                           "identity": config["x_user_id"], "language": language,
                           "suspended": not config["enabled"], "cost_mode": "paid",
                           "monthly_cap_microusd": config["monthly_cap_microusd"],
                           "reserve_per_attempt_microusd": config["reserve_per_attempt_microusd"],
                           "image": img}]}
    parse_registry(value)
    return value
