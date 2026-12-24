"""Expand explicit opt-in markers without evaluating the BIRD file as Jinja."""

import ipaddress
import re


def validate(interval, multiplier):
    if not isinstance(interval, int) or not 10 <= interval <= 60000:
        raise ValueError("BFD interval must be 10..60000 ms")
    if isinstance(multiplier, bool) or not isinstance(multiplier, int) or not 1 <= multiplier <= 255:
        raise ValueError("BFD multiplier must be 1..255")


def arca_frr_with_bfd(config, interval, multiplier):
    validate(interval, multiplier)

    def peer(match):
        address = ipaddress.ip_address(match[1])
        return f" neighbor {address} bfd profile arca-dns"

    config, declarations = re.subn(
        r"(?m)^! ARCA_BFD_PROFILE[ \t]*$",
        f"bfd\n profile arca-dns\n  transmit-interval {interval}\n"
        f"  receive-interval {interval}\n  detect-multiplier {multiplier}\n exit\nexit", config)
    config, peers = re.subn(r"(?m)^[ \t]*! ARCA_BFD_PEER (\S+)[ \t]*$", peer, config)
    if declarations != 1 or not peers:
        raise ValueError("require one ARCA_BFD_PROFILE and at least one ARCA_BFD_PEER address")
    return config


def arca_with_bfd(config, interface, interval, multiplier):
    validate(interval, multiplier)
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", interface):
        raise ValueError("expected one literal BFD interface")
    config, declarations = re.subn(
        r"(?m)^[ \t]*# ARCA_BFD_PROTOCOL[ \t]*$",
        f'protocol bfd arca_bfd {{ interface "{interface}" {{ '
        f'interval {interval} ms; multiplier {multiplier}; }}; }}', config)
    config, peers = re.subn(r"(?m)^[ \t]*# ARCA_BFD_PEER[ \t]*$", "  bfd on;", config)
    if declarations != 1 or not peers:
        raise ValueError("require one ARCA_BFD_PROTOCOL and at least one ARCA_BFD_PEER")
    return config


class FilterModule:
    def filters(self):
        return {"arca_with_bfd": arca_with_bfd, "arca_frr_with_bfd": arca_frr_with_bfd}
