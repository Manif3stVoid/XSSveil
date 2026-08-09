"""Source-IP classification.

An internal / RFC1918 source firing your payload is the strongest signal in
blind XSS: it proves the payload reached an internal tool (admin panel, log
viewer, SOC dashboard) rather than your own external testing box.
"""

import ipaddress


def is_internal(addr):
    if not addr:
        return False
    # X-Forwarded-For may carry a list; take the first hop.
    addr = addr.split(",")[0].strip()
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_unspecified)
