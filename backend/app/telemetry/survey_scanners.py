"""Organisations that scan the ports of the Internet and publish the addresses for it themselves.

Every entry names the page on which the organisation itself publishes these networks for its scans, and the day on which
the two were last compared. Only networks that it holds itself, and single hosts of a university: an address that is rented
goes to somebody else one day. A person compares every change with the page, because whoever gets hold of a page could name
addresses of their own. No list of others, no name in the DNS and no page that cannot be opened is a source.

A name says only that the address belongs to such a network. A sender can be forged, so nothing here changes what counts as
a scan or whether it is told.
"""
from bisect import bisect_right
from functools import lru_cache
import ipaddress

SURVEYS = (
    ("Censys", "https://docs.censys.com/docs/opt-out-of-data-collection", "2026-12-30", (
        "66.132.148.0/24", "66.132.153.0/24", "66.132.159.0/24", "66.132.172.0/24", "66.132.186.0/24", "66.132.195.0/24",
        "66.132.224.0/24", "162.142.125.0/24", "167.94.138.0/24", "167.94.145.0/24", "167.94.146.0/24", "167.248.133.0/24",
        "199.45.154.0/23", "206.168.34.0/23", "2602:80d:1000:b0cc:e::/80", "2602:80d:1003::/112", "2602:80d:1004::/112",
        "2620:96:e000:b0cc:e::/80",)),
    ("Palo Alto Networks (Cortex Xpanse)", "https://cortex-docs.paloaltonetworks.com/cortex-xpanse/reference/scanning-activity", "2026-12-30", (
        "144.86.173.0/24", "147.185.132.0/23", "172.105.147.0/24", "198.235.24.0/24", "205.210.31.0/24", "216.25.88.0/21",
        "2604:a940:300:5b6::/64", "2604:a940:301:225::/64", "2604:a940:302:118::/64",)),
    ("ONYPHE", "https://smith.probe.onyphe.net/", "2026-12-30", (
        "91.196.152.0/24", "91.230.168.0/24", "91.231.89.0/24", "94.231.206.0/24", "195.184.76.0/24", "2a14:f100::/29",)),
    ("Driftnet (internet-measurement.com)", "https://internet-measurement.com/", "2026-12-30", (
        "87.236.176.0/24", "185.247.137.0/24", "193.163.125.0/24", "195.96.139.0/24", "2a06:4880::/29",)),
    ("Modat", "https://scanner.modat.io/ipv4.txt", "2026-12-30", (
        "31.14.32.4/32", "31.14.32.6/31", "31.14.32.8/32", "85.217.140.0/28", "85.217.140.16/30", "85.217.140.20/32", "85.217.140.22/31",
        "85.217.140.24/29", "85.217.140.32/28", "85.217.140.48/30", "85.217.140.52/31", "85.217.140.54/32", "85.217.149.0/27",
        "85.217.149.32/30", "85.217.149.36/32", "85.217.149.38/31", "85.217.149.40/29", "85.217.149.48/28", "85.217.149.64/29",
        "85.217.149.72/31", "85.217.149.74/32", "212.73.148.0/28", "212.73.148.16/29", "212.73.148.24/30", "212.73.148.28/32",
        "212.73.148.30/31", "212.73.148.32/28", "212.73.148.48/30", "212.73.148.52/32",)),
    ("Rapid7 (Project Sonar)", "https://sonardata.rapid7.com/about/", "2026-12-30", (
        "71.6.233.0/24",)),
    ("NETSCOUT (internet-albedo.net)", "https://www.internet-albedo.net/", "2026-12-30", (
        "146.88.240.0/23",)),
    ("EdgeWatch", "https://about.edgewatch.com/", "2026-12-30", (
        "185.114.175.0/24",)),
    ("Silent Push", "https://scanning.silentpush.com/", "2026-12-30", (
        "148.59.129.0/24", "204.8.237.0/24",)),
    ("Georgia Tech", "https://scanner5.cc.gatech.edu/", "2026-12-30", (
        "38.110.46.0/24", "2001:550:9005::/48",)),
    ("Stanford University", "https://research.esrg.stanford.edu/", "2026-12-30", (
        "171.67.70.0/23",)),
    ("RWTH Aachen University", "https://researchscan.comsys.rwth-aachen.de/", "2026-12-30", (
        "137.226.113.0/26", "2a00:8a60:1014:88::/64",)),
    ("Technical University of Munich (GINO)", "https://net.in.tum.de/projects/gino/scans.html", "2026-12-30", (
        "138.246.253.0/24", "2001:4ca0:108:42::/112",)),
    ("Max Planck Institute for Informatics", "https://inet-research-scan-1.mpi-inf.mpg.de", "2026-12-30", (
        "139.19.117.129/32", "139.19.117.130/31", "139.19.117.132/31", "139.19.117.134/32", "139.19.117.195/32", "139.19.117.196/30",
        "139.19.117.204/32", "139.19.117.206/32", "139.19.117.208/32", "2a02:d480:4c0:10b4:42::5/128", "2a02:d480:4c0:10b4:42::6/127",
        "2a02:d480:4c0:10b4:42::8/127", "2a02:d480:4c0:10b4:42::a/128", "2a02:d480:4c0:10d4:42::1/128", "2a02:d480:4c0:10d4:42::2/127",
        "2a02:d480:4c0:10d4:42::4/128", "2a02:d480:4c0:10d4:42::b/128", "2a02:d480:4c0:10d4:42::c/127", "2a02:d480:4c0:10d4:42::e/128",)),
    ("University of Georgia", "https://nislabuga-scan.uga.edu/", "2026-12-30", (
        "128.192.12.100/30", "128.192.12.104/29", "128.192.12.112/29", "128.192.12.120/30", "128.192.12.124/31", "128.192.12.126/32",)),
    ("University of California, Santa Cruz", "https://randlab.engineering.ucsc.edu/connection-attempts/", "2026-12-30", (
        "169.233.63.0/26", "2607:f5f0:142:2::/64",)),
    ("University of California, San Diego", "https://research-scan.sysnet.ucsd.edu/", "2026-12-30", (
        "169.228.66.212/32",)),
    ("University of Cambridge", "https://cccc-scanner.dtg.cl.cam.ac.uk/", "2026-12-30", (
        "128.232.21.75/32",)),
    ("Internet transparency (Twente, Münster)", "https://please-see-measurements.internet-transparency.org/contact.html", "2026-12-30", (
        "130.216.216.97/32", "130.216.216.109/32", "130.216.216.232/32", "130.216.217.183/32", "145.90.8.8/30", "185.151.155.4/31",
        "192.87.173.73/32",)),
)


@lru_cache(maxsize=1)
def _spans():
    """(first, last, name) for each family, in order. Overlaps are a mistake in the list."""
    spans = {4: [], 6: []}
    for name, _, _, networks in SURVEYS:
        for text in networks:
            network = ipaddress.ip_network(text)
            spans[network.version].append((int(network[0]), int(network[-1]), name))
    for family in spans.values():
        family.sort()
        if any(later[0] <= earlier[1] for earlier, later in zip(family, family[1:])):
            raise ValueError("two surveys claim the same address")
    return spans


def surveyor(address):
    """Who publishes this address for surveys of the Internet, or None."""
    value = ipaddress.ip_address(address)
    value = getattr(value, "ipv4_mapped", None) or value
    spans, number = _spans()[value.version], int(value)
    place = bisect_right(spans, (number, float("inf"))) - 1
    return spans[place][2] if place >= 0 and number <= spans[place][1] else None
