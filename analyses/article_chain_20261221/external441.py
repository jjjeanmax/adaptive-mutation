"""Recheck aggregate bounds in EXTERNAL441.md. No raw requests or labels.

Inputs were read by hand from the linked UTC timelines and aggregate figures.
The optional network check pins the public figures. It cannot verify time
synchronisation, prose claims, attribution, or correctness of transcription.
"""
import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
from urllib.request import urlopen


OUTPUT = Path(__file__).with_suffix('.json')
FIGURES = (
    ("https://dragos.brightspotcdn.com/dims4/default/bdad7ce/2147483647/strip/true/crop/1760x2170%2B0%2B0/resize/1440x1775%21/format/webp/quality/90/?url=https%3A%2F%2Fdragos-production-dragos.s3.us-west-2.amazonaws.com%2Fbrightspot%2F0b%2F0e%2F3c493bfa4eeca2aa53714a9dfdec%2Ffigure-1-stolen-aws-key.png",
     "65f608e0cff3e9914abeb1b57563c0e6288d601a0dada2c9863e59b5df1cafbc"),
    ("https://dragos.brightspotcdn.com/dims4/default/a537d5e/2147483647/strip/true/crop/2336x3012%2B0%2B0/resize/1440x1857%21/format/webp/quality/90/?url=https%3A%2F%2Fdragos-production-dragos.s3.us-west-2.amazonaws.com%2Fbrightspot%2F0e%2Fa4%2Fe530bd9849d5bedb30ab50f50d7f%2Ffigure-2-adversary-tools.png",
     "5db330831791591b9afc3ded3f1a97b11442fb7238647af753aa111297eff1d4"),
    ("https://dragos.brightspotcdn.com/dims4/default/e2e8e1f/2147483647/strip/true/crop/1760x3130%2B0%2B0/resize/1440x2561%21/format/webp/quality/90/?url=https%3A%2F%2Fdragos-production-dragos.s3.us-west-2.amazonaws.com%2Fbrightspot%2Fd4%2F63%2F240fdbe743af93783da9203f0e55%2Ffigure-3-ssh-root-attempt.png",
     "39c28d3bee3eebf593d0569199aad816dd00b9a84cdde42dd60837f896be41df"),
)


def compare_figures():
    for index, (url, digest) in enumerate(FIGURES, 1):
        with urlopen(url, timeout=15) as page:
            current = hashlib.sha256(page.read(2_000_001)).hexdigest()
        if current != digest:
            raise ValueError(f'Check Dragos figure {index} manually before reuse')


def elapsed(start, stop):
    def time(s):
        return datetime.fromisoformat('2026-' + s + '+00:00')
    duration = (time(stop) - time(start)).total_seconds()
    if duration < 0:
        raise ValueError('inverted interval')
    return int(duration)


def calculate():
    # Phala final report, appendices Timeline, Incident figures and Credentials.
    affected_route, all_routes = 152092, 33586461
    first_risk, last_risk = '10-21 02:25:29', '11-01 02:00:52'
    first_probe, last_probe = '10-21 03:27:40', '10-22 02:36:45'
    first_use, last_use = '10-22 05:41:23', '11-07 01:05:17'
    removal, notification = '11-01 02:03', '11-08 04:12'
    if not first_risk <= first_probe <= last_probe < first_use < last_risk:
        raise ValueError('check Phala source chronology')
    gap = elapsed(last_probe, first_use)
    # Empirical November 28, UTC. Durations use displayed minute labels.
    def minutes(start, stop):
        return elapsed('11-28 '+start, '11-28 '+stop) // 60
    # Dragos, figures 1 to 3. No shared ID authorises joining the panels.
    tagged_incidents, tagged_records = 6, 9
    return {
        'phala': {
            'service_requests': all_routes,
            'affected_deployment_requests_at_risk': affected_route,
            'outside_affected_deployment': all_routes - affected_route,
            'percent_routed_to_affected_deployment': round(100*affected_route/all_routes, 5),
            'canary_keys_kept_live': 8,
            'last_canary_to_first_misuse_s': gap,
            'nominal_250ms_windows': gap*4,
            'first_canary_to_first_misuse_s': elapsed(first_probe, first_use),
            'removal_to_last_misuse_s': elapsed(removal, last_use),
            'removal_to_research_notice_min': elapsed(removal, notification)//60,
        },
        'empirical': {
            'initial_secret_reads_to_first_provider_notice_min': minutes('06:16','10:40'),
            'administrative_key_disabled_to_end_of_reported_traffic_min': minutes('12:36','12:42'),
            'end_of_reported_traffic_to_provider_keys_disabled_min': minutes('12:42','12:45'),
        },
        'dragos': {
            'figure1_total_direct_and_related': 184+5,
            'figure2_agent_tag_incidents': tagged_incidents,
            'figure2_agent_tag_records': tagged_records,
            # Conditional on each record counting towards one tagged incident.
            'min_singletons_if_partition': max(0, 2*tagged_incidents-tagged_records),
            'figure3_total_direct_and_related': 13+2,
            'figure3_reported_manual_attempts': 4,
        },
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--check-figures', action='store_true')
    args = parser.parse_args()
    if args.check_figures:
        compare_figures()
    result = calculate()
    if args.verify and result != json.loads(OUTPUT.read_bytes()):
        raise ValueError('aggregate mismatch')
    print(json.dumps(result, indent=2))
