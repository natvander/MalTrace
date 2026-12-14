"""Build public profiles from pinned MITRE ATT&CK Enterprise and ICS STIX JSON.

Profiles: the analyst-curated entries in tools/profile-editorial.txt, plus the best-documented ATT&CK malware
families (most active Enterprise technique mappings), up to --total profiles. Every field comes from the STIX data or
the editorial file; anything the sources do not provide is left out so the interface can show it as unavailable.

Outputs (never edit by hand):
  web/attack-catalog.js   eager: version, technique names, profile index used by Compare
  web/attack-reports.js   eager: sources and compact per-profile data used by Encyclopedia, Compare and Intel
  web/attack-library.js   on demand: long text (background, per-technique usage, technique descriptions,
                          detection strategies and mitigations)
"""
import argparse
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
MITRE_NAMES = {'mitre-attack', 'mitre-ics-attack'}
REFERENCE_HOSTS = {
    'attack.mitre.org', 'cisa.gov', 'us-cert.gov', 'fbi.gov', 'justice.gov', 'ncsc.gov.uk',
    'enisa.europa.eu', 'europol.europa.eu', 'microsoft.com', 'secureworks.com',
    'mandiant.com', 'fireeye.com', 'google.com', 'talosintelligence.com', 'welivesecurity.com',
    'proofpoint.com', 'crowdstrike.com', 'sentinelone.com', 'symantec.com', 'broadcom.com',
    'paloaltonetworks.com', 'sophos.com', 'kaspersky.com', 'checkpoint.com', 'usenix.org',
    'fortinet.com', 'trendmicro.com', 'dragos.com', 'nao.org.uk', 'recordedfuture.com',
    'eset.com', 'logrhythm.com', 'trellix.com', 'securelist.com', 'threatdown.com',
    'malwarebytes.com', 'redcanary.com', 'rapid7.com', 'akamai.com', 'f-secure.com'
}
# Classification derived from the wording of the ATT&CK description when the editorial file has none.
# Order matters: the first matching phrase wins. The interface labels these as derived from the description.
CATEGORY_RULES = [
    ('Wiper', r'\bwiper\b|\bdestructive malware\b|\bdisk[- ]wiping\b'),
    ('Ransomware', r'\bransomware\b'),
    ('Banking trojan', r'\bbanking (?:trojan|malware)\b|\bbanker\b'),
    ('Information stealer', r'\b(?:information|info|credential|password)[- ]?steal(?:er|ing)\b|\bstealer\b'),
    ('Industrial malware', r'\bindustrial control\b|\bICS\b|\bSCADA\b|\bPLC\b'),
    ('Rootkit', r'\brootkit\b|\bbootkit\b'),
    ('Worm', r'\bworm\b|\bself-propagating\b'),
    ('Botnet', r'\bbotnet\b|\bbot\b'),
    ('Spyware', r'\bspyware\b|\bsurveillance\b'),
    ('Loader', r'\bloader\b|\bdownloader\b|\bdropper\b|\bcrypter\b|\bstager\b'),
    ('Remote access trojan', r'\bremote access (?:trojan|tool)\b|\bRAT\b'),
    ('Backdoor', r'\bbackdoor\b|\bimplant\b'),
]
DISCOVERY = re.compile(r'[^.]*\b(?:since at least|first (?:seen|observed|reported|discovered|identified|documented|used|appeared)|'
                       r'discovered in|emerged in|active since|in use since)\b[^.]*\.', re.I)
CVE = re.compile(r'CVE-\d{4}-\d{4,7}')
MONTHS = {m: i for i, m in enumerate(['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August',
                                      'September', 'October', 'November', 'December'], 1)}


def identity(obj, pattern):
    return next((r['external_id'] for r in obj.get('external_references', [])
                 if r.get('source_name') in MITRE_NAMES
                 and re.fullmatch(pattern, r.get('external_id', ''))), None)


def load_edition(path, expected_name):
    data = path.read_bytes()
    objects = {o['id']: o for o in json.loads(data)['objects']
               if not o.get('revoked') and not o.get('x_mitre_deprecated')}
    collection = next(o for o in objects.values() if o['type'] == 'x-mitre-collection')
    if collection['name'] != expected_name:
        raise ValueError(f'Expected {expected_name}, received {collection["name"]}')
    return objects, {'version': collection['x_mitre_version'], 'released': collection['modified'][:10],
                     'sha256': hashlib.sha256(data).hexdigest()}


def clean(text):
    """ATT&CK markdown to plain text: [Name](url) -> Name, drop (Citation: ...) markers and code ticks."""
    text = re.sub(r'\(Citation:[^)]*\)', '', text or '')
    text = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', text)
    text = text.replace('<code>', '').replace('</code>', '').replace('`', '')
    return re.sub(r'\s+', ' ', text).strip()


def sentences(text, count):
    parts = re.split(r'(?<=[.!?])\s+(?=[A-Z0-9])', text)
    return ' '.join(parts[:count]).strip()


def publication_date(description):
    m = re.search(r'\((\d{4})(?:,\s*([A-Z][a-z]+)(?:\s+(\d{1,2}))?)?\)', description or '')
    if not m:
        return None
    year, month, day = m.group(1), MONTHS.get(m.group(2) or ''), m.group(3)
    return year + (f'-{month:02d}' if month else '') + (f'-{int(day):02d}' if month and day else '')


def source_links(obj):
    references = {}
    for r in obj.get('external_references', []):
        url = r.get('url', '')
        p = urlsplit(url)
        host = p.hostname or ''
        if p.scheme != 'https' or not host or p.username or p.password:
            continue
        if host == 'attack.mitre.org':
            continue
        if not any(host == x or host.endswith('.' + x) for x in REFERENCE_HOSTS):
            continue
        references[url] = (r.get('source_name', host), publication_date(r.get('description')))
    return references


def editorial_data():
    entries = {}
    for line in (ROOT / 'tools/profile-editorial.txt').read_text(encoding='utf-8').splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        uid, category, summary, impact, focus, *rows = line.split('|')
        notes = {k: v for row in rows for k, v in
                 (note.split('=', 1) for note in row.split('~'))}
        if uid in entries:
            raise ValueError(f'Duplicate profile: {uid}')
        entries[uid] = {'category': category, 'summary': summary, 'impact': impact, 'focus': focus, 'notes': notes}
    if len(entries) < 50:
        raise ValueError('Expected at least 50 curated ATT&CK profiles.')
    return entries


def derived_category(description):
    """Classify from what the first sentence says the software *is* ("X is a ... backdoor"), not from other
    malware it mentions. Falls back to the whole first sentence only when there is no "is a/an" phrase."""
    lead = sentences(clean(description), 1)
    m = re.search(r'\b(?:is|was) (?:a|an)\b(.*?)(?: that | which | used | deployed | designed |\.(?:\s|$)|$)', lead)
    for text in ([m.group(1)] if m else []) + ([] if m else [lead]):
        for label, pattern in CATEGORY_RULES:
            if re.search(pattern, text, re.I if label != 'Industrial malware' else 0):
                return label
    return None


def index(objects, domain):
    phases = {o['x_mitre_shortname']: o['name'] for o in objects.values() if o['type'] == 'x-mitre-tactic'}
    kill_chain = 'mitre-attack' if domain == 'Enterprise' else 'mitre-ics-attack'
    techniques, groups, campaigns, mitigations, strategies = {}, {}, {}, {}, {}
    for stix_id, o in objects.items():
        kind = o['type']
        if kind == 'attack-pattern' and (uid := identity(o, r'T\d{4}(?:\.\d{3})?')):
            tactics = [phases.get(p['phase_name'], p['phase_name'].replace('-', ' ').title())
                       for p in o.get('kill_chain_phases', []) if p['kill_chain_name'] == kill_chain]
            techniques[stix_id] = (uid, o['name'], sorted(set(tactics)), o)
        elif kind == 'intrusion-set' and (uid := identity(o, r'G\d{4}')):
            groups[stix_id] = (uid, o['name'], o)
        elif kind == 'campaign' and (uid := identity(o, r'C\d{4}')):
            campaigns[stix_id] = (uid, o['name'], o)
        elif kind == 'course-of-action' and (uid := identity(o, r'M\d{4}')):
            mitigations[stix_id] = (uid, o['name'])
        elif kind == 'x-mitre-detection-strategy':
            strategies[stix_id] = (identity(o, r'DET\d{4}') or '', o['name'])
    return techniques, groups, campaigns, mitigations, strategies


def technique_library(objects, techniques, mitigations, strategies, wanted):
    details = {}
    for stix_id, (tid, name, tactics, o) in techniques.items():
        if tid in wanted:
            details[tid] = {'name': name, 'tactics': tactics,
                            'description': sentences(clean(o.get('description', '')), 3)[:700],
                            'mitigations': set(), 'detection': set()}
    for o in objects.values():
        if o['type'] != 'relationship':
            continue
        target = techniques.get(o['target_ref'])
        if not target or target[0] not in details:
            continue
        if o.get('relationship_type') == 'mitigates' and o['source_ref'] in mitigations:
            details[target[0]]['mitigations'].add(mitigations[o['source_ref']])
        elif o.get('relationship_type') == 'detects' and o['source_ref'] in strategies:
            details[target[0]]['detection'].add(strategies[o['source_ref']])
    for row in details.values():
        row['mitigations'] = sorted(row['mitigations'])
        row['detection'] = sorted(row['detection'])
    return details


def extract(objects, domain, selected, indexes):
    techniques, groups, campaigns, _, _ = indexes
    malware = {stix_id: (uid, o) for stix_id, o in objects.items()
               if o['type'] == 'malware' and (uid := identity(o, r'S\d{4}')) in selected}
    result = {}
    for stix_id, (uid, o) in malware.items():
        description = o.get('description', '')
        found = DISCOVERY.search(clean(description))
        result[uid] = {
            'name': o['name'], 'aliases': o.get('x_mitre_aliases', []), 'platforms': o.get('x_mitre_platforms', []),
            'created': o['created'][:10], 'modified': o['modified'][:10], 'version': o.get('x_mitre_version'),
            'description': clean(description), 'discovery': found.group(0).strip() if found else None,
            'cves': set(CVE.findall(description)), 'sources': source_links(o), 't': {}, 'groups': {}, 'campaigns': {},
        }
    for o in objects.values():
        if o['type'] != 'relationship' or o.get('relationship_type') != 'uses':
            continue
        source, target = o['source_ref'], o['target_ref']
        if source in malware and target in techniques:
            entry = result[malware[source][0]]
            tid, name, tactics, _ = techniques[target]
            row = entry['t'].setdefault(tid, {'id': tid, 'name': name, 'domain': domain, 'tactics': tactics,
                                              'sources': {}, 'use': []})
            if (use := clean(o.get('description', ''))) and use not in row['use']:
                row['use'].append(use)
            entry['cves'].update(CVE.findall(o.get('description', '')))
        elif target in malware and (source in groups or source in campaigns):
            entry = result[malware[target][0]]
            field = 'groups' if source in groups else 'campaigns'
            aid, name, obj = (groups if source in groups else campaigns)[source]
            row = entry[field].setdefault(aid, {'id': aid, 'name': name, 'domains': [domain], 'sources': {}})
            if field == 'campaigns':
                row.update({'firstSeen': (obj.get('first_seen') or '')[:10] or None,
                            'lastSeen': (obj.get('last_seen') or '')[:10] or None,
                            'summary': sentences(clean(obj.get('description', '')), 2)[:400]})
        else:
            continue
        row['sources'].update(source_links(o))
    return result


def candidates(objects, techniques, editorial, total):
    counts = defaultdict(set)
    for o in objects.values():
        if o['type'] == 'relationship' and o.get('relationship_type') == 'uses' and o['target_ref'] in techniques:
            counts[o['source_ref']].add(o['target_ref'])
    ranked = []
    for stix_id, o in objects.items():
        if o['type'] != 'malware' or o.get('is_family') is False:
            continue
        uid = identity(o, r'S\d{4}')
        if uid and uid not in editorial and len(counts[stix_id]) >= 20:
            ranked.append((-len(counts[stix_id]), o['name'].casefold(), uid))
    return [uid for *_, uid in sorted(ranked)[:max(0, total - len(editorial))]]


def ascending_sources(sources):
    rows = sorted(sources.items(), key=lambda p: (p[1][0].casefold(), p[0]))
    return [[name, url] + ([date] if date else []) for url, (name, date) in rows]


def compose(entry, additional, editorial):
    references = dict(entry['sources'])
    platforms = set(entry['platforms'])
    aliases = {a for a in entry['aliases'] if a.casefold() != entry['name'].casefold()}
    techniques, uses, cves = [], {}, set(entry['cves'])
    associations = {'groups': {}, 'campaigns': {}}
    notes = editorial['notes'] if editorial else {}
    for data in [entry, additional] if additional else [entry]:
        references.update(data['sources'])
        platforms.update(data['platforms'])
        cves.update(data['cves'])
        aliases.update(a for a in data['aliases'] if a.casefold() != entry['name'].casefold())
        for field in associations:
            for uid, row in data[field].items():
                dest = associations[field].setdefault(uid, dict(row, domains=[], sources={}))
                dest['domains'].extend(row['domains'])
                dest['sources'].update(row['sources'])
                references.update(row['sources'])
        for tid, row in sorted(data['t'].items()):
            references.update(row['sources'])
            if row['use']:
                uses[tid] = ' '.join(row['use'])[:900]
            techniques.append(dict({k: v for k, v in row.items() if k != 'use'}, sources=list(sorted(row['sources'])),
                                   note=notes.get(tid)))
    if not set(notes).issubset({t['id'] for t in techniques}):
        raise ValueError(f'Unmapped analyst notes for {entry["name"]}.')
    for field in associations:
        associations[field] = [dict(row, sources=list(sorted(row['sources'])))
                               for row in sorted(associations[field].values(),
                                                 key=lambda x: (x.get('firstSeen') or '9999', x['name'].casefold()))]
    enterprise_count = sum(1 for t in techniques if t['domain'] == 'Enterprise')
    if editorial:
        curated = {k: v for k, v in editorial.items() if k != 'notes'}
        curated['categorySource'] = 'editorial'
    else:
        category = derived_category(entry['description'])
        curated = {'category': category or 'Unclassified', 'summary': sentences(entry['description'], 2),
                   'categorySource': 'attack-description' if category else 'unclassified'}
    ordered = ascending_sources(references)
    position = {row[1]: i for i, row in enumerate(ordered)}
    for t in techniques:  # stored as positions in the profile's references; expanded to URLs when loaded
        t['sources'] = [position[url] for url in t['sources']]
    report = {
        **{k: entry[k] for k in ('created', 'modified', 'version')},
        **curated,
        'platforms': sorted(platforms), 'aliases': sorted(aliases, key=str.casefold),
        'coverage': 'standard' if enterprise_count >= 10 else 'limited',
        'cves': sorted(cves), 'discovery': entry['discovery'],
        'techniques': techniques, 'references': ordered, **associations,
    }
    library = {'background': entry['description'], 'uses': uses}
    return report, library


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('enterprise', type=Path)
    ap.add_argument('ics', type=Path)
    ap.add_argument('--total', type=int, default=120, help='target number of profiles (curated + best documented)')
    ap.add_argument('--out', type=Path, default=ROOT / 'web', help='output folder (default: web/)')
    args = ap.parse_args()
    editorial = editorial_data()
    ent, ent_meta = load_edition(args.enterprise, 'Enterprise ATT&CK')
    ics, ics_meta = load_edition(args.ics, 'ICS ATT&CK')
    if ent_meta['version'] != ics_meta['version']:
        raise ValueError('Use matching Enterprise and ICS editions.')
    ent_index, ics_index = index(ent, 'Enterprise'), index(ics, 'ICS')
    selected = set(editorial) | set(candidates(ent, ent_index[0], editorial, args.total))
    enterprise = extract(ent, 'Enterprise', selected, ent_index)
    industrial = extract(ics, 'ICS', selected, ics_index)
    if not set(editorial) <= enterprise.keys() or not all(x['t'] for x in enterprise.values()):
        raise ValueError('Some selected profiles or their active technique mappings are missing.')
    names = {uid.lower(): name for uid, name, _, _ in ent_index[0].values()}
    profiles, reports, library = [], {}, {}
    for uid, entry in sorted(enterprise.items(), key=lambda p: p[1]['name'].casefold()):
        profiles.append([uid, entry['name'], sorted(i.lower() for i in entry['t'])])
        reports[uid], library[uid] = compose(entry, industrial.get(uid), editorial.get(uid))
    used = {t['id'] for r in reports.values() for t in r['techniques']}
    techniques = technique_library(ent, ent_index[0], ent_index[3], ent_index[4], used)
    techniques.update({k: v for k, v in technique_library(ics, ics_index[0], ics_index[3], ics_index[4], used).items()
                       if k not in techniques})

    def tactic_order(objects):
        matrix = next(o for o in objects.values() if o['type'] == 'x-mitre-matrix')
        return [objects[i]['name'] for i in matrix['tactic_refs'] if i in objects]
    tactics = tactic_order(ent) + [t for t in tactic_order(ics) if t not in tactic_order(ent)]

    def js(name, obj):
        return f'const {name} = {json.dumps(obj, ensure_ascii=True, separators=(",", ":"))};\n'

    license_notice = ('// MITRE ATT&CK® STIX data. See docs/MITRE-ATTACK-LICENSE.txt.\n'
                      '// © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.\n'
                      '// Generated by tools/build-attack-catalog.py. Do not edit.\n')
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'attack-catalog.js').write_text(license_notice +
        js('attackCatalogVersion', ent_meta['version']) + js('attackTechniqueCatalog', dict(sorted(names.items()))) +
        js('attackPublicProfiles', profiles), encoding='utf-8')
    (args.out / 'attack-reports.js').write_text(license_notice +
        js('attackReportSources', {'Enterprise': ent_meta, 'ICS': ics_meta, 'curated': len(editorial),
                                   'profiles': len(reports)}) +
        js('attackTacticOrder', tactics) + js('attackProfileReports', reports) +
        'for(const r of Object.values(attackProfileReports))for(const t of r.techniques)t.sources=t.sources.map(i=>r.references[i][1]);\n',
        encoding='utf-8')
    (args.out / 'attack-library.js').write_text(license_notice +
        js('attackProfileLibrary', library) + js('attackTechniqueLibrary', dict(sorted(techniques.items()))),
        encoding='utf-8')
    print(f'{len(reports)} profiles ({len(editorial)} curated), {len(techniques)} techniques, ATT&CK {ent_meta["version"]} '
          f'released {ent_meta["released"]}')


if __name__ == '__main__':
    main()
