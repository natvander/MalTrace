"""Build public profiles from pinned MITRE ATT&CK Enterprise and ICS STIX JSON."""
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
    return objects, {'version': collection['x_mitre_version'], 'sha256': hashlib.sha256(data).hexdigest()}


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
        references[url] = r.get('source_name', host)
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
    if len(entries) != 50:
        raise ValueError('Expected exactly 50 selected ATT&CK profiles.')
    return entries


def extract(objects, domain, selected):
    malware, techniques, groups, campaigns = {}, {}, {}, {}
    phases = {o['x_mitre_shortname']: o['name'] for o in objects.values()
              if o['type'] == 'x-mitre-tactic'}
    for stix_id, o in objects.items():
        kind = o['type']
        if kind == 'malware' and (uid := identity(o, r'S\d{4}')) in selected:
            malware[stix_id] = (uid, o)
        elif kind == 'attack-pattern' and (uid := identity(o, r'T\d{4}(?:\.\d{3})?')):
            kill_chain = 'mitre-attack' if domain == 'Enterprise' else 'mitre-ics-attack'
            tactics = [phases.get(p['phase_name'], p['phase_name'].replace('-', ' ').title())
                       for p in o.get('kill_chain_phases', []) if p['kill_chain_name'] == kill_chain]
            techniques[stix_id] = (uid, o['name'], sorted(set(tactics)))
        elif kind == 'intrusion-set' and (uid := identity(o, r'G\d{4}')):
            groups[stix_id] = (uid, o['name'])
        elif kind == 'campaign' and (uid := identity(o, r'C\d{4}')):
            campaigns[stix_id] = (uid, o['name'])

    result = {}
    for stix_id, (uid, o) in malware.items():
        result[uid] = {
            'name': o['name'], 'aliases': o.get('x_mitre_aliases', []), 'platforms': o.get('x_mitre_platforms', []),
            'created': o['created'][:10], 'modified': o['modified'][:10], 'version': o.get('x_mitre_version'),
            'sources': source_links(o), 't': {}, 'groups': {}, 'campaigns': {},
        }
    for o in objects.values():
        if o['type'] != 'relationship' or o.get('relationship_type') != 'uses':
            continue
        source, target = o['source_ref'], o['target_ref']
        if source in malware and target in techniques:
            entry = result[malware[source][0]]
            tid, name, tactics = techniques[target]
            row = entry['t'].setdefault(tid, {'id': tid, 'name': name, 'domain': domain, 'tactics': tactics, 'sources': {}})
        elif target in malware and (source in groups or source in campaigns):
            entry = result[malware[target][0]]
            field = 'groups' if source in groups else 'campaigns'
            aid, name = (groups if source in groups else campaigns)[source]
            row = entry[field].setdefault(aid, {'id': aid, 'name': name, 'domains': [domain], 'sources': {}})
        else:
            continue
        for url, label in source_links(o).items():
            row['sources'][url] = label
    return result, {i.lower(): name for i, name, _ in techniques.values()}


def ascending_sources(sources):
    return [[name, url] for url, name in sorted(sources.items(), key=lambda p: (p[1].casefold(), p[0]))]


def compose(entry, additional, editorial):
    references = dict(entry['sources'])
    platforms = set(entry['platforms'])
    aliases = {a for a in entry['aliases'] if a.casefold() != entry['name'].casefold()}
    techniques = []
    associations = {'groups': {}, 'campaigns': {}}
    for data in [entry, additional] if additional else [entry]:
        references.update(data['sources'])
        platforms.update(data['platforms'])
        aliases.update(a for a in data['aliases'] if a.casefold() != entry['name'].casefold())
        for field in associations:
            for uid, row in data[field].items():
                dest = associations[field].setdefault(uid, dict(row, domains=[], sources={}))
                dest['domains'].extend(row['domains'])
                dest['sources'].update(row['sources'])
                references.update(row['sources'])
        for tid, row in sorted(data['t'].items()):
            references.update(row['sources'])
            techniques.append(dict(row, sources=list(sorted(row['sources'])), note=editorial['notes'].get(tid)))
    if not set(editorial['notes']).issubset({t['id'] for t in techniques}):
        raise ValueError(f'Unmapped analyst notes for {entry["name"]}.')
    for field in associations:
        associations[field] = [dict(row, sources=list(sorted(row['sources'])))
                               for row in sorted(associations[field].values(), key=lambda x: x['name'].casefold())]
    return {
        **{k: entry[k] for k in ('created', 'modified', 'version')},
        **{k: v for k, v in editorial.items() if k != 'notes'},
        'platforms': sorted(platforms), 'aliases': sorted(aliases, key=str.casefold),
        'techniques': techniques, 'references': ascending_sources(references), **associations,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('enterprise', type=Path)
    ap.add_argument('ics', type=Path)
    args = ap.parse_args()
    editorial = editorial_data()
    ent, ent_meta = load_edition(args.enterprise, 'Enterprise ATT&CK')
    ics, ics_meta = load_edition(args.ics, 'ICS ATT&CK')
    if ent_meta['version'] != ics_meta['version']:
        raise ValueError('Use matching Enterprise and ICS editions.')
    enterprise, names = extract(ent, 'Enterprise', editorial)
    industrial, _ = extract(ics, 'ICS', editorial)
    if enterprise.keys() != editorial.keys() or not all(x['t'] for x in enterprise.values()):
        raise ValueError('Some selected profiles or their active technique mappings are missing.')
    profiles, reports = [], {}
    for uid, entry in sorted(enterprise.items(), key=lambda p: p[1]['name'].casefold()):
        profiles.append([uid, entry['name'], sorted(i.lower() for i in entry['t'])])
        reports[uid] = compose(entry, industrial.get(uid), editorial[uid])

    def js(name, obj):
        return f'const {name} = {json.dumps(obj, ensure_ascii=True, separators=(",", ":"))};\n'

    license_notice = ('// MITRE ATT&CK® STIX data. See docs/MITRE-ATTACK-LICENSE.txt.\n'
                      '// © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.\n')
    (ROOT / 'web' / 'attack-catalog.js').write_text(license_notice +
        js('attackCatalogVersion', ent_meta['version']) + js('attackTechniqueCatalog', dict(sorted(names.items()))) +
        js('attackPublicProfiles', profiles), encoding='utf-8')
    (ROOT / 'web' / 'attack-reports.js').write_text(license_notice +
        js('attackReportSources', {'Enterprise': ent_meta, 'ICS': ics_meta}) + js('attackProfileReports', reports), encoding='utf-8')

if __name__ == '__main__':
    main()
