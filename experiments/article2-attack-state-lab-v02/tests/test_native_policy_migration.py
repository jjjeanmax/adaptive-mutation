"""Source-only exact native policy deltas; no nft, sockets, services or writes."""
import copy
import importlib.util
import ipaddress
import json
from pathlib import Path
import unittest

LAB = Path(__file__).resolve().parents[1]
SOURCE = LAB / 'deployment/eve-ng-network/native-services-migration/native_migration.py'
spec = importlib.util.spec_from_file_location('native_policy_migration', SOURCE)
migration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(migration)
ORIGINAL = migration.lf((SOURCE.parent.parent/'guest-persistence/guest_boundary.py').read_bytes())
boundary = migration.helper_module(ORIGINAL)


def kernel(role):
    name = f'lab02_{role}_filter'
    objects = [{'table': {'family': 'inet', 'name': name, 'comment': boundary.OWNERS[role]}}]
    for chain in ('input', 'output', 'forward'):
        objects.append({'chain': {'family': 'inet', 'table': name, 'name': chain,
            'type': 'filter', 'hook': chain, 'prio': 0, 'policy': 'drop'}})
        objects.append({'rule': {'family': 'inet', 'table': name, 'chain': chain, 'expr': [{'drop': None}]}})
    return {'nftables': objects}


def with_native(role, before):
    after = copy.deepcopy(before)
    for specification in migration.specifications(role):
        rule = migration.expected_rule(role, specification)
        next(item for item in rule['rule']['expr'] if 'counter' in item)['counter'] = {'packets':0,'bytes':0}
        chain = rule['rule']['chain']
        index = next(i for i, entry in enumerate(after['nftables']) if entry.get('rule', {}).get('chain') == chain)
        # Preserve per-chain rule order by finding its terminal baseline drop.
        after['nftables'].insert(index, rule)
    return after


class NativePolicyMigrationTests(unittest.TestCase):
    def test_candidates_preserve_every_baseline_line_and_only_exact_9443_rules(self):
        for role, count in (('edge', 6), ('dmz', 6), ('internal', 2)):
            with self.subTest(role=role):
                base, candidate = migration.base_batch(role), migration.candidate_batch(role)
                stripped = b'\n'.join(line for line in candidate.splitlines() if b'comment "lab02-native-v1-' not in line)+b'\n'
                self.assertEqual(stripped, base)
                self.assertEqual(len(migration.specifications(role)), count)
                self.assertNotIn(b'9443', base)
                for _, line in migration.native_lines(role):
                    self.assertIn('tcp ', line); self.assertIn('9443', line)
                    self.assertNotIn('/24', line); self.assertNotIn('"mgmt"', line); self.assertNotIn('"soc"', line)
                boundary.validate_batch(candidate, role)

    def test_only_forward_edge_and_exact_reverse_established_are_opened(self):
        for role in migration.ROLES:
            for chain, _, _, _, port, states, _ in migration.specifications(role):
                if role != 'edge':self.assertNotEqual(chain, 'forward')
                self.assertEqual(states, ('established',) if port == 'sport' else ('new', 'established'))
        initiations = [spec for spec in migration.specifications('edge') if spec[4] == 'dport']
        self.assertEqual({(x[2],x[3]) for x in initiations}, {
            ('198.18.0.10','10.10.10.10'),('10.10.20.10','10.10.10.10'),('10.10.10.10','10.10.30.10')})

    def test_atomic_replacement_and_rollback_delete_only_one_owned_table(self):
        for role in migration.ROLES:
            for raw in (migration.base_batch(role), migration.candidate_batch(role)):
                transaction = migration.replacement_batch(role, raw)
                self.assertEqual(transaction.splitlines()[0], f'delete table inet lab02_{role}_filter'.encode())
                self.assertEqual(transaction.count(b'delete table'), 1)
                self.assertNotIn(b'flush', transaction)
            with self.assertRaises(ValueError):migration.replacement_batch(role, b'flush ruleset\n')

    def test_old_helper_bytes_retained_and_only_new_edge_candidate_routes(self):
        for role in migration.ROLES:
            staged = migration.helper_module(migration.helper_source(role, ORIGINAL))
            self.assertEqual(staged.CONFIG.as_posix(), migration.CONFIG)
            self.assertEqual(staged.HELPER.as_posix(), migration.HELPER)
            self.assertEqual(staged.expected_forwarding('edge','edge-services-routing-v1',migration.sha(migration.candidate_batch('edge'))), {'ipv4':'1','ipv6':'0'})
            with self.assertRaises(ValueError):staged.expected_forwarding('edge','edge-services-routing-v1',migration.BASE_SHA['edge'])
            self.assertEqual(staged.expected_forwarding('dmz','nonrouting-v1','a'*64), {'ipv4':'0','ipv6':'0'})
        self.assertEqual(migration.sha(ORIGINAL), migration.HELPER_SHA)
        with self.assertRaises(ValueError):migration.helper_source('edge', ORIGINAL+b'\n')

    def test_exact_kernel_delta_refuses_extra_port_source_rule_and_baseline_change(self):
        for role in migration.ROLES:
            before = kernel(role); after = with_native(role, before)
            self.assertEqual(migration.validate_kernel_delta(role,before,after,boundary), boundary.fingerprint(after,role))
            for change in ('port','source','baseline','duplicate','missing'):
                with self.subTest(role=role,change=change):
                    altered = copy.deepcopy(after)
                    item = next(entry for entry in altered['nftables'] if entry.get('rule',{}).get('comment'))
                    if change=='port':item['rule']['expr'][4 if role=='edge' else 3]['match']['right']=22
                    elif change=='source':item['rule']['expr'][2 if role=='edge' else 1]['match']['right']='10.10.20.0/24'
                    elif change=='baseline':next(entry['rule'] for entry in altered['nftables'] if entry.get('rule',{}).get('expr')==[{'drop':None}])['expr']=[{'accept':None}]
                    elif change=='duplicate':altered['nftables'].append(copy.deepcopy(item))
                    else:altered['nftables'].remove(item)
                    with self.assertRaises(ValueError):migration.validate_kernel_delta(role,before,altered,boundary)

    def test_new_persistence_payload_keeps_original_enrollment_and_only_changes_two_execstarts(self):
        for role in migration.ROLES:
            before=kernel(role); after=with_native(role,before)
            interfaces=[{'name':name,'mac':mac,'mtu':1500,'ipv4':[address]} for name,mac,address in sorted(boundary.BINDINGS[role])]
            routes=[{'dst':str(ipaddress.ip_interface(address).network),'dev':name,'protocol':'kernel','scope':'link'} for name,_,address in boundary.BINDINGS[role]]
            if role!='edge':routes.append({'dst':'default','dev':'dmz' if role=='dmz' else 'servers','gateway':'10.10.10.1' if role=='dmz' else '10.10.30.1','protocol':'static'})
            routes=boundary.canonical_routes(role,routes,full=True)
            profile={'schema_version':1,'role':role,'table':f'lab02_{role}_filter','batch_sha256':migration.BASE_SHA[role],
                'kernel_fingerprint':boundary.fingerprint(before,role),'identity':{'hostname':boundary.ROLE_NAMES[role],'machine_id':'a'*32},
                'network':{'interfaces':interfaces,'routes':routes},'confirmation_sha256':'b'*64,
                'routing_profile':'edge-services-routing-v1' if role=='edge' else 'nonrouting-v1'}
            original=copy.deepcopy(profile)
            confirmation={'schema_version':1,'status':'fresh_ssh_confirmed','role':role,'table':profile['table'],
                'boot_id':'82630bef-8d25-4cb1-8991-9d68d6003bd3','batch_sha256':migration.sha(migration.candidate_batch(role)),
                'kernel_fingerprint':boundary.fingerprint(after,role),'confirmed_epoch':100.}
            payload=migration.persistence_payload(role,profile,before,after,confirmation,ORIGINAL)
            self.assertEqual(profile,original)
            self.assertEqual(len(payload),6)
            self.assertNotIn('/etc/lab02/guest-boundary/enrollment.json',payload)
            staged=migration.helper_module(payload[migration.HELPER][0])
            new_profile=json.loads(payload[migration.CONFIG+'/enrollment.json'][0])
            self.assertEqual(staged.validate_profile(new_profile),role)
            self.assertEqual(new_profile['identity'],profile['identity'])
            self.assertEqual(new_profile['network'],profile['network'])
            for unit,phase in ((migration.LOAD,'load'),(migration.VERIFY,'verify')):
                raw,mode=payload[f'/etc/systemd/system/{unit}.d/{migration.OVERRIDE}']
                self.assertEqual(raw,f'[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I {migration.HELPER} {phase}\n'.encode())
                self.assertEqual(mode,0o644)
            confirmation['batch_sha256']=migration.BASE_SHA[role]
            with self.assertRaises(ValueError):migration.persistence_payload(role,profile,before,after,confirmation,ORIGINAL)


if __name__ == '__main__':unittest.main()
