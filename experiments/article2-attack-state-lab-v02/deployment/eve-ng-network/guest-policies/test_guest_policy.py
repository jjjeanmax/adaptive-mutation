"""Source/fixture tests only: no SSH, network namespace, nft or API calls."""
import copy
import unittest

import render_guest_policy as policy


class GuestPolicyTests(unittest.TestCase):
    def fixture(self, bindings):
        links = [{"ifname": "lo"}] + [{"ifname": value["name"], "address": value["mac"]} for value in bindings.values()]
        addresses, routes = [], []
        import ipaddress
        for binding in bindings.values():
            address = ipaddress.ip_interface(binding["address"])
            addresses.append({"ifname": binding["name"], "addr_info": [{"family": "inet", "local": str(address.ip), "prefixlen": address.network.prefixlen}]})
            routes.append({"dst": str(address.network), "dev": binding["name"]})
        if "cloud" in bindings:
            routes.append({"dst": "default", "dev": "ens3", "gateway": "192.168.125.2"})
        return [bindings, links, addresses, routes, {"nftables": [{"metainfo": {"version": "fixture"}}]}, {"ipv4": "0", "ipv6": "0"}]

    def test_soc_limits_operator_bastion_and_management_exceptions(self):
        text = policy.render_soc("192.168.125.254", ["192.168.125.2"], ["91.189.91.157"])
        self.assertIn('iifname "ens3" ip saddr 192.168.125.1 ip daddr 192.168.125.20 tcp dport 22', text)
        self.assertEqual(text.count('oifname "ens4"'), 4)
        self.assertNotIn('iifname "ens4" ip saddr 10.10.40.0/24 ip daddr 10.10.40.20 tcp dport', text)
        self.assertNotIn('ens5" ip', text.split('add rule inet lab02_soc_filter output')[1])
        self.assertIn('ip saddr 192.168.125.254', text)
        self.assertIn('ip daddr 91.189.91.157 udp dport 123', text)
        forward = [line for line in text.splitlines() if 'lab02_soc_filter forward ' in line]
        self.assertTrue(all('accept' not in line for line in forward))
        self.assertEqual(text.count('policy drop;'), 3)

    def test_edge_bootstrap_cannot_route_even_established_traffic(self):
        text = policy.render_edge()
        forward = [line for line in text.splitlines() if 'lab02_edge_filter forward ' in line]
        self.assertTrue(forward)
        self.assertTrue(all('accept' not in line for line in forward))
        self.assertNotIn('dnat', text)
        self.assertEqual(text.count('policy drop;'), 3)
        self.assertIn('iifname "mgmt" ip saddr 10.10.40.20 ip daddr 10.10.40.1 tcp dport 22', text)

    def test_soc_offlink_ntp_reply_is_not_shadowed_by_connected_subnet_filter(self):
        text = policy.render_soc("192.168.125.254", ["192.168.125.2"], ["91.189.91.157"])
        reply = 'iifname "ens3" ip saddr 91.189.91.157 ip daddr 192.168.125.20 udp sport 123 ct state established counter accept'
        self.assertIn(reply, text)
        before_reply = text[:text.index(reply)]
        self.assertNotIn('iifname "ens3" ip saddr !=', before_reply)
        self.assertIn('iifname "ens4" ip saddr != 10.10.40.0/24 counter drop', text)
        self.assertIn('iifname "ens5" ip saddr != 10.10.50.0/24 counter drop', text)

    def test_soc_allows_only_the_observed_dhcp_gateway_host_route(self):
        fixture = self.fixture(policy.SOC_BINDINGS)
        observed = {"dst": "192.168.125.2", "dev": "ens3", "protocol": "dhcp",
                    "prefsrc": policy.SOC_IP, "scope": "link", "flags": []}
        fixture[3].append(observed)
        policy.validate_runtime(*fixture)
        for field, bad_value in (("dst", "192.168.125.254"), ("dev", "ens4"),
                                 ("protocol", "static"), ("prefsrc", "192.168.125.1"),
                                 ("scope", "global"), ("gateway", "192.168.125.254"),
                                 ("flags", ["onlink"])):
            with self.subTest(field=field):
                bad = copy.deepcopy(fixture)
                bad[3][-1][field] = bad_value
                with self.assertRaises(ValueError):
                    policy.validate_runtime(*bad)

    def test_static_uplink_has_no_dhcp_or_unspecified_source_permission(self):
        text = policy.render_soc(None, ["192.168.125.2"], ["91.189.91.157"])
        for forbidden in ('sport 67', 'dport 67', 'sport 68', 'dport 68', '0.0.0.0', '255.255.255.255'):
            self.assertNotIn(forbidden, text)
        self.assertIn('ip saddr 192.168.125.1 ip daddr 192.168.125.20 tcp dport 22', text)

    def test_candidate_exact_service_surface_no_management_or_collector_forward(self):
        text = policy.render_edge("services-candidate")
        forward = [line for line in text.splitlines() if 'lab02_edge_filter forward ' in line]
        allowed = [line for line in forward if 'accept' in line]
        self.assertEqual(len(allowed), 10)
        for line in allowed:
            self.assertNotIn('"mgmt"', line)
            self.assertNotIn('"soc"', line)
        self.assertTrue(all('ct state' in line for line in allowed))
        self.assertIn('ip saddr 10.10.10.10 ip daddr 10.10.30.10 tcp dport 8443', text)
        for forbidden in ('dport 80 ', 'dport 389 ', 'dport 445 ', 'dport 5432 ', 'dport 514 ', 'masquerade', 'flush ruleset'):
            self.assertNotIn(forbidden, text)

    def test_dnat_is_internal_destination_only_without_snat(self):
        text = policy.render_edge("internal-dnat-demo-candidate")
        self.assertEqual(text.count(' counter dnat '), 1)
        self.assertIn('iifname "ext" ip saddr 198.18.0.0/24 ip daddr 198.18.0.1 tcp dport 443 counter dnat to 10.10.10.10:443', text)
        for forbidden in ('snat ', 'masquerade', '192.168.125.', 'pnet', 'flush '):
            self.assertNotIn(forbidden, text)

    def test_runtime_accepts_only_expected_guest_bindings(self):
        for bindings in (policy.SOC_BINDINGS, policy.edge_bindings()):
            fixture = self.fixture(bindings)
            policy.validate_runtime(*fixture)
            bad = copy.deepcopy(fixture)
            bad[1][1]["address"] = "de:ad:be:ef:00:01"
            with self.assertRaises(ValueError):
                policy.validate_runtime(*bad)
            bad = copy.deepcopy(fixture)
            bad[1].append({"ifname": "extra-uplink", "address": "de:ad:be:ef:00:02"})
            with self.assertRaises(ValueError):
                policy.validate_runtime(*bad)
            bad = copy.deepcopy(fixture)
            bad[2][0]["addr_info"].append({"family": "inet", "local": "192.0.2.8", "prefixlen": 24})
            with self.assertRaises(ValueError):
                policy.validate_runtime(*bad)

    def test_runtime_refuses_uplink_routes_forwarding_and_any_existing_table(self):
        fixture = self.fixture(policy.edge_bindings())
        mutations = [
            (3, [{"dst": "default", "dev": "ext", "gateway": "198.18.0.254"}]),
            (4, {"nftables": [{"table": {"family": "inet", "name": "lab02_edge_filter"}}]}),
            (4, {"nftables": [{"table": {"family": "ip", "name": "vendor"}}]}),
            (5, {"ipv4": "1", "ipv6": "0"}),
        ]
        for index, value in mutations:
            with self.subTest(index=index, value=value):
                bad = copy.deepcopy(fixture)
                bad[index] = value
                with self.assertRaises(ValueError):
                    policy.validate_runtime(*bad)

    def test_endpoint_injection_and_wrong_scope_are_refused(self):
        for endpoint in ('192.168.125.254; flush ruleset', '192.168.125.20', '192.168.125.1', '203.0.113.2', '::1'):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                policy.render_soc(endpoint)
        for endpoint in ('10.10.30.10', '198.18.0.1', '127.0.0.1', '255.255.255.255', '::1'):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                policy.render_soc('192.168.125.254', [endpoint])


if __name__ == '__main__':
    unittest.main()
