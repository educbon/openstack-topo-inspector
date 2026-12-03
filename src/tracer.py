import ipaddress


def fmt_entity(name, uid):
    if not uid:
        return name or "N/A"
    return f"{name or '(unnamed)'} ({uid})"


def lpm_match(target_ip_str, routes):
    """Longest Prefix Match against a list of Neutron routes."""
    target_ip = ipaddress.ip_address(target_ip_str)
    best_route = None
    best_prefix = -1
    for route in (routes or []):
        try:
            net = ipaddress.ip_network(route["destination"], strict=False)
            if target_ip in net and net.prefixlen > best_prefix:
                best_prefix = net.prefixlen
                best_route = route
        except (ValueError, KeyError):
            continue
    return best_route, best_prefix


def ip_in_aap(ip_str, allowed_address_pairs):
    ip_obj = ipaddress.ip_address(ip_str)
    for pair in (allowed_address_pairs or []):
        cidr = pair.get("ip_address")
        if not cidr:
            continue
        try:
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


class PathTracer:
    """
    Control-Plane L2/L3 Path Tracer for OpenStack.
    Supports: Same-L2, vRouter Connected/Static/ExtGW, Multi-NIC VyOS/FW Appliances,
    Neutron Trunk Parent & Subports, Disabled-Gateway Transit Subnets, VRRP VIPs,
    and Security/Anti-Spoofing audits.
    """

    def __init__(self, client):
        self.client = client

    def _is_vm_port(self, port):
        owner = port.device_owner or ""
        return owner.startswith("compute:") or owner == "trunk:subport"

    def _format_trunk_tag(self, port):
        trunk, role, sub_meta = self.client.find_trunk_by_port(port)
        if not trunk:
            return None
        if role == "subport":
            seg_type = (sub_meta or {}).get("segmentation_type", "vlan")
            seg_id = (sub_meta or {}).get("segmentation_id")
            return f"SUBPORT ({seg_type}:{seg_id}) on trunk {fmt_entity(trunk.name, trunk.id)} | parent={trunk.port_id}"
        if role == "parent":
            return f"PARENT of trunk {fmt_entity(trunk.name, trunk.id)} ({len(trunk.sub_ports or [])} subports)"
        return None

    def trace(self, src_resolved, dst_resolved):
        hops = []
        warnings = []

        if src_resolved.get("type") == "trunk":
            warnings.append(
                f"Source input is a Trunk ID; tracing from its parent port. "
                f"Pass a specific Subport ID or IP to --src if you want to trace a tagged VLAN subport."
            )
        if dst_resolved.get("type") == "trunk":
            warnings.append(
                f"Destination input is a Trunk ID; targeting its parent port. "
                f"Pass a specific Subport ID or IP to --dst if you want to target a tagged VLAN subport."
            )

        dst_ip = self._extract_primary_ip(dst_resolved, "DST", warnings)
        dst_vm = dst_resolved.get("server")
        dst_port = self._extract_port(dst_resolved, dst_ip)

        src_port, src_ip, src_sub = self._select_source_port(
            src_resolved, dst_ip, dst_port, dst_resolved, warnings
        )
        src_vm = src_resolved.get("server") or self.client.get_effective_server_for_port(src_port)
        src_net = self.client.get_network(src_port.network_id)
        src_host = getattr(src_vm, "compute_host", None) or self.client.get_effective_host_for_port(src_port) or "N/A"

        self._audit_endpoint_port(src_port, "SOURCE", src_ip, warnings)

        # HOP 1: Source Endpoint
        hops.append({
            "stage": "SOURCE_ENDPOINT",
            "title": f"VM: {src_vm.name}" if src_vm else f"Device: {src_port.device_owner}",
            "details": {
                "vm": fmt_entity(src_vm.name, src_vm.id) if src_vm else fmt_entity(src_port.device_owner, src_port.device_id),
                "project": fmt_entity(self.client.get_project_name(src_port.project_id), src_port.project_id),
                "compute_host": src_host,
            },
        })

        # HOP 2: Source Port
        src_port_details = {
            "port": fmt_entity(src_port.name, src_port.id),
            "fixed_ip": src_ip,
            "mac_address": src_port.mac_address,
            "port_security": src_port.is_port_security_enabled,
            "egress_sgs": self._get_sg_labels(src_port),
        }
        src_trunk_tag = self._format_trunk_tag(src_port)
        if src_trunk_tag:
            src_port_details["trunk"] = src_trunk_tag

        hops.append({
            "stage": "SOURCE_PORT",
            "title": f"Port: {src_port.name or src_port.id[:12]} ({src_ip})",
            "details": src_port_details,
        })

        # HOP 3: Source L2 Network / Subnet
        hops.append({
            "stage": "L2_NETWORK",
            "title": f"Net: {src_net.name} | Subnet: {src_sub.cidr}",
            "details": {
                "network": fmt_entity(src_net.name, src_net.id),
                "subnet": f"{fmt_entity(src_sub.name, src_sub.id)} [{src_sub.cidr}]",
                "gateway_ip": src_sub.gateway_ip or "DISABLED (None)",
                "provider_type": f"{src_net.provider_network_type} (seg_id={src_net.provider_segmentation_id})",
                "mtu": src_net.mtu,
            },
        })

        # CASE 1: Same L2 Subnet (Switching)
        if self._is_same_l2(src_port, src_sub, dst_port, dst_ip):
            dst_host = (
                getattr(dst_vm, "compute_host", None)
                or self.client.get_effective_host_for_port(dst_port)
                or "N/A"
            )
            same_host = (src_host == dst_host) and (src_host != "N/A")
            hops.append({
                "stage": "L2_FORWARD",
                "title": "Local L2 Switching (Same Compute Host)" if same_host
                else f"East-West L2 Tunnel ({src_host} -> {dst_host})",
                "details": {
                    "encap": src_net.provider_network_type,
                    "segmentation_id": src_net.provider_segmentation_id,
                },
            })
            self._append_dest_hops(hops, dst_port, dst_vm, dst_ip, warnings)
            return {"status": "REACHED_INTERNAL_L2", "hops": hops, "warnings": warnings}

        # CASE 2: Determine first L3 Next-Hop on Source Subnet
        visited_routers = set()
        visited_vms = {src_vm.id} if src_vm else set()
        inferred_path = False

        matched_hr, _ = lpm_match(dst_ip, src_sub.host_routes)
        next_hop_ip = matched_hr["nexthop"] if matched_hr else src_sub.gateway_ip

        if matched_hr:
            hops.append({
                "stage": "SUBNET_HOST_ROUTE",
                "title": f"Match Subnet Host Route {matched_hr['destination']} -> {next_hop_ip}",
                "details": {
                    "subnet": f"{fmt_entity(src_sub.name, src_sub.id)} [{src_sub.cidr}]",
                },
            })

        # Handle disabled gateway (None) OR self-gateway
        if not next_hop_ip or next_hop_ip == src_ip:
            reason_tag = "disabled (None)" if not next_hop_ip else f"assigned to source port itself ({src_ip})"
            inferred_nh = self._infer_next_hop_on_nogw_subnet(
                src_net.id, src_sub.id, dst_ip, dst_port, dst_resolved, visited_routers
            )
            if inferred_nh:
                next_hop_ip, r_obj, match_reason = inferred_nh
                inferred_path = True
                warnings.append(
                    f"[INFERRED] Subnet '{src_sub.name or src_sub.cidr}' has gateway {reason_tag}. "
                    f"Inferred next-hop {next_hop_ip} on vRouter '{r_obj.name}' ({r_obj.id}) via {match_reason}. "
                    f"Verify static/dynamic routes inside the source VM OS."
                )
                hops.append({
                    "stage": "NO_GW_NEXTHOP_INFERRED",
                    "title": f"Inferred Peer vRouter Next-Hop: {next_hop_ip} ({r_obj.name})",
                    "details": {
                        "subnet_gateway": src_sub.gateway_ip or "DISABLED",
                        "inferred_vrouter": fmt_entity(r_obj.name, r_obj.id),
                        "inference_reason": match_reason,
                    },
                })
            else:
                peer_appliances = self._find_peer_appliances_on_subnet(src_net.id, src_sub.id, exclude_port_id=src_port.id)
                msg = (
                    f"Subnet '{src_sub.name or src_sub.cidr}' ({src_sub.id}) has gateway {reason_tag}, "
                    f"and no attached vRouter has a route to {dst_ip}."
                )
                if peer_appliances:
                    msg += f" Potential peer appliance port(s) on this L2 network: {', '.join(peer_appliances)}."
                warnings.append(msg)
                return {"status": "DROPPED_NO_GATEWAY", "hops": hops, "warnings": warnings}

        # L3 Hop-by-Hop Traversal Loop
        current_net_id = src_net.id
        src_fips = self.client.get_fips_by_port(src_port.id)

        for _ in range(10):
            matched_ports, match_kind = self._find_ports_by_ip_on_network(current_net_id, next_hop_ip)

            if not matched_ports:
                cur_net = self.client.get_network(current_net_id)
                hops.append({
                    "stage": "EXTERNAL_BOUNDARY",
                    "title": f"Next-Hop {next_hop_ip} is outside Neutron (External/Physical Router)",
                    "details": {
                        "exit_network": fmt_entity(cur_net.name if cur_net else "N/A", current_net_id),
                        "next_hop_ip": next_hop_ip,
                    },
                })
                return {"status": "EXITED_INFRA_PROVIDER_NET", "hops": hops, "warnings": warnings}

            nh_port = matched_ports[0]

            # BRANCH A: NEXT-HOP IS A VM APPLIANCE (regular compute port OR trunk:subport)
            if self._is_vm_port(nh_port):
                appliance_vm = self.client.get_effective_server_for_port(nh_port)
                vm_id = appliance_vm.id if appliance_vm else nh_port.device_id
                vm_name = appliance_vm.name if appliance_vm else "(unnamed)"
                inferred_path = True

                if vm_id and vm_id in visited_vms:
                    warnings.append(f"Routing loop detected at VM Appliance {fmt_entity(vm_name, vm_id)}.")
                    return {"status": "ROUTING_LOOP_DETECTED", "hops": hops, "warnings": warnings}
                if vm_id:
                    visited_vms.add(vm_id)

                ha_peers = []
                if match_kind == "allowed_address_pair_vip" and len(matched_ports) > 1:
                    for p in matched_ports:
                        peer_vm = self.client.get_effective_server_for_port(p)
                        peer_id = peer_vm.id if peer_vm else p.device_id
                        ha_peers.append(
                            f"{fmt_entity(peer_vm.name if peer_vm else 'N/A', peer_id)} [port:{p.id[:8]}]"
                        )

                self._audit_appliance_port(nh_port, vm_name, "INGRESS", src_ip, dst_ip, warnings)

                app_host = (
                    getattr(appliance_vm, "compute_host", None)
                    or self.client.get_effective_host_for_port(nh_port)
                    or "N/A"
                )
                app_details = {
                    "vm": fmt_entity(vm_name, vm_id),
                    "project": fmt_entity(self.client.get_project_name(nh_port.project_id), nh_port.project_id),
                    "ingress_port": fmt_entity(nh_port.name, nh_port.id),
                    "ingress_ip": next_hop_ip,
                    "matched_via": match_kind,
                    "compute_host": app_host,
                    "port_security": nh_port.is_port_security_enabled,
                    "allowed_pairs": [x.get("ip_address") for x in (nh_port.allowed_address_pairs or [])],
                }
                nh_trunk_tag = self._format_trunk_tag(nh_port)
                if nh_trunk_tag:
                    app_details["trunk"] = nh_trunk_tag
                if ha_peers:
                    app_details["ha_vip_members"] = ha_peers

                hops.append({
                    "stage": "VM_APPLIANCE_HOP",
                    "title": f"Appliance VM: {vm_name} via {next_hop_ip}",
                    "details": app_details,
                })

                if dst_vm and vm_id == dst_vm.id:
                    return {"status": "REACHED_INTERNAL_L3", "hops": hops, "warnings": warnings}

                egress = (
                    self._infer_appliance_egress(
                        vm_id, nh_port, dst_ip, dst_port, dst_resolved, visited_routers
                    )
                    if vm_id
                    else None
                )
                if not egress:
                    warnings.append(
                        f"Stopped at VM Appliance '{vm_name}' ({vm_id}): OpenStack API cannot find an egress NIC "
                        f"directly connected or routed via vRouter to {dst_ip}. Check routing table inside '{vm_name}' OS."
                    )
                    return {"status": "STOPPED_AT_VM_APPLIANCE", "hops": hops, "warnings": warnings}

                eg_port, eg_reason, eg_next_hop_ip, eg_sub = egress
                eg_net = self.client.get_network(eg_port.network_id)
                eg_ip = eg_port.fixed_ips[0]["ip_address"] if eg_port.fixed_ips else "N/A"
                self._audit_appliance_port(eg_port, vm_name, "EGRESS", src_ip, dst_ip, warnings)

                warnings.append(
                    f"[INFERRED] Traversed through VM Appliance '{vm_name}' out egress port {fmt_entity(eg_port.name, eg_port.id)} "
                    f"({eg_reason}). OpenStack API cannot verify routing/firewall inside '{vm_name}' OS."
                )

                eg_details = {
                    "vm": fmt_entity(vm_name, vm_id),
                    "egress_port": fmt_entity(eg_port.name, eg_port.id),
                    "egress_ip": eg_ip,
                    "network": fmt_entity(eg_net.name, eg_net.id),
                    "subnet": f"{fmt_entity(eg_sub.name, eg_sub.id)} [{eg_sub.cidr}]",
                    "provider_type": f"{eg_net.provider_network_type} (seg_id={eg_net.provider_segmentation_id})",
                    "port_security": eg_port.is_port_security_enabled,
                    "inference_reason": eg_reason,
                }
                eg_trunk_tag = self._format_trunk_tag(eg_port)
                if eg_trunk_tag:
                    eg_details["trunk"] = eg_trunk_tag

                hops.append({
                    "stage": "VM_APPLIANCE_EGRESS",
                    "title": f"Inferred Egress NIC on {vm_name} -> Net: {eg_net.name} ({eg_sub.cidr})",
                    "details": eg_details,
                })

                if eg_reason == "DIRECT_L2_TO_DST" and dst_port:
                    self._append_dest_hops(hops, dst_port, dst_vm, dst_ip, warnings)
                    return {"status": "REACHED_INTERNAL_VIA_INFERRED_HOP", "hops": hops, "warnings": warnings}

                current_net_id = eg_net.id
                next_hop_ip = eg_next_hop_ip
                continue

            # BRANCH B: NEXT-HOP IS A NEUTRON VROUTER
            router = self.client.get_router(nh_port.device_id)
            if not router:
                warnings.append(
                    f"Next-hop port {fmt_entity(nh_port.name, nh_port.id)} belongs to '{nh_port.device_owner}' (not a vRouter or VM)."
                )
                return {"status": "UNKNOWN_NEXT_HOP", "hops": hops, "warnings": warnings}

            if router.id in visited_routers:
                warnings.append(f"Routing loop detected at vRouter {fmt_entity(router.name, router.id)}.")
                return {"status": "ROUTING_LOOP_DETECTED", "hops": hops, "warnings": warnings}
            visited_routers.add(router.id)

            router_ports = self.client.get_ports_by_device(router.id)
            hops.append({
                "stage": "L3_VROUTER",
                "title": f"vRouter: {router.name or router.id[:12]}",
                "details": {
                    "router": fmt_entity(router.name, router.id),
                    "project": fmt_entity(self.client.get_project_name(router.project_id), router.project_id),
                    "ingress_port": fmt_entity(nh_port.name, nh_port.id),
                    "ingress_ip": next_hop_ip,
                    "status": router.status,
                    "static_routes_count": len(router.routes or []),
                },
            })

            # B1. Floating IP DNAT on this vRouter
            if dst_resolved.get("type") == "fip" and dst_resolved.get("fip"):
                fip_obj = dst_resolved["fip"]
                if fip_obj.router_id == router.id and dst_port:
                    hops.append({
                        "stage": "DNAT_FIP",
                        "title": f"FIP DNAT: {fip_obj.floating_ip_address} -> {fip_obj.fixed_ip_address}",
                        "details": {
                            "floating_ip_id": fip_obj.id,
                            "router": fmt_entity(router.name, router.id),
                        },
                    })
                    self._append_dest_net_and_vm(hops, dst_port, dst_vm, fip_obj.fixed_ip_address, warnings)
                    st = "REACHED_INTERNAL_VIA_INFERRED_HOP" if inferred_path else "REACHED_INTERNAL_VIA_FIP"
                    return {"status": st, "hops": hops, "warnings": warnings}

            # B2. Connected Route on this vRouter
            connected = self._find_connected_interface(router_ports, dst_ip)
            if connected:
                eg_rp, eg_sub = connected
                eg_net = self.client.get_network(eg_rp.network_id)
                hops.append({
                    "stage": "VROUTER_EGRESS_IFACE",
                    "title": f"vRouter Egress -> Net: {eg_net.name} ({eg_sub.cidr})",
                    "details": {
                        "egress_port": fmt_entity(eg_rp.name, eg_rp.id),
                        "egress_ip": eg_rp.fixed_ips[0]["ip_address"] if eg_rp.fixed_ips else "N/A",
                        "network": fmt_entity(eg_net.name, eg_net.id),
                        "subnet": f"{fmt_entity(eg_sub.name, eg_sub.id)} [{eg_sub.cidr}]",
                        "provider_type": f"{eg_net.provider_network_type} (seg_id={eg_net.provider_segmentation_id})",
                    },
                })
                if dst_port:
                    self._append_dest_hops(hops, dst_port, dst_vm, dst_ip, warnings)
                    st = "REACHED_INTERNAL_VIA_INFERRED_HOP" if inferred_path else "REACHED_INTERNAL_L3"
                    return {"status": st, "hops": hops, "warnings": warnings}
                return {"status": "REACHED_CONNECTED_SUBNET_NO_PORT", "hops": hops, "warnings": warnings}

            # B3. Static Route on this vRouter (LPM)
            static_match, _ = lpm_match(dst_ip, router.routes)
            if static_match:
                nh_ip = static_match["nexthop"]
                eg_match = self._find_connected_interface(router_ports, nh_ip, include_gateway=True)
                if not eg_match:
                    warnings.append(
                        f"vRouter {fmt_entity(router.name, router.id)} has static route {static_match}, "
                        f"but nexthop {nh_ip} does not belong to any attached router interface."
                    )
                    return {"status": "BROKEN_STATIC_ROUTE", "hops": hops, "warnings": warnings}

                eg_rp, eg_sub = eg_match
                eg_net = self.client.get_network(eg_rp.network_id)
                hops.append({
                    "stage": "VROUTER_STATIC_ROUTE",
                    "title": f"Match Static Route {static_match['destination']} via {nh_ip}",
                    "details": {
                        "transit_network": fmt_entity(eg_net.name, eg_net.id),
                        "transit_subnet": f"{fmt_entity(eg_sub.name, eg_sub.id)} [{eg_sub.cidr}]",
                        "egress_port": fmt_entity(eg_rp.name, eg_rp.id),
                        "egress_router_ip": eg_rp.fixed_ips[0]["ip_address"] if eg_rp.fixed_ips else "N/A",
                    },
                })
                current_net_id = eg_net.id
                next_hop_ip = nh_ip
                continue

            # B4. Fallback: External Gateway -> Exit OpenStack Infra
            ext_gw = router.external_gateway_info
            if ext_gw and ext_gw.get("network_id"):
                ext_net = self.client.get_network(ext_gw["network_id"])
                snat = ext_gw.get("enable_snat", True)
                ext_ips = [x.get("ip_address") for x in ext_gw.get("external_fixed_ips", [])]
                matched_src_fip = next((f for f in src_fips if f.router_id == router.id), None)
                nat_desc = (
                    f"1:1 FIP NAT ({src_ip} -> {matched_src_fip.floating_ip_address})"
                    if matched_src_fip
                    else (f"SNAT via Router GW ({', '.join(ext_ips)})" if snat else "NO NAT (Direct Routed)")
                )
                hops.append({
                    "stage": "EXTERNAL_BOUNDARY",
                    "title": f"EXIT OPENSTACK -> External Net: {ext_net.name if ext_net else ext_gw['network_id']}",
                    "details": {
                        "external_network": fmt_entity(ext_net.name if ext_net else "N/A", ext_gw["network_id"]),
                        "provider_network": (
                            f"{ext_net.provider_network_type} / physnet={ext_net.provider_physical_network} "
                            f"/ seg={ext_net.provider_segmentation_id}"
                        ) if ext_net else "N/A",
                        "nat_behavior": nat_desc,
                        "router_gw_ips": ext_ips,
                        "note": "Final hop before traffic exits OpenStack infrastructure scope.",
                    },
                })
                return {"status": "EXITED_OPENSTACK_INFRA", "hops": hops, "warnings": warnings}

            warnings.append(
                f"vRouter {fmt_entity(router.name, router.id)} has no route to {dst_ip} and no External Gateway."
            )
            return {"status": "DROPPED_NO_ROUTE", "hops": hops, "warnings": warnings}

        warnings.append("Exceeded maximum hop limit (10 hops).")
        return {"status": "MAX_HOPS_EXCEEDED", "hops": hops, "warnings": warnings}

    def _score_router_for_dst(self, router, dst_ip, dst_port, dst_resolved):
        if dst_resolved.get("type") == "fip" and dst_resolved.get("fip"):
            if dst_resolved["fip"].router_id == router.id:
                return 2000, "TARGET_FIP_ON_VROUTER"

        r_ports = self.client.get_ports_by_device(router.id)
        if self._find_connected_interface(r_ports, dst_ip):
            return 1000, "VROUTER_CONNECTED_ROUTE"

        static_match, prefix_len = lpm_match(dst_ip, router.routes)
        if static_match:
            return 100 + prefix_len, f"VROUTER_STATIC_ROUTE ({static_match['destination']})"

        if router.external_gateway_info and router.external_gateway_info.get("network_id"):
            score = 20 if dst_port is None else 5
            return score, "VROUTER_EXTERNAL_GATEWAY"

        return 0, None

    def _infer_next_hop_on_nogw_subnet(self, net_id, sub_id, dst_ip, dst_port, dst_resolved, visited_routers):
        best = None
        best_score = 0
        for rp in self.client.get_router_ports_on_subnet(net_id, sub_id):
            if rp.device_id in visited_routers:
                continue
            router = self.client.get_router(rp.device_id)
            if not router:
                continue
            rp_ip = rp.fixed_ips[0]["ip_address"] if rp.fixed_ips else None
            if not rp_ip:
                continue
            score, reason = self._score_router_for_dst(router, dst_ip, dst_port, dst_resolved)
            if score > best_score:
                best_score = score
                best = (rp_ip, router, reason)
        return best

    def _find_peer_appliances_on_subnet(self, net_id, sub_id, exclude_port_id=None):
        candidates = []
        for p in self.client.get_ports_on_network(net_id):
            if p.id == exclude_port_id:
                continue
            if not self._is_vm_port(p):
                continue
            if p.is_port_security_enabled and not p.allowed_address_pairs:
                continue
            for f in (p.fixed_ips or []):
                if f.get("subnet_id") == sub_id:
                    vm = self.client.get_effective_server_for_port(p)
                    vm_name = vm.name if vm else (p.device_id[:8] if p.device_id else p.id[:8])
                    candidates.append(f"{vm_name} ({f['ip_address']}, port:{p.id[:8]})")
                    break
        return candidates

    def _select_source_port(self, resolved, dst_ip, dst_port, dst_resolved, warnings):
        if resolved.get("port"):
            port = resolved["port"]
            ip_entry = port.fixed_ips[0]
            return port, ip_entry["ip_address"], self.client.get_subnet(ip_entry["subnet_id"])

        server = resolved.get("server")
        ports = self.client.get_all_ports_for_vm(server.id)
        if not ports:
            raise ValueError(f"VM {fmt_entity(server.name, server.id)} has no attached network ports.")

        if len(ports) == 1:
            p = ports[0]
            fip = p.fixed_ips[0]
            return p, fip["ip_address"], self.client.get_subnet(fip["subnet_id"])

        for p in ports:
            for fip in (p.fixed_ips or []):
                sub = self.client.get_subnet(fip["subnet_id"])
                if sub and self._is_same_l2(p, sub, dst_port, dst_ip):
                    warnings.append(
                        f"[INFERRED] Multi-NIC source VM '{server.name}': selected port {fmt_entity(p.name, p.id)} "
                        f"({fip['ip_address']}) because it shares L2 subnet {sub.cidr} with destination."
                    )
                    return p, fip["ip_address"], sub

        best_hr = None
        best_hr_prefix = -1
        for p in ports:
            for fip in (p.fixed_ips or []):
                sub = self.client.get_subnet(fip["subnet_id"])
                if not sub:
                    continue
                hr, plen = lpm_match(dst_ip, sub.host_routes)
                if hr and plen > best_hr_prefix:
                    best_hr_prefix = plen
                    best_hr = (p, fip["ip_address"], sub)
        if best_hr:
            return best_hr

        best_vr_choice = None
        best_vr_score = 0
        best_vr_desc = ""
        for p in ports:
            for fip in (p.fixed_ips or []):
                sub = self.client.get_subnet(fip["subnet_id"])
                if not sub:
                    continue
                for rp in self.client.get_router_ports_on_subnet(p.network_id, sub.id):
                    r = self.client.get_router(rp.device_id)
                    if not r:
                        continue
                    score, reason = self._score_router_for_dst(r, dst_ip, dst_port, dst_resolved)
                    if score > best_vr_score:
                        best_vr_score = score
                        best_vr_choice = (p, fip["ip_address"], sub)
                        best_vr_desc = f"vRouter '{r.name}' ({reason})"
        if best_vr_choice and best_vr_score >= 20:
            p, ip, sub = best_vr_choice
            warnings.append(
                f"[INFERRED] Multi-NIC source VM '{server.name}': selected port {fmt_entity(p.name, p.id)} "
                f"({ip}) based on reachability via {best_vr_desc}. Pass a specific Port ID to --src to override."
            )
            return p, ip, sub

        gw_ports = []
        for p in ports:
            for fip in (p.fixed_ips or []):
                sub = self.client.get_subnet(fip["subnet_id"])
                if sub and sub.gateway_ip and sub.gateway_ip != fip["ip_address"]:
                    gw_ports.append((p, fip["ip_address"], sub))
        if gw_ports:
            if len(gw_ports) > 1:
                warnings.append(
                    f"Multi-NIC source VM '{server.name}' has {len(gw_ports)} NICs with default gateways. "
                    f"Defaulting to {fmt_entity(gw_ports[0][0].name, gw_ports[0][0].id)} ({gw_ports[0][1]}). "
                    f"Pass a specific Port ID to --src for exact selection."
                )
            return gw_ports[0]

        p = ports[0]
        fip = p.fixed_ips[0]
        warnings.append(
            f"Multi-NIC source VM '{server.name}': could not determine preferred NIC; falling back to "
            f"{fmt_entity(p.name, p.id)} ({fip['ip_address']}). Pass a specific Port ID to --src."
        )
        return p, fip["ip_address"], self.client.get_subnet(fip["subnet_id"])

    def _infer_appliance_egress(self, vm_id, ingress_port, dst_ip, dst_port, dst_resolved, visited_routers):
        all_ports = self.client.get_all_ports_for_vm(vm_id)
        other_ports = [p for p in all_ports if p.id != ingress_port.id and p.fixed_ips]

        if dst_port:
            for p in other_ports:
                for fip in p.fixed_ips:
                    sub = self.client.get_subnet(fip["subnet_id"])
                    if sub and self._is_same_l2(p, sub, dst_port, dst_ip):
                        return (p, "DIRECT_L2_TO_DST", None, sub)

        best_choice = None
        best_score = 0
        for p in other_ports:
            for fip in p.fixed_ips:
                sub = self.client.get_subnet(fip["subnet_id"])
                if not sub:
                    continue
                for rp in self.client.get_router_ports_on_subnet(p.network_id, sub.id):
                    if rp.device_id in visited_routers:
                        continue
                    r = self.client.get_router(rp.device_id)
                    if not r or not rp.fixed_ips:
                        continue
                    score, reason = self._score_router_for_dst(r, dst_ip, dst_port, dst_resolved)
                    if score > best_score:
                        best_score = score
                        best_choice = (p, f"{reason} via vRouter '{r.name}'", rp.fixed_ips[0]["ip_address"], sub)

        if best_choice and best_score >= 20:
            return best_choice

        if len(other_ports) == 1:
            p = other_ports[0]
            p_ip = p.fixed_ips[0]["ip_address"]
            sub = self.client.get_subnet(p.fixed_ips[0]["subnet_id"])
            if sub:
                hr, _ = lpm_match(dst_ip, sub.host_routes)
                nh = hr["nexthop"] if hr else sub.gateway_ip
                if nh and nh != p_ip:
                    return (p, "ONLY_OTHER_NIC_GATEWAY", nh, sub)
                if best_choice:
                    return best_choice

        return None

    def _audit_endpoint_port(self, port, role, ip_str, warnings):
        if port.is_port_security_enabled and not (port.security_group_ids or []):
            warnings.append(
                f"[SECURITY RISK] {role} port {fmt_entity(port.name, port.id)} ({ip_str}) has "
                f"port_security=True with ZERO Security Groups attached -> OVN/OVS applies DEFAULT DENY ALL!"
            )

    def _audit_appliance_port(self, port, vm_name, direction, src_ip, dst_ip, warnings):
        if not port.is_port_security_enabled:
            return
        aap = port.allowed_address_pairs or []
        if not (ip_in_aap(src_ip, aap) and ip_in_aap(dst_ip, aap)):
            warnings.append(
                f"[ANTI-SPOOFING RISK] {direction} port {fmt_entity(port.name, port.id)} on '{vm_name}' "
                f"has port_security=True, but allowed_address_pairs does not cover both {src_ip} and {dst_ip}. "
                f"OVN/OVS may drop forwarded transit packets!"
            )

    def _find_ports_by_ip_on_network(self, network_id, ip_str):
        ports = self.client.get_ports_on_network(network_id)
        fixed_matches = [
            p for p in ports
            if any(f.get("ip_address") == ip_str for f in (p.fixed_ips or []))
        ]
        if fixed_matches:
            return fixed_matches, "fixed_ip"

        vip_matches = [
            p for p in ports
            if any(
                pair.get("ip_address") in (ip_str, f"{ip_str}/32")
                for pair in (p.allowed_address_pairs or [])
            )
        ]
        if vip_matches:
            return vip_matches, "allowed_address_pair_vip"

        return [], None

    def _is_same_l2(self, port_a, sub_a, port_b, ip_b):
        if not port_b or not sub_a:
            return False
        return (
            port_a.network_id == port_b.network_id
            and ipaddress.ip_address(ip_b) in ipaddress.ip_network(sub_a.cidr)
        )

    def _extract_primary_ip(self, resolved, label, warnings):
        if resolved.get("ip"):
            return resolved["ip"]
        server = resolved.get("server")
        if server:
            ports = self.client.get_all_ports_for_vm(server.id)
            if not ports or not ports[0].fixed_ips:
                raise ValueError(f"{label} VM {fmt_entity(server.name, server.id)} has no IP assigned.")
            if len(ports) > 1:
                warnings.append(
                    f"{label} VM '{server.name}' has {len(ports)} NICs/subports; using first IP "
                    f"{ports[0].fixed_ips[0]['ip_address']}. Pass a specific Port ID or IP to target another NIC."
                )
            return ports[0].fixed_ips[0]["ip_address"]
        raise ValueError(f"Could not determine IP address for {label}.")

    def _extract_port(self, resolved, target_ip):
        if resolved.get("port"):
            return resolved["port"]
        if resolved.get("server"):
            for p in self.client.get_all_ports_for_vm(resolved["server"].id):
                for f in (p.fixed_ips or []):
                    if f["ip_address"] == target_ip:
                        return p
        return None

    def _find_connected_interface(self, router_ports, target_ip_str, include_gateway=False):
        target_ip = ipaddress.ip_address(target_ip_str)
        for rp in router_ports:
            if rp.device_owner == "network:router_gateway":
                continue
            for f in (rp.fixed_ips or []):
                sub = self.client.get_subnet(f["subnet_id"])
                if sub and target_ip in ipaddress.ip_network(sub.cidr):
                    return rp, sub
        if include_gateway:
            for rp in router_ports:
                if rp.device_owner != "network:router_gateway":
                    continue
                for f in (rp.fixed_ips or []):
                    sub = self.client.get_subnet(f["subnet_id"])
                    if sub and target_ip in ipaddress.ip_network(sub.cidr):
                        return rp, sub
        return None

    def _get_sg_labels(self, port):
        if not port.is_port_security_enabled:
            return ["DISABLED"]
        labels = []
        for sg_id in (port.security_group_ids or []):
            sg = self.client.get_security_group(sg_id)
            labels.append(fmt_entity(sg.name if sg else "Unknown", sg_id))
        return labels if labels else ["NONE (DEFAULT DENY ALL!)"]

    def _append_dest_net_and_vm(self, hops, dst_port, dst_vm, dst_ip, warnings):
        net = self.client.get_network(dst_port.network_id)
        sub = None
        for f in (dst_port.fixed_ips or []):
            if f.get("ip_address") == dst_ip:
                sub = self.client.get_subnet(f.get("subnet_id"))
                break
        hops.append({
            "stage": "DEST_L2_NETWORK",
            "title": f"Dest Net: {net.name if net else dst_port.network_id}",
            "details": {
                "network": fmt_entity(net.name if net else "N/A", dst_port.network_id),
                "subnet": f"{fmt_entity(sub.name, sub.id)} [{sub.cidr}]" if sub else "N/A",
                "provider_type": f"{net.provider_network_type} (seg_id={net.provider_segmentation_id})" if net else "N/A",
            },
        })
        self._append_dest_hops(hops, dst_port, dst_vm, dst_ip, warnings)

    def _append_dest_hops(self, hops, dst_port, dst_vm, dst_ip, warnings):
        eff_vm = dst_vm or self.client.get_effective_server_for_port(dst_port)
        eff_host = (
            getattr(eff_vm, "compute_host", None)
            or self.client.get_effective_host_for_port(dst_port)
            or "N/A"
        )
        self._audit_endpoint_port(dst_port, "DEST", dst_ip, warnings)

        dst_port_details = {
            "port": fmt_entity(dst_port.name, dst_port.id),
            "fixed_ip": dst_ip,
            "mac_address": dst_port.mac_address,
            "port_security": dst_port.is_port_security_enabled,
            "ingress_sgs": self._get_sg_labels(dst_port),
        }
        dst_trunk_tag = self._format_trunk_tag(dst_port)
        if dst_trunk_tag:
            dst_port_details["trunk"] = dst_trunk_tag

        hops.append({
            "stage": "DEST_PORT",
            "title": f"Dest Port: {dst_port.name or dst_port.id[:12]} ({dst_ip})",
            "details": dst_port_details,
        })
        hops.append({
            "stage": "DEST_ENDPOINT",
            "title": f"Dest VM: {eff_vm.name}" if eff_vm else f"Dest Device: {dst_port.device_owner}",
            "details": {
                "vm": fmt_entity(eff_vm.name, eff_vm.id) if eff_vm else fmt_entity(dst_port.device_owner, dst_port.device_id),
                "project": fmt_entity(self.client.get_project_name(dst_port.project_id), dst_port.project_id),
                "compute_host": eff_host,
            },
        })
