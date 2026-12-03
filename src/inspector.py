class TopologyInspector:
    def __init__(self, client):
        self.client = client

    def inspect(self, resolved, include_trunk=False):
        server = resolved.get("server")
        focus_port = resolved.get("port")
        queried_trunk = resolved.get("trunk")
        queried_type = resolved.get("type")

        result = {
            "matched_by": resolved.get("matched_by"),
            "include_trunk": include_trunk,
            "vm": None,
            "trunk": None,
            "ports": [],
        }

        if queried_trunk:
            result["trunk"] = {
                "id": queried_trunk.id,
                "name": queried_trunk.name or "(unnamed)",
                "status": queried_trunk.status,
                "project_id": queried_trunk.project_id,
                "project_name": self.client.get_project_name(queried_trunk.project_id),
                "parent_port_id": queried_trunk.port_id,
                "subport_count": len(queried_trunk.sub_ports or []),
            }

        seen_port_ids = set()

        def append_port(port):
            if not port or port.id in seen_port_ids:
                return
            seen_port_ids.add(port.id)

            trunk, role, sub_meta = self.client.find_trunk_by_port(port)
            if not trunk and queried_trunk and queried_trunk.port_id == port.id:
                trunk, role = queried_trunk, "parent"

            is_focused = bool(focus_port and port.id == focus_port.id)
            focus_label = None
            if is_focused:
                if queried_type == "trunk":
                    focus_label = "QUERIED TRUNK (PARENT PORT)"
                elif role == "subport":
                    focus_label = "QUERIED SUBPORT"
                elif role == "parent":
                    focus_label = "QUERIED TRUNK PARENT"
                else:
                    focus_label = "QUERIED PORT"

            trunk_meta = None
            nested_subports = []

            if trunk and role == "parent":
                all_sub_entries = sorted(
                    (trunk.sub_ports or []),
                    key=lambda x: (x.get("segmentation_id") is None, x.get("segmentation_id") or 0),
                )
                sub_count = len(all_sub_entries)

                # Expand all subports only if --trunk is set;
                # otherwise expand ONLY the specific subport if the user queried it directly.
                focused_sub_entry = None
                if focus_port:
                    focused_sub_entry = next(
                        (sp for sp in all_sub_entries if sp.get("port_id") == focus_port.id),
                        None,
                    )

                if include_trunk:
                    entries_to_fetch = all_sub_entries
                    showing_only_focused = False
                elif focused_sub_entry is not None:
                    entries_to_fetch = [focused_sub_entry]
                    showing_only_focused = True
                else:
                    entries_to_fetch = []
                    showing_only_focused = False

                for sp in entries_to_fetch:
                    sp_id = sp.get("port_id")
                    if not sp_id:
                        continue
                    sp_port = self.client.get_port(sp_id)
                    if not sp_port:
                        continue
                    seen_port_ids.add(sp_id)
                    sp_focused = bool(focus_port and sp_port.id == focus_port.id)
                    sp_trunk_meta = {
                        "id": trunk.id,
                        "name": trunk.name or "(unnamed)",
                        "status": trunk.status,
                        "role": "subport",
                        "parent_port_id": port.id,
                        "segmentation_type": sp.get("segmentation_type", "vlan"),
                        "segmentation_id": sp.get("segmentation_id"),
                    }
                    nested_subports.append(
                        self._build_port_topo(
                            sp_port,
                            is_focused=sp_focused,
                            focus_label="QUERIED SUBPORT" if sp_focused else None,
                            trunk_info=sp_trunk_meta,
                            parent_host=port.binding_host_id,
                        )
                    )

                trunk_meta = {
                    "id": trunk.id,
                    "name": trunk.name or "(unnamed)",
                    "status": trunk.status,
                    "role": "parent",
                    "subport_count": sub_count,
                    "subports_expanded": include_trunk,
                    "showing_only_focused": showing_only_focused,
                }

            elif trunk and role == "subport":
                trunk_meta = {
                    "id": trunk.id,
                    "name": trunk.name or "(unnamed)",
                    "status": trunk.status,
                    "role": "subport",
                    "parent_port_id": trunk.port_id,
                    "segmentation_type": (sub_meta or {}).get("segmentation_type", "vlan"),
                    "segmentation_id": (sub_meta or {}).get("segmentation_id"),
                }

            port_data = self._build_port_topo(
                port,
                is_focused=is_focused,
                focus_label=focus_label,
                trunk_info=trunk_meta,
            )
            if trunk and role == "parent":
                port_data["subports"] = nested_subports

            result["ports"].append(port_data)

        if server:
            result["vm"] = {
                "id": server.id,
                "name": server.name,
                "status": server.status,
                "project_id": server.project_id,
                "project_name": self.client.get_project_name(server.project_id),
                "compute_host": getattr(server, "compute_host", None)
                or getattr(server, "hypervisor_hostname", "N/A"),
                "availability_zone": getattr(server, "availability_zone", "N/A"),
                "flavor": (server.flavor or {}).get("original_name")
                or (server.flavor or {}).get("id", "N/A"),
            }
            for port in self.client.get_ports_by_device(server.id):
                append_port(port)
            # Safety net if focus_port wasn't reached via parent linkage
            if focus_port and focus_port.id not in seen_port_ids:
                append_port(focus_port)

        elif queried_trunk:
            parent_port = self.client.get_port(queried_trunk.port_id) if queried_trunk.port_id else None
            if parent_port:
                append_port(parent_port)
            elif focus_port:
                append_port(focus_port)

        elif focus_port:
            append_port(focus_port)

        return result

    def _build_port_topo(self, port, is_focused=False, focus_label=None, trunk_info=None, parent_host=None):
        net = self.client.get_network(port.network_id)
        fips = self.client.get_fips_by_port(port.id)

        fixed_ip_details = []
        for fip_entry in (port.fixed_ips or []):
            sub_id = fip_entry.get("subnet_id")
            ip_addr = fip_entry.get("ip_address")
            sub = self.client.get_subnet(sub_id)
            routers_info = []

            if sub and net:
                for rp in self.client.get_router_ports_on_subnet(net.id, sub.id):
                    router = self.client.get_router(rp.device_id)
                    if router:
                        ext_gw = router.external_gateway_info or {}
                        ext_net = self.client.get_network(ext_gw.get("network_id"))
                        routers_info.append({
                            "id": router.id,
                            "name": router.name or "(unnamed)",
                            "status": router.status,
                            "interface_ip": rp.fixed_ips[0]["ip_address"] if rp.fixed_ips else "N/A",
                            "interface_port_id": rp.id,
                            "external_gateway": {
                                "network_id": ext_gw.get("network_id"),
                                "network_name": ext_net.name if ext_net else "N/A",
                                "enable_snat": ext_gw.get("enable_snat"),
                                "external_fixed_ips": ext_gw.get("external_fixed_ips", []),
                            } if ext_gw else None,
                            "static_routes": router.routes or [],
                        })

            fixed_ip_details.append({
                "ip_address": ip_addr,
                "subnet": {
                    "id": sub.id,
                    "name": sub.name or "(unnamed)",
                    "cidr": sub.cidr,
                    "gateway_ip": sub.gateway_ip,
                    "host_routes": sub.host_routes or [],
                } if sub else {"id": sub_id, "name": "N/A"},
                "routers": routers_info,
            })

        sec_groups = []
        for sg_id in (port.security_group_ids or []):
            sg = self.client.get_security_group(sg_id)
            if sg:
                rules = []
                for r in (sg.security_group_rules or []):
                    p_min = r.get("port_range_min")
                    p_max = r.get("port_range_max")
                    port_range = "ANY" if p_min is None else (
                        str(p_min) if p_min == p_max else f"{p_min}-{p_max}"
                    )
                    remote = r.get("remote_ip_prefix")
                    if not remote:
                        rg_id = r.get("remote_group_id")
                        if rg_id:
                            rg = self.client.get_security_group(rg_id)
                            remote = f"SG:{rg.name if rg else rg_id[:8]}"
                        else:
                            remote = "ANY"
                    rules.append({
                        "direction": r.get("direction"),
                        "ethertype": r.get("ethertype"),
                        "protocol": r.get("protocol") or "ANY",
                        "port_range": port_range,
                        "remote": remote,
                    })
                sec_groups.append({
                    "id": sg.id,
                    "name": sg.name or "(unnamed)",
                    "rule_count": len(rules),
                    "rules": rules,
                })

        effective_host = port.binding_host_id or parent_host or self.client.get_effective_host_for_port(port)
        inherited_host = bool(not port.binding_host_id and effective_host)

        return {
            "id": port.id,
            "name": port.name or "(unnamed)",
            "is_focused": is_focused,
            "focus_label": focus_label,
            "trunk": trunk_info,
            "status": port.status,
            "device_owner": port.device_owner,
            "project_id": port.project_id,
            "project_name": self.client.get_project_name(port.project_id),
            "mac_address": port.mac_address,
            "port_security_enabled": port.is_port_security_enabled,
            "allowed_address_pairs": port.allowed_address_pairs or [],
            "binding": {
                "host": port.binding_host_id,
                "effective_host": effective_host,
                "inherited_host": inherited_host,
                "vif_type": port.binding_vif_type,
                "vnic_type": port.binding_vnic_type,
            },
            "floating_ips": [
                {
                    "ip": f.floating_ip_address,
                    "fixed_ip": f.fixed_ip_address,
                    "router_id": f.router_id,
                    "status": f.status,
                }
                for f in fips
            ],
            "network": {
                "id": net.id,
                "name": net.name or "(unnamed)",
                "type": net.provider_network_type,
                "segmentation_id": net.provider_segmentation_id,
                "physical_network": net.provider_physical_network,
                "is_external": net.is_router_external,
                "mtu": net.mtu,
            } if net else {"id": port.network_id, "name": "N/A"},
            "fixed_ips": fixed_ip_details,
            "security_groups": sec_groups,
        }
