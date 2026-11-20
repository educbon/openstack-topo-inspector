class TopologyInspector:
    def __init__(self, client):
        self.client = client

    def inspect(self, resolved):
        server = resolved.get("server")
        focus_port = resolved.get("port")

        result = {"matched_by": resolved.get("matched_by"), "vm": None, "ports": []}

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
            ports = self.client.get_ports_by_device(server.id)
        elif focus_port:
            ports = [focus_port]
        else:
            return result

        for port in ports:
            is_focused = bool(focus_port and port.id == focus_port.id)
            result["ports"].append(self._build_port_topo(port, is_focused))

        return result

    def _build_port_topo(self, port, is_focused=False):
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

        return {
            "id": port.id,
            "name": port.name or "(unnamed)",
            "is_focused": is_focused,
            "status": port.status,
            "device_owner": port.device_owner,
            "project_id": port.project_id,
            "project_name": self.client.get_project_name(port.project_id),
            "mac_address": port.mac_address,
            "port_security_enabled": port.is_port_security_enabled,
            "allowed_address_pairs": port.allowed_address_pairs or [],
            "binding": {
                "host": port.binding_host_id,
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
