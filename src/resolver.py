import ipaddress
import re
from openstack.exceptions import SDKException

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class TargetResolver:
    """Resolve Port ID, VM ID, Trunk ID, IP, FIP, MAC, VM Name, or Trunk Name."""

    def __init__(self, client):
        self.client = client
        self.conn = client.conn

    def _build_port_result(self, port, default_match_by, ip_override=None, extra=None):
        trunk, role, sub_meta = self.client.find_trunk_by_port(port)
        server = self.client.get_effective_server_for_port(port)

        matched_by = default_match_by
        if default_match_by == "port_id":
            if role == "parent":
                matched_by = "trunk_parent_port_id"
            elif role == "subport":
                matched_by = "trunk_subport_id"

        res = {
            "type": "port",
            "port": port,
            "server": server,
            "trunk": trunk,
            "trunk_role": role,
            "subport_meta": sub_meta,
            "ip": ip_override or (port.fixed_ips[0]["ip_address"] if port.fixed_ips else None),
            "matched_by": matched_by,
        }
        if extra:
            res.update(extra)
        return res

    def _build_trunk_result(self, trunk, matched_by):
        parent_port = self.client.get_port(trunk.port_id) if trunk.port_id else None
        server = self.client.get_effective_server_for_port(parent_port) if parent_port else None
        return {
            "type": "trunk",
            "trunk": trunk,
            "trunk_role": "trunk",
            "port": parent_port,
            "server": server,
            "ip": parent_port.fixed_ips[0]["ip_address"] if (parent_port and parent_port.fixed_ips) else None,
            "matched_by": matched_by,
        }

    def resolve(self, raw_input, allow_external_ip=False):
        val = raw_input.strip()

        # 1. UUID -> Port -> VM -> Trunk
        if UUID_RE.match(val):
            port = self.client.get_port(val)
            if port:
                return self._build_port_result(port, "port_id")

            server = self.client.get_server(val)
            if server:
                return {
                    "type": "vm",
                    "server": server,
                    "port": None,
                    "trunk": None,
                    "ip": None,
                    "matched_by": "vm_id",
                }

            trunk = self.client.get_trunk(val)
            if trunk:
                return self._build_trunk_result(trunk, "trunk_id")

            raise ValueError(f"No Port, VM, or Trunk found with UUID: {val}")

        # 2. MAC Address
        if MAC_RE.match(val):
            ports = list(self.conn.network.ports(mac_address=val.lower()))
            if not ports:
                raise ValueError(f"No Port found with MAC address: {val}")
            return self._build_port_result(ports[0], "mac_address")

        # 3. IP Address -> Floating IP first, then Fixed IP
        if is_ip(val):
            fip = self.client.find_fip_by_ip(val)
            if fip:
                port = self.client.get_port(fip.port_id) if fip.port_id else None
                if port:
                    return self._build_port_result(
                        port, "floating_ip", ip_override=val, extra={"type": "fip", "fip": fip}
                    )
                return {
                    "type": "fip",
                    "fip": fip,
                    "port": None,
                    "server": None,
                    "trunk": None,
                    "ip": val,
                    "matched_by": "floating_ip",
                }

            ports = list(self.conn.network.ports(fixed_ips=f"ip_address={val}"))
            if len(ports) == 1:
                return self._build_port_result(ports[0], "fixed_ip", ip_override=val)
            elif len(ports) > 1:
                port_list = ", ".join(
                    f"{p.id} (project:{self.client.get_project_name(p.project_id)})"
                    for p in ports
                )
                raise ValueError(
                    f"IP {val} matches {len(ports)} ports across tenants: [{port_list}]. "
                    f"Pass the exact Port ID to avoid ambiguity."
                )

            if allow_external_ip:
                return {
                    "type": "external_ip",
                    "server": None,
                    "port": None,
                    "trunk": None,
                    "ip": val,
                    "matched_by": "external_ip",
                }
            raise ValueError(f"IP {val} was not found in this OpenStack environment.")

        # 4. Exact VM Name (across all projects)
        servers = list(self.conn.compute.servers(all_projects=True, name=f"^{re.escape(val)}$"))
        if len(servers) == 1:
            return {
                "type": "vm",
                "server": servers[0],
                "port": None,
                "trunk": None,
                "ip": None,
                "matched_by": "vm_name",
            }
        elif len(servers) > 1:
            ids = ", ".join(
                f"{s.id} (project:{self.client.get_project_name(s.project_id)})"
                for s in servers
            )
            raise ValueError(f"Found {len(servers)} VMs named '{val}': [{ids}]. Pass the exact VM ID.")

        # 5. Fallback: Exact Trunk Name
        try:
            trunks = list(self.conn.network.trunks(name=val))
            if len(trunks) == 1:
                return self._build_trunk_result(trunks[0], "trunk_name")
            elif len(trunks) > 1:
                ids = ", ".join(
                    f"{t.id} (project:{self.client.get_project_name(t.project_id)})"
                    for t in trunks
                )
                raise ValueError(f"Found {len(trunks)} Trunks named '{val}': [{ids}]. Pass the exact Trunk ID.")
        except SDKException:
            pass

        raise ValueError(f"Unable to resolve target input: '{val}'")
