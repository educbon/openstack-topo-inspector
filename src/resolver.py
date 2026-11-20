import ipaddress
import re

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
    """Resolve any target identifier (Port ID, VM ID, IP, FIP, MAC, VM Name) into a standard dict."""

    def __init__(self, client):
        self.client = client
        self.conn = client.conn

    def resolve(self, raw_input, allow_external_ip=False):
        val = raw_input.strip()

        # 1. UUID -> try Port first, then VM
        if UUID_RE.match(val):
            port = self.client.get_port(val)
            if port:
                server = self.client.get_server(port.device_id) if port.device_id else None
                return {
                    "type": "port",
                    "port": port,
                    "server": server,
                    "ip": port.fixed_ips[0]["ip_address"] if port.fixed_ips else None,
                    "matched_by": "port_id",
                }

            server = self.client.get_server(val)
            if server:
                return {
                    "type": "vm",
                    "server": server,
                    "port": None,
                    "ip": None,
                    "matched_by": "vm_id",
                }
            raise ValueError(f"No Port or VM found with UUID: {val}")

        # 2. MAC Address
        if MAC_RE.match(val):
            ports = list(self.conn.network.ports(mac_address=val.lower()))
            if not ports:
                raise ValueError(f"No Port found with MAC address: {val}")
            port = ports[0]
            server = self.client.get_server(port.device_id) if port.device_id else None
            return {
                "type": "port",
                "port": port,
                "server": server,
                "ip": port.fixed_ips[0]["ip_address"] if port.fixed_ips else None,
                "matched_by": "mac_address",
            }

        # 3. IP Address -> Floating IP first, then Fixed IP
        if is_ip(val):
            fip = self.client.find_fip_by_ip(val)
            if fip:
                port = self.client.get_port(fip.port_id) if fip.port_id else None
                server = self.client.get_server(port.device_id) if (port and port.device_id) else None
                return {
                    "type": "fip",
                    "fip": fip,
                    "port": port,
                    "server": server,
                    "ip": val,
                    "matched_by": "floating_ip",
                }

            ports = list(self.conn.network.ports(fixed_ips=f"ip_address={val}"))
            if len(ports) == 1:
                port = ports[0]
                server = self.client.get_server(port.device_id) if port.device_id else None
                return {
                    "type": "port",
                    "port": port,
                    "server": server,
                    "ip": val,
                    "matched_by": "fixed_ip",
                }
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
                "ip": None,
                "matched_by": "vm_name",
            }
        elif len(servers) > 1:
            ids = ", ".join(
                f"{s.id} (project:{self.client.get_project_name(s.project_id)})"
                for s in servers
            )
            raise ValueError(f"Found {len(servers)} VMs named '{val}': [{ids}]. Pass the exact VM ID.")

        raise ValueError(f"Unable to resolve target input: '{val}'")
