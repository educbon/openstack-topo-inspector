import openstack
from openstack.exceptions import ResourceNotFound, SDKException


class OSClient:
    """OpenStackSDK wrapper with filtered queries, trunk resolution, and in-memory caching."""

    def __init__(self):
        self.conn = openstack.connect()
        self._networks = {}
        self._subnets = {}
        self._routers = {}
        self._secgroups = {}
        self._projects = {}
        self._servers = {}
        self._ports_by_id = {}
        self._ports_by_net = {}
        self._ports_by_device = {}
        self._trunks = {}
        self._all_trunks = None

    def get_project_name(self, project_id):
        if not project_id:
            return "N/A"
        if project_id not in self._projects:
            try:
                proj = self.conn.identity.get_project(project_id)
                self._projects[project_id] = proj.name
            except SDKException:
                self._projects[project_id] = "Unknown"
        return self._projects[project_id]

    def get_server(self, server_id):
        if not server_id:
            return None
        if server_id not in self._servers:
            try:
                self._servers[server_id] = self.conn.compute.get_server(server_id)
            except (ResourceNotFound, SDKException):
                self._servers[server_id] = None
        return self._servers[server_id]

    def get_port(self, port_id):
        if not port_id:
            return None
        if port_id not in self._ports_by_id:
            try:
                self._ports_by_id[port_id] = self.conn.network.get_port(port_id)
            except ResourceNotFound:
                self._ports_by_id[port_id] = None
        return self._ports_by_id[port_id]

    def get_trunk(self, trunk_id):
        if not trunk_id:
            return None
        if trunk_id not in self._trunks:
            try:
                self._trunks[trunk_id] = self.conn.network.get_trunk(trunk_id)
            except (ResourceNotFound, SDKException):
                self._trunks[trunk_id] = None
        return self._trunks[trunk_id]

    def get_all_trunks(self):
        if self._all_trunks is None:
            try:
                self._all_trunks = list(self.conn.network.trunks())
                for t in self._all_trunks:
                    self._trunks[t.id] = t
            except SDKException:
                self._all_trunks = []
        return self._all_trunks

    def find_trunk_by_port(self, port):
        """
        Resolve trunk membership for a port without unnecessary API overhead.
        Returns tuple: (trunk_obj, role ['parent'|'subport'|None], subport_meta dict|None)
        """
        if not port:
            return None, None, None

        # Fast path 1: Parent port exposes trunk_details directly
        td = getattr(port, "trunk_details", None)
        if td and td.get("trunk_id"):
            trunk = self.get_trunk(td["trunk_id"])
            return trunk, "parent", None

        # Fast path 2: Subport (device_owner == 'trunk:subport')
        if port.device_owner == "trunk:subport":
            if port.device_id:
                t = self.get_trunk(port.device_id)
                if t:
                    for sp in (t.sub_ports or []):
                        if sp.get("port_id") == port.id:
                            return t, "subport", sp

            # Standard Neutron leaves subport device_id empty -> scan cached trunks
            for t in self.get_all_trunks():
                for sp in (t.sub_ports or []):
                    if sp.get("port_id") == port.id:
                        return t, "subport", sp

        return None, None, None

    def get_effective_server_for_port(self, port):
        """Return the owning Compute VM for a port, traversing subport -> trunk -> parent -> VM."""
        if not port:
            return None
        if port.device_owner == "trunk:subport":
            trunk, _, _ = self.find_trunk_by_port(port)
            if trunk and trunk.port_id:
                parent_port = self.get_port(trunk.port_id)
                if parent_port and parent_port.device_id:
                    return self.get_server(parent_port.device_id)
            return None
        if port.device_id:
            return self.get_server(port.device_id)
        return None

    def get_effective_host_for_port(self, port):
        """Return binding host ID, falling back to parent port's host for trunk subports."""
        if not port:
            return None
        if port.binding_host_id:
            return port.binding_host_id
        if port.device_owner == "trunk:subport":
            trunk, _, _ = self.find_trunk_by_port(port)
            if trunk and trunk.port_id:
                parent_port = self.get_port(trunk.port_id)
                if parent_port:
                    return parent_port.binding_host_id
        return None

    def get_all_ports_for_vm(self, server_id):
        """Return all directly bound ports PLUS any trunk subports attached to the VM's parent ports."""
        base_ports = self.get_ports_by_device(server_id)
        all_ports = list(base_ports)
        seen = {p.id for p in base_ports}

        for p in base_ports:
            td = getattr(p, "trunk_details", None)
            if not td:
                continue
            for sp in (td.get("sub_ports") or []):
                sp_id = sp.get("port_id")
                if sp_id and sp_id not in seen:
                    sp_port = self.get_port(sp_id)
                    if sp_port:
                        all_ports.append(sp_port)
                        seen.add(sp_id)
        return all_ports

    def get_network(self, network_id):
        if not network_id:
            return None
        if network_id not in self._networks:
            try:
                self._networks[network_id] = self.conn.network.get_network(network_id)
            except ResourceNotFound:
                self._networks[network_id] = None
        return self._networks[network_id]

    def get_subnet(self, subnet_id):
        if not subnet_id:
            return None
        if subnet_id not in self._subnets:
            try:
                self._subnets[subnet_id] = self.conn.network.get_subnet(subnet_id)
            except ResourceNotFound:
                self._subnets[subnet_id] = None
        return self._subnets[subnet_id]

    def get_router(self, router_id):
        if not router_id:
            return None
        if router_id not in self._routers:
            try:
                self._routers[router_id] = self.conn.network.get_router(router_id)
            except ResourceNotFound:
                self._routers[router_id] = None
        return self._routers[router_id]

    def get_security_group(self, sg_id):
        if sg_id not in self._secgroups:
            try:
                self._secgroups[sg_id] = self.conn.network.get_security_group(sg_id)
            except ResourceNotFound:
                self._secgroups[sg_id] = None
        return self._secgroups[sg_id]

    def get_fips_by_port(self, port_id):
        return list(self.conn.network.ips(port_id=port_id))

    def find_fip_by_ip(self, ip_str):
        fips = list(self.conn.network.ips(floating_ip_address=ip_str))
        return fips[0] if fips else None

    def get_ports_on_network(self, network_id):
        if network_id not in self._ports_by_net:
            ports = list(self.conn.network.ports(network_id=network_id))
            self._ports_by_net[network_id] = ports
            for p in ports:
                self._ports_by_id[p.id] = p
        return self._ports_by_net[network_id]

    def get_ports_by_device(self, device_id):
        if not device_id:
            return []
        if device_id not in self._ports_by_device:
            ports = list(self.conn.network.ports(device_id=device_id))
            self._ports_by_device[device_id] = ports
            for p in ports:
                self._ports_by_id[p.id] = p
        return self._ports_by_device[device_id]

    def get_router_ports_on_subnet(self, network_id, subnet_id):
        router_owners = (
            "network:router_interface",
            "network:router_interface_distributed",
            "network:ha_router_replicated_interface",
        )
        matched = []
        for port in self.get_ports_on_network(network_id):
            if port.device_owner in router_owners:
                for fip in (port.fixed_ips or []):
                    if fip.get("subnet_id") == subnet_id:
                        matched.append(port)
                        break
        return matched
