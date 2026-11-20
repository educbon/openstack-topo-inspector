import openstack
from openstack.exceptions import ResourceNotFound, SDKException


class OSClient:
    """OpenStackSDK wrapper with filtered queries and in-memory session caching."""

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
