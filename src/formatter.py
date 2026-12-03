class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    RED = "\033[31m"
    MAGENTA = "\033[35m"


def print_inspect(data, show_sg_rules=False):
    vm = data.get("vm")
    print(f"\n{C.BOLD}{C.CYAN}{'='*82}")
    print(f"  OPENSTACK TOPOLOGY INSPECTOR  (matched_by: {data.get('matched_by')})")
    print(f"{'='*82}{C.RESET}")

    if vm:
        status_color = C.GREEN if vm["status"] == "ACTIVE" else C.RED
        print(f"{C.BOLD}[COMPUTE INSTANCE]{C.RESET}")
        print(f"  VM           : {C.BOLD}{vm['name']}{C.RESET} ({vm['id']})")
        print(f"  Status       : {status_color}{vm['status']}{C.RESET}   | Flavor: {vm['flavor']}")
        print(f"  Project      : {vm['project_name']} ({vm['project_id']})")
        print(f"  Compute Host : {C.YELLOW}{vm['compute_host']}{C.RESET}   | AZ: {vm['availability_zone']}")
    else:
        print(f"{C.YELLOW}[STANDALONE PORT]{C.RESET} Port is not attached to a Compute VM.")

    ports = data.get("ports", [])
    print(f"\n{C.BOLD}[NETWORK INTERFACES / PORTS ({len(ports)})]{C.RESET}")

    for idx, p in enumerate(ports, 1):
        focus_tag = f" {C.MAGENTA}<-- QUERIED PORT{C.RESET}" if p["is_focused"] else ""
        p_status = p["status"]
        p_status_color = C.GREEN if p_status == "ACTIVE" else C.RED
        psec = f"{C.GREEN}ENABLED{C.RESET}" if p["port_security_enabled"] else f"{C.RED}DISABLED{C.RESET}"

        print(f"\n  {C.BOLD}#{idx} Port : {p['name']} ({p['id']}){C.RESET}{focus_tag}")
        print(f"     ├── Status / Owner : {p_status_color}{p_status}{C.RESET} | {p['device_owner']}")
        print(f"     ├── Project        : {p['project_name']} ({p['project_id']})")
        print(f"     ├── MAC / Binding  : {p['mac_address']} | host={p['binding']['host']} ({p['binding']['vif_type']})")
        print(f"     ├── Port Security  : {psec}")

        # Always display Allowed Address Pairs (show None explicitly when empty)
        aap_list = p.get("allowed_address_pairs") or []
        if aap_list:
            note = "" if p["port_security_enabled"] else f" {C.DIM}(ignored: port security disabled){C.RESET}"
            print(f"     ├── Allowed Pairs  : {C.YELLOW}{len(aap_list)} entry(s){C.RESET}{note}")
            for a_idx, pair in enumerate(aap_list):
                branch = "└──" if a_idx == len(aap_list) - 1 else "├──"
                ip_val = pair.get("ip_address", "N/A")
                mac_val = pair.get("mac_address")
                if mac_val and mac_val.lower() != (p.get("mac_address") or "").lower():
                    mac_str = f" | mac={C.MAGENTA}{mac_val} [CUSTOM MAC]{C.RESET}"
                elif mac_val:
                    mac_str = f" {C.DIM}| mac={mac_val} (port mac){C.RESET}"
                else:
                    mac_str = ""
                print(f"     │   {branch} {C.YELLOW}{ip_val}{C.RESET}{mac_str}")
        else:
            empty_str = "(None)" if p["port_security_enabled"] else "(None - Port Security Disabled)"
            print(f"     ├── Allowed Pairs  : {C.DIM}{empty_str}{C.RESET}")

        if p["floating_ips"]:
            for f in p["floating_ips"]:
                print(
                    f"     ├── Floating IP    : {C.GREEN}{f['ip']}{C.RESET} -> {f['fixed_ip']} "
                    f"(router: {f['router_id']} | status: {f['status']})"
                )

        net = p["network"]
        print(
            f"     ├── Network        : {C.CYAN}{net.get('name', 'N/A')}{C.RESET} ({net['id']})\n"
            f"     │                    type={net.get('type')} | seg_id={net.get('segmentation_id')} "
            f"| physnet={net.get('physical_network')} | mtu={net.get('mtu')} | ext={net.get('is_external')}"
        )

        for fip in p["fixed_ips"]:
            sub = fip["subnet"]
            gw_str = sub.get("gateway_ip") or f"{C.YELLOW}DISABLED{C.RESET}"
            print(
                f"     ├── Fixed IP       : {C.BOLD}{C.GREEN}{fip['ip_address']}{C.RESET} "
                f"(Subnet: {sub.get('name', 'N/A')} | {sub.get('cidr', 'N/A')} | GW: {gw_str})"
            )
            print(f"     │   └── Subnet ID  : {sub['id']}")
            if sub.get("host_routes"):
                print(f"     │   └── HostRoutes : {sub['host_routes']}")

            routers = fip.get("routers", [])
            if not routers:
                print(f"     │   └── vRouters   : {C.DIM}(No vRouter attached - L2 only){C.RESET}")
            for r in routers:
                print(
                    f"     │   └── vRouter    : {C.YELLOW}{r['name']}{C.RESET} ({r['id']}) "
                    f"| Iface IP: {r['interface_ip']} | Port: {r['interface_port_id']}"
                )
                gw = r.get("external_gateway")
                if gw:
                    gw_ips = [x.get("ip_address") for x in gw.get("external_fixed_ips", [])]
                    print(
                        f"     │       ├── Ext GW : {gw['network_name']} ({gw['network_id']}) "
                        f"| SNAT={gw['enable_snat']} | IPs={gw_ips}"
                    )
                if r.get("static_routes"):
                    print(f"     │       └── Routes : {r['static_routes']}")

        sgs = p.get("security_groups", [])
        if p["port_security_enabled"] and not sgs:
            sg_summary = f"{C.RED}NONE (DEFAULT DENY ALL!){C.RESET}"
        elif not p["port_security_enabled"]:
            sg_summary = f"{C.DIM}N/A (Port Security Disabled){C.RESET}"
        else:
            sg_summary = ", ".join(f"{sg['name']} ({sg['id'][:8]}, {sg['rule_count']} rules)" for sg in sgs)
        print(f"     └── Sec Groups     : {sg_summary}")

        if show_sg_rules and sgs:
            for sg in sgs:
                print(f"         [{sg['name']} ({sg['id']})]")
                for rule in sg["rules"]:
                    print(
                        f"           - {rule['direction']:7s} | {rule['ethertype']:4s} | "
                        f"{rule['protocol']:5s} | port:{rule['port_range']:11s} | remote:{rule['remote']}"
                    )
    print()


def print_trace(trace_result, src_arg, dst_arg):
    status = trace_result["status"]
    color = C.GREEN if status.startswith("REACHED") else (
        C.YELLOW if "EXITED" in status or "APPLIANCE" in status else C.RED
    )

    print(f"\n{C.BOLD}{C.CYAN}{'='*82}")
    print(f"  OPENSTACK PATH TRACE: {src_arg}  --->  {dst_arg}")
    print(f"  RESULT: {color}{status}{C.RESET}")
    print(f"{C.CYAN}{'='*82}{C.RESET}\n")

    for w in trace_result.get("warnings", []):
        w_color = C.RED if ("RISK]" in w) else C.YELLOW
        print(f"  {w_color}[!] WARNING: {w}{C.RESET}")
    if trace_result.get("warnings"):
        print()

    hops = trace_result.get("hops", [])
    for idx, hop in enumerate(hops, 1):
        stage = hop["stage"]
        if "BOUNDARY" in stage:
            stage_color = C.MAGENTA
        elif "APPLIANCE" in stage or "INFERRED" in stage:
            stage_color = C.RED
        elif "ROUTER" in stage or "NAT" in stage:
            stage_color = C.YELLOW
        else:
            stage_color = C.CYAN

        print(f"  {C.BOLD}[HOP {idx:02d}] {stage_color}{stage}{C.RESET} :: {C.BOLD}{hop['title']}{C.RESET}")
        for k, v in hop.get("details", {}).items():
            print(f"           ├── {k:20s}: {v}")
        if idx < len(hops):
            print(f"           {C.DIM}│")
            print(f"           ▼{C.RESET}")
    print()
