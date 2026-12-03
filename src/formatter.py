class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    RED = "\033[31m"
    MAGENTA = "\033[35m"


def _format_aap_inline(sp):
    aap_list = sp.get("allowed_address_pairs") or []
    if not aap_list:
        return f"{C.DIM}None{C.RESET}"
    port_mac = (sp.get("mac_address") or "").lower()
    items = []
    for pair in aap_list:
        ip_val = pair.get("ip_address", "N/A")
        mac_val = pair.get("mac_address")
        if mac_val and mac_val.lower() != port_mac:
            items.append(f"{C.YELLOW}{ip_val}{C.RESET}({C.MAGENTA}{mac_val}{C.RESET})")
        else:
            items.append(f"{C.YELLOW}{ip_val}{C.RESET}")
    return ", ".join(items)


def _format_sg_summary(port_dict):
    sgs = port_dict.get("security_groups", [])
    if port_dict["port_security_enabled"] and not sgs:
        return f"{C.RED}NONE (DEFAULT DENY ALL!){C.RESET}"
    if not port_dict["port_security_enabled"]:
        return f"{C.DIM}N/A (PortSec OFF){C.RESET}"
    return ", ".join(f"{sg['name']} ({sg['id'][:8]}, {sg['rule_count']}r)" for sg in sgs)


def _print_nested_subports(subports, trunk_meta, show_sg_rules=False):
    total = trunk_meta.get("subport_count", len(subports))
    shown = len(subports)

    if total == 0:
        print(f"     └── Trunk Subports : {C.DIM}(0 subports){C.RESET}")
        return

    if shown == 0:
        print(
            f"     └── Trunk Subports : {C.YELLOW}{total} hidden{C.RESET} "
            f"{C.DIM}(pass --trunk to expand){C.RESET}"
        )
        return

    if trunk_meta.get("showing_only_focused") and shown < total:
        hdr_note = f"{C.YELLOW}{shown}/{total} - queried only; pass --trunk for all{C.RESET}"
    else:
        hdr_note = f"{C.CYAN}{shown}/{total}{C.RESET}"

    print(f"     └── Trunk Subports ({hdr_note}):")

    for s_idx, sp in enumerate(subports):
        is_last = (s_idx == len(subports) - 1)
        branch = "└──" if is_last else "├──"
        cont = "    " if is_last else "│   "
        sp_trunk = sp.get("trunk") or {}
        seg_str = f"{sp_trunk.get('segmentation_type', 'vlan')}:{sp_trunk.get('segmentation_id')}"

        st = sp["status"]
        st_color = C.GREEN if st == "ACTIVE" else C.RED
        focus_tag = f" {C.MAGENTA}<-- {sp.get('focus_label') or 'QUERIED SUBPORT'}{C.RESET}" if sp["is_focused"] else ""

        print(
            f"         {branch} {C.CYAN}[{seg_str}]{C.RESET} {C.BOLD}{sp['name']}{C.RESET} ({sp['id']}) "
            f"| {st_color}{st}{C.RESET} | mac={sp['mac_address']}{focus_tag}"
        )

        net = sp["network"]
        net_line = (
            f"{C.CYAN}{net.get('name', 'N/A')}{C.RESET} ({net['id']}) "
            f"[{net.get('type')}:{net.get('segmentation_id')}, mtu={net.get('mtu')}]"
        )
        print(f"         {cont}├── Network  : {net_line}")

        fips_fixed = sp.get("fixed_ips") or []
        if not fips_fixed:
            print(f"         {cont}├── Fixed IP : {C.DIM}(None - L2 only){C.RESET}")
        for fip in fips_fixed:
            sub = fip["subnet"]
            gw_str = sub.get("gateway_ip") or f"{C.YELLOW}DISABLED{C.RESET}"
            print(
                f"         {cont}├── Fixed IP : {C.BOLD}{C.GREEN}{fip['ip_address']}{C.RESET} "
                f"| Subnet: {sub.get('name', 'N/A')} ({sub['id']}) [{sub.get('cidr', 'N/A')} | GW: {gw_str}]"
            )
            if sub.get("host_routes"):
                print(f"         {cont}├── HostRts  : {sub['host_routes']}")
            for r in fip.get("routers", []):
                gw = r.get("external_gateway")
                ext_txt = ""
                if gw:
                    gw_ips = [x.get("ip_address") for x in gw.get("external_fixed_ips", [])]
                    ext_txt = f" | ExtGW: {gw['network_name']} (SNAT={gw['enable_snat']}, {gw_ips})"
                print(
                    f"         {cont}├── vRouter  : {C.YELLOW}{r['name']}{C.RESET} ({r['id']}) "
                    f"@ {r['interface_ip']}{ext_txt}"
                )
                if r.get("static_routes"):
                    print(f"         {cont}├── Routes   : {r['static_routes']}")

        if sp.get("floating_ips"):
            fip_txt = ", ".join(f"{C.GREEN}{f['ip']}{C.RESET}->{f['fixed_ip']}" for f in sp["floating_ips"])
            print(f"         {cont}├── Float IP : {fip_txt}")

        psec_txt = f"{C.GREEN}ON{C.RESET}" if sp["port_security_enabled"] else f"{C.RED}OFF{C.RESET}"
        aap_txt = _format_aap_inline(sp)
        sg_txt = _format_sg_summary(sp)
        print(f"         {cont}└── Sec/AAP  : PortSec={psec_txt} | AAP=[{aap_txt}] | SGs={sg_txt}")

        if show_sg_rules and sp.get("security_groups"):
            for sg in sp["security_groups"]:
                print(f"         {cont}    [{sg['name']} ({sg['id']})]")
                for rule in sg["rules"]:
                    print(
                        f"         {cont}      - {rule['direction']:7s} | {rule['ethertype']:4s} | "
                        f"{rule['protocol']:5s} | port:{rule['port_range']:11s} | remote:{rule['remote']}"
                    )


def print_inspect(data, show_sg_rules=False):
    vm = data.get("vm")
    trunk_hdr = data.get("trunk")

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
    elif trunk_hdr:
        t_color = C.GREEN if trunk_hdr["status"] == "ACTIVE" else C.YELLOW
        print(f"{C.YELLOW}[UNBOUND TRUNK]{C.RESET} Trunk parent port is not attached to any Compute VM.")
        print(f"  Trunk        : {C.BOLD}{trunk_hdr['name']}{C.RESET} ({trunk_hdr['id']})")
        print(f"  Status       : {t_color}{trunk_hdr['status']}{C.RESET}   | Subports: {trunk_hdr['subport_count']}")
        print(f"  Project      : {trunk_hdr['project_name']} ({trunk_hdr['project_id']})")
        print(f"  Parent Port  : {trunk_hdr['parent_port_id']}")
    else:
        print(f"{C.YELLOW}[STANDALONE PORT]{C.RESET} Port is not attached to a Compute VM.")

    ports = data.get("ports", [])
    print(f"\n{C.BOLD}[NETWORK INTERFACES / PORTS ({len(ports)})]{C.RESET}")

    for idx, p in enumerate(ports, 1):
        t_info = p.get("trunk")
        is_trunk_parent = bool(t_info and t_info.get("role") == "parent")
        focus_tag = f" {C.MAGENTA}<-- {p.get('focus_label') or 'QUERIED PORT'}{C.RESET}" if p["is_focused"] else ""
        p_status = p["status"]
        p_status_color = C.GREEN if p_status == "ACTIVE" else C.RED
        psec = f"{C.GREEN}ENABLED{C.RESET}" if p["port_security_enabled"] else f"{C.RED}DISABLED{C.RESET}"

        if is_trunk_parent:
            header = f"{C.BOLD}#{idx} [TRUNK PARENT] Port : {p['name']} ({p['id']}){C.RESET}{focus_tag}"
        else:
            header = f"{C.BOLD}#{idx} Port : {p['name']} ({p['id']}){C.RESET}{focus_tag}"

        print(f"\n  {header}")

        if is_trunk_parent:
            t_st_color = C.GREEN if t_info["status"] == "ACTIVE" else C.RED
            print(
                f"     ├── Trunk          : {C.CYAN}{t_info['name']}{C.RESET} ({t_info['id']}) "
                f"| status={t_st_color}{t_info['status']}{C.RESET} | subports={t_info['subport_count']}"
            )
        elif t_info and t_info.get("role") == "subport":
            seg_str = f"{t_info.get('segmentation_type', 'vlan')}:{t_info.get('segmentation_id')}"
            print(
                f"     ├── Trunk Role     : {C.CYAN}SUBPORT ({seg_str}){C.RESET} of {t_info['name']} ({t_info['id']}) "
                f"| parent={t_info['parent_port_id']}"
            )

        b = p["binding"]
        if b.get("inherited_host"):
            host_str = f"{C.YELLOW}{b['effective_host']}{C.RESET} {C.DIM}(via parent){C.RESET}"
        else:
            host_str = f"{b.get('host')}"

        print(f"     ├── Status / Owner : {p_status_color}{p_status}{C.RESET} | {p['device_owner']}")
        print(f"     ├── Project        : {p['project_name']} ({p['project_id']})")
        print(f"     ├── MAC / Binding  : {p['mac_address']} | host={host_str} ({b['vif_type']})")
        print(f"     ├── Port Security  : {psec}")

        # Always display Allowed Address Pairs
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

        # If this is a Trunk Parent, Security Groups is followed by the nested Trunk Subports branch
        sg_branch = "├──" if is_trunk_parent else "└──"
        sg_cont = "│   " if is_trunk_parent else "    "

        sgs = p.get("security_groups", [])
        if p["port_security_enabled"] and not sgs:
            sg_summary = f"{C.RED}NONE (DEFAULT DENY ALL!){C.RESET}"
        elif not p["port_security_enabled"]:
            sg_summary = f"{C.DIM}N/A (Port Security Disabled){C.RESET}"
        else:
            sg_summary = ", ".join(f"{sg['name']} ({sg['id'][:8]}, {sg['rule_count']} rules)" for sg in sgs)
        print(f"     {sg_branch} Sec Groups     : {sg_summary}")

        if show_sg_rules and sgs:
            for sg in sgs:
                print(f"     {sg_cont}[{sg['name']} ({sg['id']})]")
                for rule in sg["rules"]:
                    print(
                        f"     {sg_cont}  - {rule['direction']:7s} | {rule['ethertype']:4s} | "
                        f"{rule['protocol']:5s} | port:{rule['port_range']:11s} | remote:{rule['remote']}"
                    )

        if is_trunk_parent:
            _print_nested_subports(p.get("subports", []), t_info, show_sg_rules=show_sg_rules)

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
