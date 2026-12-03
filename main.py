import argparse
import json
import sys

from src.client import OSClient
from src.formatter import C, print_inspect, print_trace
from src.inspector import TopologyInspector
from src.resolver import TargetResolver
from src.tracer import PathTracer


def extract_l3_signature(hops):
    """Extract ordered L3/Appliance/Boundary hops to compare forward vs reverse paths."""
    sig = []
    for h in hops:
        stage = h.get("stage")
        details = h.get("details", {})
        if stage == "L3_VROUTER":
            sig.append(f"vRouter:{details.get('router')}")
        elif stage == "VM_APPLIANCE_HOP":
            sig.append(f"Appliance:{details.get('vm')}")
        elif stage == "EXTERNAL_BOUNDARY":
            sig.append(f"ExtBoundary:{details.get('external_network') or details.get('exit_network')}")
    return sig


def extract_endpoint_ports(hops):
    """Return (source_port_label, dest_port_label) if present in hop list."""
    src_port = None
    dst_port = None
    for h in hops:
        stage = h.get("stage")
        details = h.get("details", {})
        if stage == "SOURCE_PORT":
            src_port = details.get("port")
        elif stage == "DEST_PORT":
            dst_port = details.get("port")
    return src_port, dst_port


def evaluate_symmetry(fwd, rev):
    """Evaluate true path symmetry between forward and reverse traces."""
    reasons = []
    fwd_reached = fwd["status"].startswith("REACHED")
    rev_reached = rev["status"].startswith("REACHED")

    if not (fwd_reached and rev_reached):
        reasons.append(f"Reachability mismatch: Forward={fwd['status']} vs Reverse={rev['status']}")

    fwd_l3 = extract_l3_signature(fwd.get("hops", []))
    rev_l3 = extract_l3_signature(rev.get("hops", []))
    if fwd_l3 != list(reversed(rev_l3)):
        reasons.append("L3/Appliance hop sequence differs between Forward and Reverse")

    fwd_src_p, fwd_dst_p = extract_endpoint_ports(fwd.get("hops", []))
    rev_src_p, rev_dst_p = extract_endpoint_ports(rev.get("hops", []))
    if fwd_src_p and fwd_dst_p and rev_src_p and rev_dst_p:
        if fwd_src_p != rev_dst_p or fwd_dst_p != rev_src_p:
            reasons.append("Endpoint NIC/Port mismatch (traffic enters/exits different ports on multi-NIC VM)")

    inferred = ("INFERRED" in fwd["status"]) or ("INFERRED" in rev["status"])
    return {
        "asymmetric": len(reasons) > 0,
        "inferred": inferred,
        "reasons": reasons,
        "forward_l3": fwd_l3,
        "reverse_l3": rev_l3,
    }


def build_parser():
    parser = argparse.ArgumentParser(
        prog="./tool.sh",
        description="OpenStack Kolla Network Topology Inspector & Control-Plane Path Tracer",
    )
    parser.add_argument(
        "--input", "-i",
        help="Inspect full network topology for a target (VM ID, Port ID, Trunk ID, IP, FIP, MAC, or VM Name)",
    )
    parser.add_argument("--src", help="Source target for path trace (VM ID, Port ID, IP, MAC, or VM Name)")
    parser.add_argument("--dst", help="Destination target for path trace (VM ID, Port ID, internal or external IP)")
    parser.add_argument(
        "--both", "-b", action="store_true",
        help="Trace both Forward (SRC -> DST) and Reverse (DST -> SRC) paths and check route symmetry",
    )
    parser.add_argument(
        "--trunk", action="store_true",
        help="Expand all Neutron Trunk subports inside their parent port block during inspect",
    )
    parser.add_argument(
        "--sg-rules", action="store_true",
        help="Display detailed Security Group rules during inspect",
    )
    parser.add_argument("--json", action="store_true", help="Output raw JSON")
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.input and not (args.src and args.dst):
        parser.print_help()
        sys.exit(1)

    try:
        client = OSClient()
        resolver = TargetResolver(client)

        if args.input:
            resolved = resolver.resolve(args.input, allow_external_ip=False)
            inspector = TopologyInspector(client)
            data = inspector.inspect(resolved, include_trunk=args.trunk)
            if args.json:
                print(json.dumps(data, indent=2, default=str))
            else:
                print_inspect(data, show_sg_rules=args.sg_rules)

        elif args.src and args.dst:
            src_res = resolver.resolve(args.src, allow_external_ip=False)
            dst_res = resolver.resolve(args.dst, allow_external_ip=True)
            tracer = PathTracer(client)
            fwd = tracer.trace(src_res, dst_res)

            if not args.both:
                if args.json:
                    print(json.dumps(fwd, indent=2, default=str))
                else:
                    print_trace(fwd, args.src, args.dst)
                return

            rev = None
            sym = None
            if dst_res.get("type") != "external_ip":
                rev = tracer.trace(dst_res, src_res)
                sym = evaluate_symmetry(fwd, rev)

            if args.json:
                print(json.dumps({
                    "forward": fwd,
                    "reverse": rev,
                    "symmetry": sym,
                }, indent=2, default=str))
            else:
                print_trace(fwd, args.src, args.dst)
                if rev is None:
                    print(
                        f"  {C.YELLOW}[!] Reverse trace skipped: destination '{args.dst}' is external to OpenStack.{C.RESET}\n"
                    )
                else:
                    print_trace(rev, args.dst, args.src)
                    fwd_chain = " -> ".join(sym["forward_l3"]) or "(Direct L2)"
                    rev_chain = " -> ".join(sym["reverse_l3"]) or "(Direct L2)"
                    if sym["asymmetric"]:
                        print(f"{C.BOLD}{C.RED}{'='*82}")
                        print("  [!] ASYMMETRIC ROUTING DETECTED")
                        for r in sym["reasons"]:
                            print(f"      - {r}")
                        print(f"      Forward L3 : {fwd_chain}")
                        print(f"      Reverse L3 : {rev_chain}")
                        print(f"{'='*82}{C.RESET}\n")
                    elif sym["inferred"]:
                        print(f"{C.BOLD}{C.GREEN}{'='*82}")
                        print("  [OK] SYMMETRIC PATH CONFIRMED (WITH INFERRED HOP)")
                        print(f"      Forward L3 : {fwd_chain}")
                        print(f"      Reverse L3 : {rev_chain}")
                        print(f"  {C.YELLOW}Note: At least one hop was inferred (no-GW subnet or VM appliance) — verify OS routes.{C.RESET}")
                        print(f"{C.BOLD}{C.GREEN}{'='*82}{C.RESET}\n")
                    else:
                        print(f"{C.BOLD}{C.GREEN}{'='*82}")
                        print("  [OK] SYMMETRIC CONTROL-PLANE PATH CONFIRMED")
                        print(f"      Forward L3 : {fwd_chain}")
                        print(f"      Reverse L3 : {rev_chain}")
                        print(f"{'='*82}{C.RESET}\n")

    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
