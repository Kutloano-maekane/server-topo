"""CLI entrypoint for server-topo (srvtopo)."""
import argparse, json, os, pathlib, shutil, subprocess, sys
from .collectors import (
    collect_env_schemas, collect_host, collect_nginx, collect_ports,
    collect_repos, collect_systemd, collect_tailscale, redact_obj, redact_text, run_cmd,
)

DEFAULT_OUT = pathlib.Path.home() / ".local/share/server-topo"

def render_md(m: dict) -> str:
    h = m["host"]
    L = [
        f"# Server Topology — `{h['hostname']}`",
        f"- **Generated (UTC):** `{h['generated_utc']}` | **IPs:** `{', '.join(h['ips'])}` | **Uptime:** `{h['uptime']}`",
        "", "## 1. System Load & Resources", "```", h["memory"], "", h["top_processes"], "```",
        "", "## 2. Live Ports -> Systemd", "| Proto | Bind | Process | Systemd Unit |", "| :--- | :--- | :--- | :--- |",
    ]
    for p in m["ports"]:
        L.append(f"| `{p['proto']}` | `{p['local']}` | `{p['process']}` | `{', '.join(p['systemd_units']) or '-'}` |")
    L += ["", "## 3. Active Services"]
    for s in m["systemd"]["services"]:
        L.append(f"- **`{s['unit']}`** — {s['description']} (`wd={s['working_directory'] or '-'}`, `env={s['environment_file'] or '-'}`)")
    if m["nginx"].get("present"):
        L += ["", "## 4. Nginx Routing & Upstreams"]
        for k, v in m["nginx"]["upstreams"].items(): L.append(f"- **upstream `{k}`**: `{'; '.join(v)}`")
        for vh in m["nginx"]["vhosts"]:
            L.append(f"\n### vhost `{vh['server_name']}` (root: `{vh['root'] or '-'}`)")
            for r in vh["routes"]: L.append(f"- `{r['location']}` -> `{r['target']}`")
    if m["repos"]:
        L += ["", "## 5. Git Repositories"]
        for r in m["repos"]: L.append(f"- **`{r['path']}`** (`{r['branch']}`, dirty={r['dirty_files']}) — `{r['head']}` | top: `{', '.join(r['top_level'])}`")
    if m["env_schemas"]:
        L += ["", "## 6. Env Schemas (Keys Only)"]
        for ef, ks in m["env_schemas"].items(): L.append(f"- **`{ef}`**: `{', '.join(ks)}`")
    ts = m["tailscale"]
    if ts.get("available"):
        L += ["", "## 7. Tailscale Mesh"]
        L.append(f"- **Self:** `{ts['self']['hostname']}` ({', '.join(ts['self']['ips'])})")
        for p in ts["peers"]: L.append(f"- **Peer `{p['hostname']}`** ({', '.join(p['ips'])}) online=`{p['online']}` ({p['os']})")
        if "peer_probe" in ts:
            L += [f"- **Peer Probe (`{ts['peer_probe']['target']}`):** ok=`{ts['peer_probe']['ok']}`", "```", ts["peer_probe"]["output"], "```"]
    return "\n".join(L) + "\n"

def main() -> None:
    ap = argparse.ArgumentParser(prog="srvtopo", description="Sanitized Linux server topology snapshotter")
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT))
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="Run forensics scan, gitleaks gate, and optional repo sync")
    sc.add_argument("--scan-roots", nargs="*", default=[str(pathlib.Path.home())])
    sc.add_argument("--service-filter", default="")
    sc.add_argument("--probe-peer")
    sc.add_argument("--sync-repos", nargs="*", default=[])
    sc.add_argument("--push", action="store_true")

    sub.add_parser("open", help="Open latest SERVER_TOPOLOGY.md in less (q or Ctrl+C to exit)")
    sub.add_parser("cat", help="Print latest SERVER_TOPOLOGY.md to stdout")
    sub.add_parser("path", help="Print path to SERVER_TOPOLOGY.md")
    sub.add_parser("dir", help="Print output directory")
    sub.add_parser("top", help="Launch htop (falls back to top)")

    args = ap.parse_args()
    out = pathlib.Path(args.out_dir).expanduser()
    md_p, js_p = out / "SERVER_TOPOLOGY.md", out / "SERVER_TOPOLOGY.json"

    if args.cmd == "dir": print(out); return
    if args.cmd == "path": print(md_p); return
    if args.cmd == "top":
        tool = shutil.which("htop") or shutil.which("top")
        if tool: os.execvp(tool, [tool])
        sys.exit("Neither htop nor top found.")
    if args.cmd in ("open", "cat"):
        if not md_p.exists(): sys.exit(f"Not found: {md_p}. Run 'srvtopo scan' first.")
        if args.cmd == "cat": print(md_p.read_text(), end=""); return
        subprocess.run(["less", "-RK", str(md_p)]); return

    sd = collect_systemd(args.service_filter)
    model = redact_obj({
        "host": collect_host(), "ports": collect_ports(), "systemd": sd,
        "nginx": collect_nginx(), "repos": collect_repos(args.scan_roots),
        "env_schemas": collect_env_schemas(sd.get("env_files", [])),
        "tailscale": collect_tailscale(args.probe_peer),
    })
    md = redact_text(render_md(model))
    out.mkdir(parents=True, exist_ok=True)
    md_p.write_text(md); js_p.write_text(json.dumps(model, indent=2) + "\n")

    if shutil.which("gitleaks"):
        rc, o, e = run_cmd(["gitleaks", "detect", "--no-git", "--source", str(out), "--redact"])
        if rc != 0: sys.exit("[FAIL-CLOSED] gitleaks detected a potential secret!\n" + (o or e))
        print("[OK] gitleaks gate passed (0 leaks).")
    print(f"[DONE] Wrote {md_p} ({len(md)} bytes)")

    for rp in args.sync_repos:
        repo = pathlib.Path(rp).expanduser()
        if not (repo / ".git").exists(): continue
        dest = repo / "docs" / "topology"; dest.mkdir(parents=True, exist_ok=True)
        if dest.resolve() != out.resolve():
            shutil.copy2(md_p, dest / "SERVER_TOPOLOGY.md"); shutil.copy2(js_p, dest / "SERVER_TOPOLOGY.json")
        if args.push:
            run_cmd(["git", "-C", str(repo), "add", "docs/topology/SERVER_TOPOLOGY.md", "docs/topology/SERVER_TOPOLOGY.json"])
            if run_cmd(["git", "-C", str(repo), "diff", "--cached", "--quiet"])[0] != 0:
                run_cmd(["git", "-C", str(repo), "commit", "-m", "chore(ops): refresh sanitized SERVER_TOPOLOGY snapshot"])
                prc, po, pe = run_cmd(["git", "-C", str(repo), "push"])
                print(f"[PUSH {repo.name}] rc={prc} {po or pe}")
