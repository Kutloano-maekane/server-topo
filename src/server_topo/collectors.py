"""Generic Linux server forensics & topology collectors."""
import datetime, json, pathlib, re, shutil, socket, subprocess
from typing import Any

IGNORE_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", ".next", ".cache", "backups"}
SECRET_PATTERNS = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1<REDACTED_BEARER>"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "<REDACTED_JWT>"),
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{20,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"), "<REDACTED_GOOGLE_KEY>"),
    (re.compile(r"(?i)(password|passwd|secret|token|api_key|private_key)\s*[:=]\s*['\"]?[^\s'\",;}{]+"), r"\1=<REDACTED>"),
    (re.compile(r"\b[0-9a-fA-F]{40,}\b"), "<REDACTED_HEX>"),
]

def run_cmd(cmd: list[str], timeout: int = 12) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except Exception as e:
        return 1, "", str(e)

def redact_text(text: str) -> str:
    for pat, repl in SECRET_PATTERNS:
        text = pat.sub(repl, text)
    return text

def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str): return redact_text(obj)
    if isinstance(obj, list): return [redact_obj(x) for x in obj]
    if isinstance(obj, dict): return {k: redact_obj(v) for k, v in obj.items()}
    return obj

def collect_host() -> dict[str, Any]:
    _, ips, _ = run_cmd(["hostname", "-I"])
    _, kern, _ = run_cmd(["uname", "-srm"])
    _, up, _ = run_cmd(["uptime", "-p"])
    _, mem, _ = run_cmd(["free", "-h"])
    _, top_ps, _ = run_cmd(["ps", "-eo", "pid,comm,%cpu,%mem", "--sort=-%cpu"])
    return {
        "hostname": socket.gethostname(), "ips": ips.split() if ips else [],
        "kernel": kern, "uptime": up, "memory": mem,
        "top_processes": "\n".join(top_ps.splitlines()[:11]),
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }

def pid_to_unit(pid: str) -> str:
    cg = pathlib.Path(f"/proc/{pid}/cgroup")
    if cg.exists():
        for ln in cg.read_text(errors="ignore").splitlines():
            m = re.search(r"/([^/]+\.service)", ln)
            if m: return m.group(1)
    return "non-systemd"

def collect_ports() -> list[dict[str, Any]]:
    _, out, _ = run_cmd(["ss", "-tulpnH"])
    rows = []
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) < 5: continue
        blob = " ".join(parts[6:]) if len(parts) > 6 else ""
        pids = sorted(set(re.findall(r"pid=(\d+)", blob)))
        names = sorted(set(re.findall(r'\("([^"]+)"', blob)))
        rows.append({
            "proto": parts[0], "local": parts[4], "process": ",".join(names) or "-",
            "systemd_units": sorted(set(pid_to_unit(p) for p in pids)) if pids else [],
        })
    return sorted(rows, key=lambda r: r["local"])

def collect_systemd(service_filter: str) -> dict[str, Any]:
    _, out, _ = run_cmd(["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"])
    services, env_files = [], set()
    rx = re.compile(service_filter, re.I) if service_filter else None
    for ln in out.splitlines():
        parts = ln.split(None, 4)
        if not parts: continue
        unit, desc = parts[0], (parts[4] if len(parts) > 4 else "")
        if rx and not rx.search(unit): continue
        _, cat, _ = run_cmd(["systemctl", "cat", unit])
        wd = ex = ef = ""
        for cl in cat.splitlines():
            s = cl.strip()
            if s.startswith("WorkingDirectory="): wd = s.split("=", 1)[1]
            elif s.startswith("ExecStart=") and not ex: ex = s.split("=", 1)[1]
            elif s.startswith("EnvironmentFile="):
                ef = s.split("=", 1)[1].lstrip("-")
                env_files.add(pathlib.Path(ef))
        services.append({"unit": unit, "description": desc, "working_directory": wd, "exec_start": ex, "environment_file": ef})
    return {"services": services, "env_files": sorted(str(p) for p in env_files)}

def collect_nginx() -> dict[str, Any]:
    if not shutil.which("nginx"): return {"present": False}
    rc, text, _ = run_cmd(["nginx", "-T"], timeout=15)
    if rc != 0 or not text: return {"present": False}
    upstreams = {}
    for m in re.finditer(r"upstream\s+([A-Za-z0-9_\-]+)\s*\{([^}]*)\}", text, re.S):
        upstreams[m.group(1)] = [re.sub(r"\s+", " ", l.strip()).rstrip(";") for l in m.group(2).splitlines() if l.strip().startswith("server ")]
    vhosts, idx = [], 0
    while (pos := text.find("server {", idx)) != -1:
        brace = text.find("{", pos)
        depth, end = 0, brace
        for i in range(brace, len(text)):
            depth += (text[i] == "{") - (text[i] == "}")
            if depth == 0: end = i; break
        blk, idx = text[pos:end + 1], end + 1
        snames = re.findall(r"server_name\s+([^;]+);", blk)
        roots = re.findall(r"root\s+([^;]+);", blk)
        routes = []
        for lm in re.finditer(r"location\s+([^{]+)\{([^}]*)\}", blk, re.S):
            pp = re.search(r"proxy_pass\s+([^;]+);", lm.group(2))
            ret = re.search(r"return\s+([^;]+);", lm.group(2))
            if pp or ret:
                routes.append({"location": lm.group(1).strip(), "target": pp.group(1).strip() if pp else f"return {ret.group(1).strip()}"})
        vhosts.append({"server_name": " ".join(s.strip() for s in snames) or "_", "root": roots[0].strip() if roots else "", "routes": routes})
    return {"present": True, "upstreams": upstreams, "vhosts": vhosts}

def collect_repos(scan_roots: list[str]) -> list[dict[str, Any]]:
    repos, seen = [], set()
    for root in scan_roots:
        base = pathlib.Path(root).expanduser()
        if not base.exists(): continue
        for child in sorted(base.iterdir()):
            if not child.is_dir() or child.name.startswith("."): continue
            if not (child / ".git").exists() or child in seen: continue
            seen.add(child)
            _, br, _ = run_cmd(["git", "-C", str(child), "rev-parse", "--abbrev-ref", "HEAD"])
            _, hd, _ = run_cmd(["git", "-C", str(child), "log", "-1", "--oneline"])
            _, st, _ = run_cmd(["git", "-C", str(child), "status", "--porcelain"])
            top = sorted([(p.name + ("/" if p.is_dir() else "")) for p in child.iterdir() if p.name not in IGNORE_DIRS])[:25]
            repos.append({"path": str(child), "branch": br, "head": hd, "dirty_files": len([l for l in st.splitlines() if l.strip()]), "top_level": top})
    return repos

def collect_env_schemas(env_files: list[str]) -> dict[str, list[str]]:
    out = {}
    for ef in sorted(set(env_files)):
        p = pathlib.Path(ef)
        if not p.exists(): continue
        keys = [l.split("=", 1)[0].strip() for l in p.read_text(errors="ignore").splitlines() if l.strip() and not l.strip().startswith("#") and "=" in l]
        out[str(p)] = sorted({k for k in keys if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k)})
    return out

def collect_tailscale(probe_peer: str | None) -> dict[str, Any]:
    rc, out, _ = run_cmd(["tailscale", "status", "--json"])
    if rc != 0 or not out: return {"available": False}
    ts = json.loads(out); s = ts.get("Self", {})
    peers = [{"hostname": p.get("HostName"), "ips": p.get("TailscaleIPs", []), "online": p.get("Online"), "os": p.get("OS")} for p in (ts.get("Peer") or {}).values()]
    res: dict[str, Any] = {"available": True, "self": {"hostname": s.get("HostName"), "ips": s.get("TailscaleIPs", [])}, "peers": peers}
    if probe_peer:
        prc, pout, perr = run_cmd(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", probe_peer, "hostname && ss -tulpnH | awk '{print $1,$5,$7}' | head -n 25"], timeout=10)
        res["peer_probe"] = {"target": probe_peer, "ok": prc == 0, "output": pout if prc == 0 else perr}
    return res
