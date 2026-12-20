#!/usr/bin/env python3
"""
Reproducible TLS 1.3 handshake wire-size and cert-manager Secret footprint benchmark.
Requires OpenSSL 3.5+ (tested on OpenSSL 4.1+) and Python 3.9+ standard library only.

Measures for each certificate chain (Root -> Intermediate -> Leaf with realistic SANs/extensions):
  1. Kubernetes Secret `tls.crt` PEM bytes (leaf + intermediate) and DER chain bytes
  2. `tls.key` PEM bytes (including OpenSSL default vs cert-manager v1.22 `seed-only` PKCS#8 for ML-DSA)
  3. Exact live TLS 1.3 wire bytes (client->server and server->client) captured via a local TCP proxy
     between `openssl s_server` and `openssl s_client`
  4. Whether the server flight fits within TCP `initcwnd` (10 * 1,460 = 14,600 bytes)
  5. Median handshake completion time across runs (4 runs, median of last 3)
"""

from __future__ import annotations

import json
import os
import select
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def run_cmd(cmd: list[str], cwd: Path, input_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )


def gen_key(openssl: str, workdir: Path, alg: str, param: str | None, out_path: Path, seed_only: bool = False) -> None:
    cmd = [openssl, "genpkey", "-algorithm", alg]
    if param:
        cmd.extend(["-pkeyopt", param])
    if seed_only and alg.startswith("ML-DSA"):
        cmd.extend(["-provparam", "ml-dsa.output_formats=seed-only"])
    cmd.extend(["-out", str(out_path)])
    run_cmd(cmd, workdir)


def build_chain(openssl: str, workdir: Path, spec: dict) -> dict:
    cid = spec["id"]
    cdir = workdir / cid
    cdir.mkdir(parents=True, exist_ok=True)

    ext_cfg = cdir / "openssl.cnf"
    ext_cfg.write_text(
        """
[req]
distinguished_name = dn
prompt = no

[dn]
CN = api.example.com

[v3_root]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[v3_inter]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[v3_leaf]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
authorityKeyIdentifier = keyid:always
subjectAltName = DNS:api.example.com,DNS:gateway.example.com
crlDistributionPoints = URI:http://crl.example.com/inter.crl
""".strip()
        + "\n",
        encoding="utf-8",
    )

    root_key = cdir / "root.key"
    inter_key = cdir / "inter.key"
    leaf_key_default = cdir / "leaf-default.key"
    leaf_key_seed = cdir / "leaf.key"

    is_mldsa = spec["leaf_alg"].startswith("ML-DSA")
    gen_key(openssl, cdir, spec["ca_alg"], spec["ca_param"], root_key, seed_only=is_mldsa)
    gen_key(openssl, cdir, spec["ca_alg"], spec["ca_param"], inter_key, seed_only=is_mldsa)
    gen_key(openssl, cdir, spec["leaf_alg"], spec["leaf_param"], leaf_key_default, seed_only=False)
    if is_mldsa:
        gen_key(openssl, cdir, spec["leaf_alg"], spec["leaf_param"], leaf_key_seed, seed_only=True)
    else:
        shutil.copyfile(leaf_key_default, leaf_key_seed)

    root_pem = cdir / "root.pem"
    run_cmd(
        [
            openssl, "req", "-x509", "-new",
            "-key", str(root_key),
            "-subj", "/O=Benchmark Root CA/CN=Benchmark Root CA",
            "-days", "3650",
            "-config", str(ext_cfg),
            "-extensions", "v3_root",
            "-out", str(root_pem),
        ],
        cdir,
    )

    inter_csr = cdir / "inter.csr"
    inter_pem = cdir / "inter.pem"
    run_cmd(
        [
            openssl, "req", "-new",
            "-key", str(inter_key),
            "-subj", "/O=Benchmark Intermediate CA/CN=Benchmark Intermediate CA",
            "-config", str(ext_cfg),
            "-out", str(inter_csr),
        ],
        cdir,
    )
    run_cmd(
        [
            openssl, "x509", "-req",
            "-in", str(inter_csr),
            "-CA", str(root_pem),
            "-CAkey", str(root_key),
            "-CAcreateserial",
            "-days", "1095",
            "-extfile", str(ext_cfg),
            "-extensions", "v3_inter",
            "-out", str(inter_pem),
        ],
        cdir,
    )

    leaf_csr = cdir / "leaf.csr"
    leaf_pem = cdir / "leaf.pem"
    run_cmd(
        [
            openssl, "req", "-new",
            "-key", str(leaf_key_seed),
            "-subj", "/CN=api.example.com",
            "-config", str(ext_cfg),
            "-out", str(leaf_csr),
        ],
        cdir,
    )
    run_cmd(
        [
            openssl, "x509", "-req",
            "-in", str(leaf_csr),
            "-CA", str(inter_pem),
            "-CAkey", str(inter_key),
            "-CAcreateserial",
            "-days", "45",
            "-extfile", str(ext_cfg),
            "-extensions", "v3_leaf",
            "-out", str(leaf_pem),
        ],
        cdir,
    )

    tls_crt = cdir / "tls.crt"
    tls_crt.write_bytes(leaf_pem.read_bytes() + inter_pem.read_bytes())

    leaf_der = run_cmd([openssl, "x509", "-in", str(leaf_pem), "-outform", "DER"], cdir).stdout
    inter_der = run_cmd([openssl, "x509", "-in", str(inter_pem), "-outform", "DER"], cdir).stdout

    return {
        "dir": cdir,
        "root_pem": root_pem,
        "inter_pem": inter_pem,
        "leaf_pem": leaf_pem,
        "tls_crt": tls_crt,
        "leaf_key": leaf_key_seed,
        "leaf_der_bytes": len(leaf_der),
        "inter_der_bytes": len(inter_der),
        "chain_der_bytes": len(leaf_der) + len(inter_der),
        "tls_crt_pem_bytes": tls_crt.stat().st_size,
        "tls_key_seed_pem_bytes": leaf_key_seed.stat().st_size,
        "tls_key_default_pem_bytes": leaf_key_default.stat().st_size,
    }


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def measure_handshake(openssl: str, chain: dict, group: str, runs: int, warmup: int) -> dict:
    srv_port = free_port()
    srv_cmd = [
        openssl, "s_server",
        "-accept", f"127.0.0.1:{srv_port}",
        "-cert", str(chain["leaf_pem"]),
        "-cert_chain", str(chain["inter_pem"]),
        "-key", str(chain["leaf_key"]),
        "-tls1_3",
        "-groups", group,
        "-no_ticket",
        "-www",
    ]
    srv = subprocess.Popen(srv_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        # Wait for server socket readiness
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", srv_port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.03)

        c2s_counts: list[int] = []
        s2c_counts: list[int] = []
        latencies_ms: list[float] = []
        negotiated_info = ""

        for idx in range(runs):
            proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            proxy_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            proxy_sock.bind(("127.0.0.1", 0))
            proxy_sock.listen(1)
            proxy_port = proxy_sock.getsockname()[1]

            counters = {"c2s": 0, "s2c": 0}

            def proxy_once() -> None:
                try:
                    client_conn, _ = proxy_sock.accept()
                except OSError:
                    return
                up_conn = socket.create_connection(("127.0.0.1", srv_port), timeout=2.0)
                sockets = [client_conn, up_conn]
                try:
                    while sockets:
                        rlist, _, _ = select.select(sockets, [], [], 2.0)
                        if not rlist:
                            break
                        for s in rlist:
                            data = s.recv(65536)
                            if not data:
                                sockets.clear()
                                break
                            if s is client_conn:
                                counters["c2s"] += len(data)
                                up_conn.sendall(data)
                            else:
                                counters["s2c"] += len(data)
                                client_conn.sendall(data)
                finally:
                    client_conn.close()
                    up_conn.close()
                    proxy_sock.close()

            t = threading.Thread(target=proxy_once, daemon=True)
            t.start()

            t0 = time.perf_counter()
            cli = subprocess.run(
                [
                    openssl, "s_client",
                    "-connect", f"127.0.0.1:{proxy_port}",
                    "-servername", "api.example.com",
                    "-CAfile", str(chain["root_pem"]),
                    "-tls1_3",
                    "-groups", group,
                    "-verify_return_error",
                    "-brief",
                ],
                input=b"",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True,
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            t.join(timeout=2.0)

            combined = (cli.stdout + cli.stderr).decode("utf-8", errors="replace")
            if "Verification: OK" not in combined:
                raise RuntimeError(f"TLS verification failed:\n{combined}")
            if not negotiated_info:
                negotiated_info = " | ".join(
                    line.strip()
                    for line in combined.splitlines()
                    if any(k in line for k in ("Protocol version:", "Ciphersuite:", "Peer signature type:", "Server Temp Key:"))
                )

            if idx >= warmup:
                c2s_counts.append(counters["c2s"])
                s2c_counts.append(counters["s2c"])
                latencies_ms.append(dt_ms)

        return {
            "client_to_server_bytes": int(statistics.median(c2s_counts)),
            "server_to_client_bytes": int(statistics.median(s2c_counts)),
            "total_handshake_wire_bytes": int(statistics.median(c2s_counts) + statistics.median(s2c_counts)),
            "median_cli_ms": round(statistics.median(latencies_ms), 2),
            "negotiated": negotiated_info,
        }
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            srv.kill()


def main() -> None:
    repo_dir = Path(__file__).resolve().parent
    cfg = json.loads((repo_dir / "config.json").read_text(encoding="utf-8"))
    openssl = shutil.which("openssl") or "/opt/homebrew/bin/openssl"

    ver = subprocess.check_output([openssl, "version"], text=True).strip()
    initcwnd = int(cfg["tcp_initcwnd_bytes"])
    mss = int(cfg["tcp_mss_bytes"])

    tmp_base = os.environ.get("TMPDIR") or tempfile.gettempdir()
    with tempfile.TemporaryDirectory(dir=tmp_base, prefix="cm-pqc-bench-") as tmp:
        workdir = Path(tmp)
        results = []
        for spec in cfg["chains"]:
            chain = build_chain(openssl, workdir, spec)
            hs = measure_handshake(openssl, chain, spec["group"], cfg["runs"], cfg["warmup_runs"])
            s2c = hs["server_to_client_bytes"]
            segments = (s2c + mss - 1) // mss
            results.append(
                {
                    "id": spec["id"],
                    "label": spec["label"],
                    "kex_group": spec["group"],
                    "leaf_der_bytes": chain["leaf_der_bytes"],
                    "inter_der_bytes": chain["inter_der_bytes"],
                    "chain_der_bytes": chain["chain_der_bytes"],
                    "secret_tls_crt_pem_bytes": chain["tls_crt_pem_bytes"],
                    "secret_tls_key_seed_pem_bytes": chain["tls_key_seed_pem_bytes"],
                    "openssl_default_key_pem_bytes": chain["tls_key_default_pem_bytes"],
                    "client_to_server_wire_bytes": hs["client_to_server_bytes"],
                    "server_to_client_wire_bytes": s2c,
                    "server_tcp_segments": segments,
                    "fits_tcp_initcwnd_14600": s2c <= initcwnd,
                    "median_handshake_ms": hs["median_cli_ms"],
                    "negotiated": hs["negotiated"],
                }
            )

    summary = {"openssl_version": ver, "tcp_initcwnd_bytes": initcwnd, "results": results}
    if "--json" in sys.argv:
        print(json.dumps(summary, indent=2))
        return

    print(f"OpenSSL: {ver}")
    print(f"TCP initcwnd budget: {initcwnd} B ({cfg['tcp_initcwnd_segments']} x {mss} B MSS)\n")
    hdr = f"{'Chain / KEX':<48} {'DER Chain':>9} {'tls.crt':>8} {'tls.key':>8} {'C->S':>6} {'S->C':>7} {'Segs':>4} {'<=initcwnd':>10}"
    print(hdr)
    print("-" * len(hdr))
    for r in results:
        fit = "YES" if r["fits_tcp_initcwnd_14600"] else "NO (+1 RTT)"
        print(
            f"{r['label']:<48} "
            f"{r['chain_der_bytes']:>8}B "
            f"{r['secret_tls_crt_pem_bytes']:>7}B "
            f"{r['secret_tls_key_seed_pem_bytes']:>7}B "
            f"{r['client_to_server_wire_bytes']:>5}B "
            f"{r['server_to_client_wire_bytes']:>6}B "
            f"{r['server_tcp_segments']:>4} "
            f"{fit:>10}"
        )


if __name__ == "__main__":
    main()
