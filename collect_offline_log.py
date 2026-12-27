#!/usr/bin/env python
# OFFLINE_COLLECTOR_VERSION: v2026-03-02-gzip-1
from __future__ import print_function
import subprocess
import re
import os
import sys
import json
import time
import math
import argparse
import gzip
from concurrent.futures import ThreadPoolExecutor, as_completed

# Default guardrail: abort when vdisk_config_printer yields more than this many
# unique vdisk_ids. Override with --max-vdisks / MAX_VDISKS (0 = unlimited).
DEFAULT_MAX_VDISKS = 200000


def log(msg):
    print(msg)
    sys.stdout.flush()


def parse_cli_args():
    parser = argparse.ArgumentParser(
        description="Collect offline VDisk Sniffer logs from a CVM."
    )
    parser.add_argument(
        "--max-vdisks",
        "--max",
        dest="max_vdisks",
        type=int,
        default=None,
        help="Abort if vdisk_config_printer returns more than N unique vdisks "
             "(default: env MAX_VDISKS or %d; 0 = unlimited)." % DEFAULT_MAX_VDISKS,
    )
    return parser.parse_args()


def resolve_max_vdisks(cli_value):
    if cli_value is not None:
        return max(0, int(cli_value))
    return max(0, get_int_env("MAX_VDISKS", DEFAULT_MAX_VDISKS))


def enforce_vdisk_count_guardrail(total_vdisks, max_vdisks):
    """Stop collection when discovered vdisk count exceeds the configured max."""
    if max_vdisks <= 0:
        return
    if total_vdisks <= max_vdisks:
        return
    log("===VDISK_COUNT_GUARDRAIL_ABORT===")
    log(
        "[ABORT] vdisk_config_printer returned %d unique vdisks, which exceeds "
        "the guardrail limit of %d."
        % (total_vdisks, max_vdisks)
    )
    log("Consult STL before Re-run with a higher limit to proceed, e.g.:")
    log("  python collect_offline_log.py --max-vdisks %d" % (total_vdisks,))
    log("  # or: MAX_VDISKS=%d python collect_offline_log.py" % (total_vdisks,))
    log("  # or: python collect_offline_log.py --max-vdisks 0   # unlimited")
    sys.exit(2)


def run_cmd(cmd, timeout_sec=60):
    try:
        env_setup = (
            "export PATH=/usr/local/nutanix/bin:/home/nutanix/cluster/bin:/home/nutanix/bin:$PATH; "
            "source /etc/profile >/dev/null 2>&1; "
            "source ~/.bashrc >/dev/null 2>&1; "
        )
        full_cmd = env_setup + cmd
        p = subprocess.Popen(
            full_cmd,
            shell=True,
            executable="/bin/bash",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        out, err = p.communicate(timeout=timeout_sec)
        res = ""
        if out:
            res += out.decode("utf-8", "ignore")
        if err:
            err_str = err.decode("utf-8", "ignore")
            if "Using curator master" not in err_str:
                res += "\n[STDERR]\n" + err_str
        return res
    except subprocess.TimeoutExpired:
        p.kill()
        return "[TIMEOUT] Command expired after %ss: %s" % (timeout_sec, cmd)
    except Exception as e:
        return "[ERROR] " + str(e)


def run_binary(binary_cmd, timeout_sec=90):
    parts = binary_cmd.split(" ", 1)
    bin_name = parts[0]
    args = " " + parts[1] if len(parts) > 1 else ""
    possible_paths = [
        "/home/nutanix/cluster/bin/" + bin_name,
        "/usr/local/nutanix/bin/" + bin_name,
        "/home/nutanix/bin/" + bin_name,
        bin_name,
    ]
    for path in possible_paths:
        full_cmd = path + args
        res = run_cmd(full_cmd, timeout_sec=timeout_sec)
        clean_res = res.strip()
        if (
            clean_res
            and "command not found" not in clean_res
            and "No such file" not in clean_res
            and not clean_res.startswith("[STDERR]")
        ):
            return res
    return ""


def get_bool_env(name, default=False):
    v = os.environ.get(name, "")
    if not v:
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "y", "on")


def get_int_env(name, default):
    try:
        return int(os.environ.get(name, str(default)))
    except Exception:
        return default


def shell_quote(val):
    return "'" + str(val).replace("'", "'\"'\"'") + "'"


def parse_pd_list_output(raw_out):
    names = []
    for line in (raw_out or "").splitlines():
        line = line.strip()
        if not line or "protection_domain_type" in line or line.startswith("[STDERR]"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            pd = parts[1].strip('"')
            if pd and pd not in names:
                names.append(pd)
    return names


def collect_protection_domain_names(timeout_sec=90):
    cmds = [
        "cerebro_cli list_protection_domains 2>/dev/null",
        "cerebro_cli list_protection_domains list_entity_centric_protection_domains=true 2>/dev/null",
    ]
    names = []
    for cmd in cmds:
        out = run_cmd(cmd, timeout_sec=timeout_sec)
        for pd in parse_pd_list_output(out):
            if pd not in names:
                names.append(pd)
    return names


def run_single_pd_query(idx, pd_name, timeout_sec=120):
    cmd = (
        'cerebro_cli query_protection_domain %s list_snapshot_handles="true;regular" 2>/dev/null '
        '| grep -E "entity_vdisk_id_vec|^protection_domain_type"'
        % shell_quote(pd_name)
    )
    out = run_cmd(cmd, timeout_sec=timeout_sec)
    out_l = out.lower()
    had_retry = False
    if ("[timeout]" in out_l) or ("[error]" in out_l):
        had_retry = True
        out = run_cmd(cmd, timeout_sec=timeout_sec)
    block = "===PD: %s===\n%s" % (pd_name, out.strip())
    return idx, pd_name, had_retry, block


def query_protection_domains_parallel(pd_names, max_workers=8, timeout_sec=120):
    if not pd_names:
        log("  [Cerebro PD] No protection domains to query.")
        return ""

    total = len(pd_names)
    log(
        "  [Cerebro PD] Starting: %d protection domains (workers: %d)"
        % (total, max_workers)
    )

    results = []
    completed = 0
    start_time = time.time()

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        future_map = {
            ex.submit(run_single_pd_query, i, pd, timeout_sec): (i, pd)
            for i, pd in enumerate(pd_names)
        }
        for future in as_completed(future_map):
            i, pd = future_map[future]
            try:
                idx, pd_name, had_retry, block = future.result()
                results.append((idx, block))
                completed += 1
                pct = (completed / float(total)) * 100
                elapsed = time.time() - start_time
                suffix = " [WARNING: Retry encountered]" if had_retry else ""
                log(
                    "  [Cerebro PD] Progress: %d/%d PDs (%.1f%%) | Elapsed: %.1fs%s"
                    % (completed, total, pct, elapsed, suffix)
                )
            except Exception as e:
                results.append((i, "===PD: %s===\n[ERROR] %s" % (pd, str(e))))
                completed += 1
                log("  [Cerebro PD] PD '%s' crashed: %s" % (pd, str(e)))

    results.sort(key=lambda x: x[0])
    return "\n".join(r[1] for r in results if r[1])


def run_batch_with_retry(batch_idx, ids_chunk, cmd_prefix, timeout_sec=240, retry_chunk_size=40):
    if not ids_chunk:
        return batch_idx, len(ids_chunk), False, ""
    cmd = cmd_prefix + ",".join(ids_chunk)
    out = run_cmd(cmd, timeout_sec=timeout_sec)
    out_l = out.lower()
    has_failure = ("[timeout]" in out_l) or ("[error]" in out_l)
    if (not has_failure) or len(ids_chunk) <= retry_chunk_size:
        return batch_idx, len(ids_chunk), has_failure, out

    sub_rows = []
    had_sub_failure = False
    for i in range(0, len(ids_chunk), retry_chunk_size):
        sub = ids_chunk[i:i + retry_chunk_size]
        sub_cmd = cmd_prefix + ",".join(sub)
        sub_out = run_cmd(sub_cmd, timeout_sec=timeout_sec)
        if ("[timeout]" in sub_out.lower()) or ("[error]" in sub_out.lower()):
            had_sub_failure = True
        sub_rows.append(sub_out)
    return batch_idx, len(ids_chunk), had_sub_failure, "\n".join(sub_rows)


def run_chunked_parallel_with_progress(
    ids,
    chunk_size,
    max_workers,
    cmd_prefix,
    task_label="Batch",
    timeout_sec=240,
    retry_chunk_size=40
):
    if not ids:
        log("  [%s] No items to query." % task_label)
        return ""

    total_items = len(ids)
    batches = [
        (i // chunk_size + 1, ids[i:i + chunk_size])
        for i in range(0, total_items, chunk_size)
    ]
    total_batches = len(batches)

    log("  [%s] Starting: %d total items across %d batches (workers: %d, chunk_size: %d)"
        % (task_label, total_items, total_batches, max_workers, chunk_size))

    results = []
    completed_batches = 0
    completed_items = 0
    start_time = time.time()

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        future_to_batch = {
            ex.submit(
                run_batch_with_retry,
                b_idx,
                chunk,
                cmd_prefix,
                timeout_sec=timeout_sec,
                retry_chunk_size=retry_chunk_size
            ): b_idx
            for b_idx, chunk in batches
        }

        for future in as_completed(future_to_batch):
            b_idx = future_to_batch[future]
            try:
                batch_idx, chunk_len, had_retry, out = future.result()
                results.append((batch_idx, out))
                completed_batches += 1
                completed_items += chunk_len
                pct = (completed_items / float(total_items)) * 100
                elapsed = time.time() - start_time
                status_suffix = " [WARNING: Retry/Error encountered]" if had_retry else ""

                log("  [%s] Progress: %d/%d batches (%.1f%%) | %d/%d IDs | Elapsed: %.1fs%s"
                    % (task_label, completed_batches, total_batches, pct, completed_items, total_items, elapsed, status_suffix))
            except Exception as e:
                log("  [%s] Batch %d crashed with unhandled exception: %s" % (task_label, b_idx, str(e)))

    results.sort(key=lambda x: x[0])
    return "\n".join(r[1] for r in results if r[1])


# Configuration Setup
_cli_args = parse_cli_args()
FAST_MODE = get_bool_env("FAST_MODE", False)
MAX_CONTAINERS = get_int_env("MAX_CONTAINERS", 0)
MAX_VDISKS = resolve_max_vdisks(_cli_args.max_vdisks)
CURATOR_WORKERS = max(1, get_int_env("CURATOR_WORKERS", 4))
CEREBRO_WORKERS = max(1, get_int_env("CEREBRO_WORKERS", 8))
CURATOR_VDISK_CHUNK = max(1, get_int_env("CURATOR_VDISK_CHUNK", 80 if FAST_MODE else 120))
CURATOR_CHAIN_CHUNK = max(1, get_int_env("CURATOR_CHAIN_CHUNK", 80 if FAST_MODE else 120))
CURATOR_RETRY_CHUNK = max(1, get_int_env("CURATOR_RETRY_CHUNK", 30 if FAST_MODE else 40))
collector_timing = {}
log(
    "Guardrail: max vdisks = %s"
    % ("unlimited" if MAX_VDISKS <= 0 else str(MAX_VDISKS))
)

# Step 1: Parallelized Core Metadata Gathering
log("[1/10] Collecting core NCLI + vdisk metadata in parallel...")
t0 = time.time()
core_tasks = {
    "ncli_ctr": lambda: run_cmd("ncli container ls", timeout_sec=90),
    "ncli_vm": lambda: run_cmd("ncli vm ls", timeout_sec=120),
    "ncli_vg": lambda: run_cmd("ncli volume-group ls", timeout_sec=120),
    "ncli_sp": lambda: run_cmd("ncli storagepool ls", timeout_sec=60),
    "vdisk_cfg": lambda: run_binary("vdisk_config_printer -skip_shell_vdisks", timeout_sec=120),
}

collected_core = {}
with ThreadPoolExecutor(max_workers=min(5, len(core_tasks))) as ex:
    future_map = {ex.submit(fn): name for name, fn in core_tasks.items()}
    for fut in as_completed(future_map):
        name = future_map[fut]
        collected_core[name] = fut.result()
        log("  - Collected %s" % name)

ncli_ctr = collected_core.get("ncli_ctr", "")
ncli_vm = collected_core.get("ncli_vm", "")
ncli_vg = collected_core.get("ncli_vg", "")
ncli_sp = collected_core.get("ncli_sp", "")
vdisk_cfg = collected_core.get("vdisk_cfg", "")
collector_timing["core_query_sec"] = round(time.time() - t0, 3)

# Step 2: Container Extraction
log("[2/10] Preparing container metadata for batching...")
container_names = []
for m in re.finditer(r"^\s*Name\s*:\s*([^\n]+)", ncli_ctr, re.MULTILINE):
    nm = m.group(1).strip()
    if nm and nm not in container_names:
        container_names.append(nm)
if MAX_CONTAINERS > 0:
    container_names = container_names[:MAX_CONTAINERS]
log("  - Found %d unique containers" % len(container_names))
collector_timing["nfs_ls_sec"] = 0.0

# Step 3: Parse IDs and Report Totals
log("[3/10] Parsing IDs for curator batching...")
RE_VDISK = re.compile(r"^\s*vdisk_id\s*:\s*(\d+)", re.MULTILINE)
RE_CHAIN = re.compile(r"^\s*chain_id\s*:\s*\"([0-9a-fA-F-]{36})\"", re.MULTILINE)

raw_vdisk_ids = sorted(set(RE_VDISK.findall(vdisk_cfg)), key=lambda x: int(x))
raw_chain_ids = sorted(set(RE_CHAIN.findall(vdisk_cfg)))

total_vdisks = len(raw_vdisk_ids)
total_chains = len(raw_chain_ids)
vdisk_batches = int(math.ceil(float(total_vdisks) / CURATOR_VDISK_CHUNK)) if total_vdisks else 0
chain_batches = int(math.ceil(float(total_chains) / CURATOR_CHAIN_CHUNK)) if total_chains else 0

log("  === Discovery Summary ===")
log("  -> Total vDisks: %d (split into %d batches of up to %d)" % (total_vdisks, vdisk_batches, CURATOR_VDISK_CHUNK))
log("  -> Total Chains: %d (split into %d batches of up to %d)" % (total_chains, chain_batches, CURATOR_CHAIN_CHUNK))
enforce_vdisk_count_guardrail(total_vdisks, MAX_VDISKS)

# Step 4: Curator vDisk Usage with Progress
log("[4/10] Querying curator vdisk usage...")
t0 = time.time()
curator_out = run_chunked_parallel_with_progress(
    raw_vdisk_ids,
    chunk_size=CURATOR_VDISK_CHUNK,
    max_workers=CURATOR_WORKERS,
    cmd_prefix="curator_cli get_vdisk_usage lookup_vdisk_ids=",
    task_label="vDisk Usage",
    timeout_sec=180 if FAST_MODE else 240,
    retry_chunk_size=CURATOR_RETRY_CHUNK
)
collector_timing["curator_vdisk_sec"] = round(time.time() - t0, 3)

# Step 5: Curator Chain Usage with Progress
log("[5/10] Querying curator chain usage...")
t0 = time.time()
curator_chain_out = run_chunked_parallel_with_progress(
    raw_chain_ids,
    chunk_size=CURATOR_CHAIN_CHUNK,
    max_workers=CURATOR_WORKERS,
    cmd_prefix="curator_cli get_vdisk_chain_usage lookup_chain_ids=",
    task_label="Chain Usage",
    timeout_sec=180 if FAST_MODE else 240,
    retry_chunk_size=CURATOR_RETRY_CHUNK
)
collector_timing["curator_chain_sec"] = round(time.time() - t0, 3)

# Step 6: Curator Garbage Report
log("[6/10] Querying curator garbage report...")
t0 = time.time()
curator_garbage_out = run_binary("curator_cli display_garbage_report", timeout_sec=180)
collector_timing["curator_garbage_sec"] = round(time.time() - t0, 3)

# Step 7: Curator Data Reduction Report
log("[7/10] Querying curator data reduction report...")
t0 = time.time()
curator_data_reduction_out = run_binary("curator_cli display_data_reduction_report", timeout_sec=180)
collector_timing["curator_data_reduction_sec"] = round(time.time() - t0, 3)

# Step 8: Cerebro Protection Domain Details (Parallel)
log("[8/10] Querying cerebro protection domains...")
t0 = time.time()
pd_names = collect_protection_domain_names(timeout_sec=90)
log("  - Found %d unique protection domains" % len(pd_names))
cerebro_pd_out = query_protection_domains_parallel(
    pd_names,
    max_workers=CEREBRO_WORKERS,
    timeout_sec=90 if FAST_MODE else 120,
)
collector_timing["cerebro_pd_sec"] = round(time.time() - t0, 3)

collector_timing["container_count"] = len(container_names)
collector_timing["vdisk_count"] = total_vdisks
collector_timing["chain_count"] = total_chains
collector_timing["protection_domain_count"] = len(pd_names)
collector_timing["max_vdisks"] = MAX_VDISKS
collector_timing["fast_mode"] = FAST_MODE
collector_timing["skip_nfs_ls"] = True
collector_timing["collector_workers"] = {
    "curator": CURATOR_WORKERS,
    "cerebro": CEREBRO_WORKERS,
}
collector_timing["collector_chunk"] = {
    "vdisk": CURATOR_VDISK_CHUNK,
    "chain": CURATOR_CHAIN_CHUNK,
    "retry": CURATOR_RETRY_CHUNK,
}

# Step 9 & 10: Serialization and Completion (gzip for smaller upload)
out_filename = "vdisk_sniffer_offline.log.gz"
log("[9/10] Writing compressed output to %s..." % out_filename)
# Py2/Py3: write text via GzipFile in binary mode.
_payload = (
    "===VDISK_CFG_START===\n" + vdisk_cfg + "\n"
    + "===NCLI_SP_START===\n" + ncli_sp + "\n"
    + "===NCLI_VM_START===\n" + ncli_vm + "\n"
    + "===NCLI_VG_START===\n" + ncli_vg + "\n"
    + "===NCLI_CTR_START===\n" + ncli_ctr + "\n"
    + "===CURATOR_START===\n" + curator_out + "\n"
    + "===CURATOR_CHAIN_USAGE_START===\n" + curator_chain_out + "\n"
    + "===CURATOR_GARBAGE_START===\n" + curator_garbage_out + "\n"
    + "===CURATOR_DATA_REDUCTION_START===\n" + curator_data_reduction_out + "\n"
    + "===CEREBRO_PD_START===\n" + cerebro_pd_out + "\n"
    + "===COLLECTOR_TIMING_START===\n" + json.dumps(collector_timing) + "\n"
)
if isinstance(_payload, type(u"")):
    _payload_bytes = _payload.encode("utf-8")
else:
    _payload_bytes = _payload
with gzip.open(out_filename, "wb") as f:
    f.write(_payload_bytes)

log("[10/10] DONE: upload 'vdisk_sniffer_offline.log.gz' to VDisk Sniffer.")