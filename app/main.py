import gzip
import logging
import os
import traceback
import json
import time
import threading
import uuid
from datetime import datetime
from fastapi import FastAPI, HTTPException, UploadFile, File, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.middleware.gzip import GZipMiddleware
from pydantic import BaseModel

from app.cvm_collector import CVMCollector
from app.parser import (
    parse_vdisk_configure_printer,
    parse_snapshot_tree_printer,
    parse_curator_usage,
    parse_curator_chain_usage,
    parse_curator_garbage_report,
    parse_curator_data_reduction_report,
    get_container_data_reduction_ratios,
    get_container_data_reduction_techniques,
    parse_ncli_vms,
    parse_ncli_volume_groups,
    parse_ncli_storage_pool,
    parse_ncli_containers,
    parse_snapshot_tree_chain_ids,
    parse_ncli_containers_detailed,
    parse_cerebro_protection_domains,
)
from app.model_chain import VdiskNode, ChainNode, ChainTree, ContainerGraph

LOG_DIR = "/app/logs"
os.makedirs(LOG_DIR, exist_ok=True)
LOG_FILE = os.path.join(LOG_DIR, "vdisk_sniffer.log")
ACCESS_LOG_FILE = os.path.join(LOG_DIR, "access.log")
if not os.path.exists(ACCESS_LOG_FILE):
    open(ACCESS_LOG_FILE, "a", encoding="utf-8").close()
RAW_CVM_LOG_FILE = os.path.join(LOG_DIR, "raw_cvm_output.log")
RAW_CVM_LAST_SECTIONS_FILE = os.path.join(LOG_DIR, "raw_cvm_sections_last.json")
DEBUG_LOG_PATH = "/home/sre/vdisk-sniffer/.cursor/debug-2cdd75.log"
DEBUG_SESSION_ID = "2cdd75"
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

logging.basicConfig(level=logging.DEBUG, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("vdisk_sniffer")

app = FastAPI(title="VDisk Sniffer")
app.add_middleware(GZipMiddleware, minimum_size=1000)
SCAN_JOB_TTL_SEC = 1800


def _client_ip(request: Request) -> str:
    forwarded = (request.headers.get("x-forwarded-for") or "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip() or "-"
    if request.client and request.client.host:
        return request.client.host
    return "-"


def _clf_quote(value: str) -> str:
    text = value if value else "-"
    return text.replace("\\", "\\\\").replace('"', '\\"')


@app.middleware("http")
async def combined_access_log(request: Request, call_next):
    response = await call_next(request)
    try:
        ip = _client_ip(request)
        ts = datetime.now().astimezone().strftime("%d/%b/%Y:%H:%M:%S %z")
        path = request.url.path
        if request.url.query:
            path = f"{path}?{request.url.query}"
        proto = request.scope.get("http_version", "1.1")
        bytes_sent = response.headers.get("content-length") or "-"
        referer = _clf_quote(request.headers.get("referer") or "-")
        user_agent = _clf_quote(request.headers.get("user-agent") or "-")
        line = (
            f'{ip} - - [{ts}] "{request.method} {path} HTTP/{proto}" '
            f'{response.status_code} {bytes_sent} "{referer}" "{user_agent}"\n'
        )
        with open(ACCESS_LOG_FILE, "a", encoding="utf-8") as handle:
            handle.write(line)
    except Exception:
        logger.debug("access log write failed", exc_info=True)
    return response


SCAN_EVENT_POLL_SEC = 0.2
scan_jobs = {}
scan_jobs_lock = threading.Lock()

# Stage-1 treemap pipeline steps (1-10 backend, 11-12 client).
PROCESS_STEP_TOTAL = 12
PROCESS_STEP_WEIGHTS = {
    1: 5,    # extract / load sections
    2: 15,   # parse vdisks + parent links
    3: 25,   # parse containers / VMs / VGs / SP
    4: 40,   # parse curator usage / chain / garbage / DRR
    5: 50,   # classify vdisk nodes
    6: 60,   # build chain trees / families
    7: 70,   # Family Shared Clone tiles
    8: 85,   # Exclusive / Shared Snapshots nests (end of nest loop)
    9: 90,   # Recycle Bin + garbage + reserve
    10: 92,  # assemble storage-pool tree
    11: 96,  # client: d3 hierarchy + indexes
    12: 100, # client: treemap paint + inspector
}


def _process_percent_for_step(step: int) -> int:
    try:
        step_i = int(step)
    except Exception:
        return 0
    if step_i in PROCESS_STEP_WEIGHTS:
        return int(PROCESS_STEP_WEIGHTS[step_i])
    if step_i <= 0:
        return 0
    return min(100, int(round(100.0 * step_i / max(1, PROCESS_STEP_TOTAL))))


class ProcessProgress:
    """Weighted progress reporter for Stage-1 treemap pipeline."""

    def __init__(self, callback=None, phase: str = "process"):
        self.callback = callback
        self.phase = phase
        self.started_at = time.time()
        self.total = PROCESS_STEP_TOTAL

    def emit(self, step: int, message: str, percent: int = None):
        if not self.callback:
            return
        step_i = int(step or 0)
        pct = int(percent) if percent is not None else _process_percent_for_step(step_i)
        pct = max(0, min(100, pct))
        elapsed_ms = int((time.time() - self.started_at) * 1000)
        try:
            self.callback(
                step=step_i,
                total=self.total,
                message=str(message or ""),
                phase=self.phase,
                percent=pct,
                elapsed_ms=elapsed_ms,
            )
        except Exception:
            logger.debug("process progress callback failed", exc_info=True)

STATIC_DIR = "app/static"
if not os.path.exists(STATIC_DIR):
    STATIC_DIR = "static" 

if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

class ScanRequest(BaseModel):
    cvm_ip: str
    username: str = "nutanix"
    password: str
    # Abort live collection when vdisk_config_printer yields more than this many
    # unique vdisks. Default 200_000; 0 = unlimited.
    max_vdisks: int | None = None


def _cleanup_expired_scan_jobs():
    cutoff = time.time() - SCAN_JOB_TTL_SEC
    with scan_jobs_lock:
        expired = [sid for sid, job in scan_jobs.items() if float(job.get("updated_at", 0.0)) < cutoff]
        for sid in expired:
            scan_jobs.pop(sid, None)


def _publish_scan_event(scan_id: str, event_type: str, payload: dict):
    now = time.time()
    with scan_jobs_lock:
        job = scan_jobs.get(scan_id)
        if not job:
            return
        seq = int(job.get("next_seq", 1))
        event_payload = {
            "seq": seq,
            "event": event_type,
            "timestamp": now,
            **payload
        }
        job["events"].append(event_payload)
        job["next_seq"] = seq + 1
        job["updated_at"] = now


def _publish_process_progress(job_id: str, *, step: int, total: int, message: str,
                              phase: str = "process", percent: int = 0, elapsed_ms: int = 0):
    _publish_scan_event(job_id, "step", {
        "step": f"{int(step)}/{int(total)}",
        "phase": phase,
        "percent": int(percent),
        "message": message,
        "elapsed_ms": int(elapsed_ms),
    })


def _run_scan_job(scan_id: str, req: ScanRequest):
    with scan_jobs_lock:
        job = scan_jobs.get(scan_id)
        if not job:
            return
        job["status"] = "running"
        job["updated_at"] = time.time()
    try:
        collector = CVMCollector(host=req.cvm_ip, username=req.username, password=req.password)

        def _on_collect_progress(step_fraction: str, message: str):
            # Collector phase: map n/9 into 0-40% so process phase can own 40-92%.
            pct = 0
            try:
                num_s, den_s = str(step_fraction).split("/", 1)
                num_i = max(0, int(num_s))
                den_i = max(1, int(den_s))
                pct = int(round(40.0 * num_i / den_i))
            except Exception:
                pct = 0
            _publish_scan_event(scan_id, "step", {
                "step": str(step_fraction),
                "phase": "collect",
                "percent": pct,
                "message": f"[{step_fraction}] {message}",
            })

        raw_output = collector.fetch_all_cvm_data(
            progress_callback=_on_collect_progress,
            max_vdisks=req.max_vdisks,
        )
        persist_raw_cvm_output(raw_output)
        _publish_scan_event(scan_id, "status", {
            "phase": "process",
            "percent": 40,
            "message": "Collection complete. Building treemap model…",
        })

        def _on_process_progress(**kwargs):
            # Remap process 0-92 onto overall 40-92 so collect+process share one bar.
            raw_pct = int(kwargs.get("percent", 0) or 0)
            overall = 40 + int(round((max(0, min(92, raw_pct)) / 92.0) * 52))
            payload = dict(kwargs)
            payload["percent"] = overall
            _publish_process_progress(scan_id, **payload)

        result = process_raw_logs(raw_output, run_id="live-ssh", progress_callback=_on_process_progress)
        with scan_jobs_lock:
            job = scan_jobs.get(scan_id)
            if not job:
                return
            job["result"] = result
            job["status"] = "done"
            job["updated_at"] = time.time()
        _publish_scan_event(scan_id, "done", {
            "message": "Live scan completed.",
            "phase": "process",
            "percent": 92,
        })
    except Exception as e:
        logger.error(f"SSH Scan job failed: {str(e)}")
        with scan_jobs_lock:
            job = scan_jobs.get(scan_id)
            if job:
                job["status"] = "error"
                job["error"] = str(e)
                job["updated_at"] = time.time()
        _publish_scan_event(scan_id, "error", {"message": str(e)})

def _debug_emit(run_id: str, hypothesis_id: str, location: str, message: str, data: dict):
    try:
        payload = {
            "sessionId": DEBUG_SESSION_ID,
            "id": f"log_{int(time.time() * 1000)}_{hypothesis_id}",
            "timestamp": int(time.time() * 1000),
            "runId": run_id,
            "hypothesisId": hypothesis_id,
            "location": location,
            "message": message,
            "data": data
        }
        with open(DEBUG_LOG_PATH, "a", encoding="utf-8") as fp:
            fp.write(json.dumps(payload, ensure_ascii=True) + "\n")
    except Exception:
        pass

def persist_raw_cvm_output(raw_output: str):
    try:
        with open(RAW_CVM_LOG_FILE, "w", encoding="utf-8") as fp:
            fp.write(raw_output or "")
        sections = extract_log_sections(raw_output or "")
        section_meta = {k: len(v or "") for k, v in sections.items() if v}
        with open(RAW_CVM_LAST_SECTIONS_FILE, "w", encoding="utf-8") as fp:
            fp.write(json.dumps(section_meta, ensure_ascii=True, indent=2))
    except Exception as e:
        logger.warning(f"Failed to persist raw CVM output: {e}")


def decode_uploaded_log_bytes(contents: bytes, filename: str = "") -> str:
    """Decode uploaded offline log bytes; gunzip when magic or .gz name indicates gzip."""
    raw = contents or b""
    name = (filename or "").lower()
    if raw.startswith(b"\x1f\x8b") or name.endswith(".gz"):
        try:
            raw = gzip.decompress(raw)
        except Exception as e:
            raise ValueError(f"Failed to decompress gzip upload: {e}") from e
    return raw.decode("utf-8", errors="ignore")

def format_bytes(bytes_val: int) -> str:
    if not bytes_val or bytes_val <= 0: return "0 KiB"
    val = float(bytes_val)
    if val < 1024**2: return f"{val / 1024:.2f} KiB"
    elif val < 1024**3: return f"{val / (1024**2):.2f} MiB"
    elif val < 1024**4: return f"{val / (1024**3):.2f} GiB"
    else: return f"{val / (1024**4):.2f} TiB"


def is_live_vdisk(vd) -> bool:
    """Live = not Immutable/ImmutableSnapshot and not in recycle bin."""
    if vd is None:
        return False
    if hasattr(vd, "is_snapshot") or hasattr(vd, "is_in_recycle_bin"):
        return (not bool(getattr(vd, "is_snapshot", False))
                and not bool(getattr(vd, "is_in_recycle_bin", False)))
    if isinstance(vd, dict):
        mut = str(vd.get("mutability_state", "") or "")
        return ("Immutable" not in mut) and not bool(vd.get("in_recycle_bin", False))
    return False


def container_feature_enabled(raw_value) -> bool:
    """True when ncli container feature field is on (Compression / Fingerprint / Erasure Code)."""
    s = str(raw_value or "").strip().lower()
    if not s or s in ("off", "false", "no", "disabled", "none", "n/a", "-"):
        return False
    if s in ("on", "true", "yes", "enabled") or s.startswith("on"):
        return True
    return False


def _safe_positive_ratio(raw, default: float = 1.0) -> float:
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return default
    if val != val or val <= 0:
        return default
    return float(val)


def resolve_effective_drr_ratios(container: dict, drr: dict) -> dict:
    """Physical divisor ratios from DRR report, gated by container feature flags.

    physical = logical × RF / (compression × dedup × erasure_coding)
    Use report ratio only when the matching feature is on; otherwise 1.0:
      - Compression: on            → compression
      - Fingerprint On Write: on   → dedup
      - Erasure Code: on           → erasureCoding
    """
    c = container or {}
    ratios = drr or {}
    compression_on = container_feature_enabled(c.get("compression"))
    dedup_on = container_feature_enabled(c.get("fingerprint_on_write"))
    erasure_on = container_feature_enabled(c.get("erasure_code"))

    compression = _safe_positive_ratio(ratios.get("compression", 1.0)) if compression_on else 1.0
    dedup = _safe_positive_ratio(ratios.get("dedup", 1.0)) if dedup_on else 1.0
    erasure = _safe_positive_ratio(ratios.get("erasureCoding", 1.0)) if erasure_on else 1.0
    combined = compression * dedup * erasure
    if combined != combined or combined <= 0:
        combined = 1.0
    return {
        "compression_ratio": compression,
        "dedup_ratio": dedup,
        "erasure_coding_ratio": erasure,
        "combined_drr_ratio": combined,
        "compression_enabled": compression_on,
        "dedup_enabled": dedup_on,
        "erasure_coding_enabled": erasure_on,
    }


def compute_base_share(
    chain_id: str,
    chain_vdisk_ids: list,
    chain_usage_map: dict,
    usage_map: dict,
    vdisk_lookup: dict,
    replication_factor: int = 2,
    compression_ratio: float = 1.0,
    dedup_ratio: float = 1.0,
    erasure_coding_ratio: float = 1.0,
) -> dict:
    """Base Share = (logical_exclusive * RF / DRR) - (live + snapshot). Emit only when > 0."""
    stats = chain_usage_map.get(chain_id, {}) or {}
    logical_exclusive = int(stats.get("logical_exclusive", 0) or 0)
    logical_shared_clone = int(stats.get("logical_shared_clone", 0) or 0)
    vids = list(chain_vdisk_ids or [])
    live_bytes = 0
    snapshot_bytes = 0
    for vd_id in vids:
        vid = str(vd_id)
        excl = int(usage_map.get(vid, 0) or 0)
        vnode = (vdisk_lookup or {}).get(vid)
        if vnode is not None and bool(getattr(vnode, "is_snapshot", False)):
            snapshot_bytes += excl
        elif vnode is not None and bool(getattr(vnode, "is_in_recycle_bin", False)):
            continue
        else:
            live_bytes += excl

    try:
        rf = int(replication_factor)
        if rf <= 0:
            rf = 2
    except Exception:
        rf = 2
    compression = _safe_positive_ratio(compression_ratio)
    dedup = _safe_positive_ratio(dedup_ratio)
    erasure = _safe_positive_ratio(erasure_coding_ratio)
    combined = compression * dedup * erasure
    if combined <= 0:
        combined = 1.0

    scaled_exclusive = (logical_exclusive * rf) / combined
    raw_base_share = scaled_exclusive - (live_bytes + snapshot_bytes)
    base_share = int(max(0, raw_base_share))
    terms = {
        "logical_exclusive": logical_exclusive,
        "logical_shared_clone": logical_shared_clone,
        "replication_factor": rf,
        "compression_ratio": compression,
        "dedup_ratio": dedup,
        "erasure_coding_ratio": erasure,
        "combined_drr_ratio": combined,
        "live_bytes": int(live_bytes),
        "snapshot_bytes": int(snapshot_bytes),
        "scaled_exclusive_bytes": int(scaled_exclusive),
        "raw_base_share": int(raw_base_share),
        "base_share": base_share,
    }
    source = "logical_exclusive_x_rf_div_drr_minus_live_snap"
    if base_share <= 0:
        source = "skipped_non_positive" if raw_base_share <= 0 else source
    return {
        "base_share": base_share,
        "terms": terms,
        "source": source,
        "replication_factor": rf,
        "compression_ratio": compression,
        "dedup_ratio": dedup,
        "erasure_coding_ratio": erasure,
        "combined_drr_ratio": combined,
    }


def build_base_share_leaf(
    chain_id: str,
    chain_vdisk_ids: list,
    computed: dict,
    container_name: str = None,
) -> dict:
    base_share = int(computed.get("base_share", 0) or 0)
    return {
        "name": str(chain_id),
        "chain_id": str(chain_id),
        "vdisk_id": None,
        "vdisk_ids": list(chain_vdisk_ids or []),
        "is_base_share_block": True,
        "value": base_share if base_share > 0 else 1,
        "real_bytes": base_share,
        "formatted_size": format_bytes(base_share),
        "base_share_formula_source": computed.get("source"),
        "base_share_formula_terms": computed.get("terms", {}),
        "replication_factor": computed.get("replication_factor"),
        "compression_ratio": computed.get("compression_ratio"),
        "dedup_ratio": computed.get("dedup_ratio"),
        "erasure_coding_ratio": computed.get("erasure_coding_ratio"),
        "combined_drr_ratio": computed.get("combined_drr_ratio"),
        "container_name": container_name,
    }

def extract_log_sections(raw_output: str) -> dict:
    headers = [
        "===VDISK_CFG_START===", "===NCLI_VM_START===", "===NCLI_VG_START===",
        "===NCLI_SP_START===", "===NCLI_CTR_START===", "===SNAPSHOT_TREE_START===",
        "===SNAPSHOT_TREE_CHAIN_IDS_START===", "===CURATOR_START===", "===CURATOR_CHAIN_USAGE_START===",
        "===CURATOR_GARBAGE_START===", "===CURATOR_DATA_REDUCTION_START===",
        "===CEREBRO_PD_START===",
        "===NFS_LS_START===", "===COLLECTOR_TIMING_START===",
    ]
    sections = {h: "" for h in headers}
    found_headers = []

    for h in headers:
        pos = raw_output.find(h)
        if pos != -1:
            found_headers.append((pos, h))

    if not found_headers:
        if "vdisk_id:" in raw_output:
            sections["===VDISK_CFG_START==="] = raw_output
        return sections

    found_headers.sort(key=lambda x: x[0])
    for i, (pos, header) in enumerate(found_headers):
        start_pos = pos + len(header)
        end_pos = found_headers[i + 1][0] if i + 1 < len(found_headers) else len(raw_output)
        sections[header] = raw_output[start_pos:end_pos].strip()

    return sections


def process_container_centric_logs(sections: dict):
    collector_timing = {}
    try:
        collector_timing = json.loads(sections.get("===COLLECTOR_TIMING_START===", "") or "{}")
    except Exception:
        collector_timing = {}
    debug_run_id = "snapshot_shared_classification"
    vdisks = parse_vdisk_configure_printer(sections.get("===VDISK_CFG_START===", ""))
    vdisk_by_id = {str(vd.get("vdisk_id")): vd for vd in vdisks if vd.get("vdisk_id") is not None}
    parent_by_child = {}
    parent_link_source_by_child = {}
    children_by_parent = {}
    for vd in vdisks:
        child_id = vd.get("vdisk_id")
        if child_id is None:
            continue
        child_s = str(child_id)
        resolved_parent = None
        resolved_source = None
        parent_id = vd.get("parent_vdisk_id")
        clone_source_id = vd.get("clone_source_vdisk_id")
        if parent_id is not None and str(parent_id).strip():
            resolved_parent = str(parent_id)
            resolved_source = "parent_vdisk_id"
        elif clone_source_id is not None and str(clone_source_id).strip():
            resolved_parent = str(clone_source_id)
            resolved_source = "clone_source_vdisk_id"
        if resolved_parent:
            parent_s = str(resolved_parent)
            parent_by_child[child_s] = parent_s
            parent_link_source_by_child[child_s] = resolved_source
            children_by_parent.setdefault(parent_s, []).append(child_s)
    # #region agent log
    _debug_emit(
        debug_run_id, "H1",
        "app/main.py:process_container_centric_logs:lineage_index",
        "Built lineage indexes for container-centric run",
        {
            "vdisk_count": len(vdisks),
            "parent_links_count": len(parent_by_child),
            "parent_link_source_counts": {
                "parent_vdisk_id": len([k for k, s in parent_link_source_by_child.items() if s == "parent_vdisk_id"]),
                "clone_source_vdisk_id": len([k for k, s in parent_link_source_by_child.items() if s == "clone_source_vdisk_id"]),
            },
            "roots_count_estimate": len([str(v.get('vdisk_id')) for v in vdisks if v.get('vdisk_id') is not None and str(v.get('vdisk_id')) not in parent_by_child])
        }
    )
    # #endregion
    containers = parse_ncli_containers_detailed(sections.get("===NCLI_CTR_START===", ""))
    vms = parse_ncli_vms(sections.get("===NCLI_VM_START===", ""))
    vgs = parse_ncli_volume_groups(sections.get("===NCLI_VG_START===", ""))
    nfs_raw_section = sections.get("===NFS_LS_START===", "")
    nfs_map = parse_nfs_ls_sections(nfs_raw_section)
    nfs_detailed_map = parse_nfs_ls_sections_detailed(nfs_raw_section)
    curator_usage_map = parse_curator_usage(sections.get("===CURATOR_START===", ""))
    chain_usage_map = parse_curator_chain_usage(sections.get("===CURATOR_CHAIN_USAGE_START===", ""))
    vdisk_by_nfs = parse_vdisk_map_by_nfs(vdisks)
    valid_nfs_names = {str(vd.get("nfs_file_name")).strip() for vd in vdisks if vd.get("nfs_file_name")}
    sp_info = parse_ncli_storage_pool(sections.get("===NCLI_SP_START===", ""))
    disk_uuid_to_vg = {}
    vg_uuid_to_name = {}
    for vg_uuid, vg in vgs.items():
        vg_uuid_to_name[vg_uuid] = vg["name"]
        for disk_uuid in vg.get("disk_uuids", []):
            disk_uuid_to_vg[disk_uuid] = vg["name"]

    vdisk_to_vm = {}
    for vm_key, vm_data in vms.items():
        vm_name = vm_data["name"]
        vm_uuid = vm_data.get("uuid")
        if vm_uuid:
            vdisk_to_vm[vm_uuid] = vm_name
        for vdisk_str in vm_data.get("vdisks", []):
            clean_vdisk = vdisk_str.split("::")[-1].strip()
            if clean_vdisk:
                vdisk_to_vm[clean_vdisk] = vm_name

    container_nodes = []
    total_physical = 0

    lineage_cache = {}
    chain_to_vdisk_ids = {}
    for vd in vdisks:
        cid = str(vd.get("chain_id") or "").strip()
        vid = str(vd.get("vdisk_id") or "").strip()
        if cid and vid:
            chain_to_vdisk_ids.setdefault(cid, [])
            if vid not in chain_to_vdisk_ids[cid]:
                chain_to_vdisk_ids[cid].append(vid)
    chain_has_parent_chain = {cid: False for cid in chain_to_vdisk_ids.keys()}
    for vd in vdisks:
        cid = str(vd.get("chain_id") or "").strip()
        if not cid:
            continue
        parent_chain_id = str(vd.get("parent_chain_id") or "").strip()
        if parent_chain_id and parent_chain_id != cid:
            chain_has_parent_chain[cid] = True
            continue
        child_vid = str(vd.get("vdisk_id") or "").strip()
        resolved_parent_id = parent_by_child.get(child_vid)
        if not resolved_parent_id:
            continue
        pvd = vdisk_by_id.get(str(resolved_parent_id), {})
        p_chain = str(pvd.get("chain_id") or "").strip()
        if p_chain and p_chain != cid:
            chain_has_parent_chain[cid] = True

    debug_target_chain_ids = {
        "11b3f48e-031b-4e71-88c9-9fcecf8c060b",
        "012ac263-463e-45c7-9427-e4f8e427efb1",
    }
    debug_target_root_vdisk_ids = {"76193", "76189"}

    # #region agent log
    _debug_emit(
        debug_run_id, "H1",
        "app/main.py:process_container_centric_logs:chain_parent_flag",
        "Target chain parent-chain eligibility",
        {
            "target_chain_parent_flags": {
                cid: bool(chain_has_parent_chain.get(cid, False))
                for cid in sorted(debug_target_chain_ids)
            }
        }
    )
    # #endregion

    chain_shared_cache = {}
    def compute_chain_shared_usage(chain_id: str):
        chain_id = str(chain_id or "").strip()
        if not chain_id:
            return {
                "shared_bytes": 0,
                "source": "missing_chain_id",
                "terms": {
                    "logical_live": 0,
                    "logical_shared_clone": 0,
                    "physical_peg": 0,
                    "exclusive_sum": 0
                }
            }
        if chain_id in chain_shared_cache:
            return chain_shared_cache[chain_id]
        stats = chain_usage_map.get(chain_id, {})
        logical_live = int(stats.get("logical_live", 0) or 0)
        logical_clone = int(stats.get("logical_shared_clone", 0) or 0)
        physical_peg = int(stats.get("physical_peg", 0) or 0)
        chain_vdisk_ids = chain_to_vdisk_ids.get(chain_id, [])
        exclusive_sum = sum(int(curator_usage_map.get(str(vd_id), 0) or 0) for vd_id in chain_vdisk_ids)
        if logical_clone > 0:
            shared_bytes = logical_clone
            source = "curator_logical_shared_clone"
        elif len(chain_vdisk_ids) <= 1:
            shared_bytes = 0
            source = "single_vdisk_zero_clone_no_shared"
        else:
            shared_bytes = 0
            source = "zero_clone_no_shared"
        payload = {
            "shared_bytes": int(shared_bytes),
            "source": source,
            "terms": {
                "logical_live": logical_live,
                "logical_shared_clone": logical_clone,
                "physical_peg": physical_peg,
                "exclusive_sum": int(exclusive_sum)
            }
        }
        chain_shared_cache[chain_id] = payload
        return payload

    def lineage_role(vdisk_id: str):
        has_parent = vdisk_id in parent_by_child
        has_children = len(children_by_parent.get(vdisk_id, [])) > 0
        if has_children and has_parent:
            return "intermediate"
        if has_children:
            return "root"
        return "leaf"

    def lineage_ancestors(vdisk_id: str):
        ancestors = []
        seen = set()
        cur = vdisk_id
        while cur and cur in parent_by_child and cur not in seen:
            seen.add(cur)
            cur = parent_by_child.get(cur)
            if cur:
                ancestors.append(cur)
        return ancestors

    def lineage_root(vdisk_id: str):
        root = vdisk_id
        seen = set()
        while root in parent_by_child and root not in seen:
            seen.add(root)
            root = parent_by_child[root]
        return root

    def is_same_chain_snapshot_continuation(child_vd: dict, parent_vd: dict):
        if not child_vd or not parent_vd:
            return False
        child_chain_id = str(child_vd.get("chain_id") or "").strip()
        parent_chain_id = str(parent_vd.get("chain_id") or "").strip()
        if not child_chain_id or not parent_chain_id:
            return False
        same_chain = child_chain_id == parent_chain_id
        mutability_text = (
            str(child_vd.get("mutability_state") or "") + " " +
            str(parent_vd.get("mutability_state") or "")
        )
        has_snapshot_marker = "kImmutableSnapshot" in mutability_text
        return same_chain and has_snapshot_marker

    def calc_subtree_shared(vdisk_id: str, seen=None):
        if seen is None:
            seen = set()
        if vdisk_id in seen:
            return 0
        seen.add(vdisk_id)
        children = children_by_parent.get(vdisk_id, [])
        node_shared = 0
        for cid in children:
            c_vd = vdisk_by_id.get(str(cid), {})
            c_chain_shared = compute_chain_shared_usage(str(c_vd.get("chain_id") or ""))
            c_shared = int(c_chain_shared.get("shared_bytes", 0))
            node_shared = max(node_shared, c_shared)
        child_subtree_max = 0
        for cid in children:
            child_subtree_max = max(child_subtree_max, calc_subtree_shared(cid, seen.copy()))
        return max(node_shared, child_subtree_max)

    def build_lineage_summary(vdisk_id: str):
        vdisk_id = str(vdisk_id)
        if vdisk_id in lineage_cache:
            return lineage_cache[vdisk_id]
        parent_id = parent_by_child.get(vdisk_id)
        children_ids = sorted(children_by_parent.get(vdisk_id, []), key=lambda x: int(x) if x.isdigit() else x)
        child_rows = []
        node_shared = 0
        for cid in children_ids:
            c_vd = vdisk_by_id.get(str(cid), {})
            c_chain_shared = compute_chain_shared_usage(str(c_vd.get("chain_id") or ""))
            inherited = int(c_chain_shared.get("shared_bytes", 0))
            curator_exclusive = int(curator_usage_map.get(str(cid), 0))
            node_shared = max(node_shared, inherited)
            child_rows.append({
                "vdisk_id": str(cid),
                "inherited_usage_bytes": inherited,
                "curator_exclusive_usage_bytes": curator_exclusive,
                "formatted_inherited_usage": format_bytes(inherited),
                "formatted_curator_exclusive_usage": format_bytes(curator_exclusive),
                "shared_formula_source": c_chain_shared.get("source"),
                "shared_formula_terms": c_chain_shared.get("terms", {}),
            })
        ancestors = lineage_ancestors(vdisk_id)
        summary = {
            "current_vdisk_id": vdisk_id,
            "parent_vdisk_id": parent_id,
            "children_vdisk_ids": children_ids,
            "lineage_role": lineage_role(vdisk_id),
            "lineage_root_vdisk_id": lineage_root(vdisk_id),
            "ancestors_vdisk_ids": ancestors,
            "depth_from_root": len(ancestors),
            "node_shared_storage_bytes": node_shared,
            "formatted_node_shared_storage": format_bytes(node_shared),
            "subtree_shared_storage_bytes": calc_subtree_shared(vdisk_id),
            "formatted_subtree_shared_storage": format_bytes(calc_subtree_shared(vdisk_id)),
            "child_details": child_rows,
            "orphan_parent_record": bool(parent_id and str(parent_id) not in vdisk_by_id)
        }
        lineage_cache[vdisk_id] = summary
        return summary

    def normalize_curator_primary_sources(container_children: list):
        for group in container_children:
            gname = str(group.get("name", ""))
            for child in group.get("children", []):
                if not isinstance(child, dict):
                    continue
                if gname == "Shared Storage" or child.get("is_shared_parent_vdisk"):
                    if not child.get("display_source"):
                        child["display_source"] = "curator_chain_x2"
                elif str(child.get("name", "")).startswith("VDisk-"):
                    child["display_source"] = "curator_cli"

    for c in containers:
        c_name = c.get("name", "UnknownContainer")
        try:
            replication_factor = int(str(c.get("replication_factor") or "2").strip())
            if replication_factor <= 0:
                replication_factor = 2
        except Exception:
            replication_factor = 2
        nfs_names = [n for n in nfs_map.get(c_name, []) if n in valid_nfs_names]
        entity_groups = {}
        shared_root_nodes = {}
        dummy_root_candidates_by_chain = {}
        chain_ids_with_real_root = set()
        c_total = 0

        debug_classification_rows = []
        candidate_vdisks = []
        for nfs_name in nfs_names:
            vd = vdisk_by_nfs.get(nfs_name)
            if vd:
                candidate_vdisks.append(vd)
        container_id_short = str(c.get("id_short", "")).strip()
        for vd in vdisks:
            if str(vd.get("container_id", "")).strip() == container_id_short:
                candidate_vdisks.append(vd)
        unique_candidates = {}
        for vd in candidate_vdisks:
            cid = str(vd.get("vdisk_id", "")).strip()
            if cid and cid not in unique_candidates:
                unique_candidates[cid] = vd
        container_vdisk_ids = sorted(unique_candidates.keys(), key=lambda x: int(x) if x.isdigit() else x)
        # Per-container NFS detail index to preserve path semantics like /vgdisk/<uuid>.
        container_nfs_detail = {}
        for item in nfs_detailed_map.get(c_name, []):
            nm = str(item.get("name", "")).strip()
            if nm and nm not in container_nfs_detail:
                container_nfs_detail[nm] = item

        for vd in unique_candidates.values():
            vdisk_id = str(vd.get("vdisk_id", ""))
            nfs_name = str(vd.get("nfs_file_name", "")).strip()
            curator_exclusive = int(curator_usage_map.get(vdisk_id, 0))
            params_reserved = int(((vd.get("params") or {}).get("total_reserved_capacity", 0)) or 0)
            has_hint_total_reserved_capacity = "hint_total_reserved_capacity" in vd
            # ESXi thick-provision detection:
            # use only total_reserved_capacity and explicitly exclude vdisks that
            # expose hint_total_reserved_capacity (these are not classified as thick here).
            thick_reserved_raw_bytes = params_reserved if (params_reserved > 0 and not has_hint_total_reserved_capacity) else 0
            is_thick_prov_vdisk = thick_reserved_raw_bytes > 0
            # Thick-provisioned vdisks render with reserved capacity scaled by
            # container replication factor instead of curator exclusive usage.
            thick_prov_vdisk_bytes = thick_reserved_raw_bytes * replication_factor if is_thick_prov_vdisk else 0
            primary_usage_bytes = thick_prov_vdisk_bytes if is_thick_prov_vdisk else curator_exclusive
            primary_source = "thick_prov_total_reserved_capacity_x_rf" if is_thick_prov_vdisk else "curator_cli"
            c_total += primary_usage_bytes

            node = vd.copy()
            chain_stats = chain_usage_map.get(str(vd.get("chain_id") or ""), {})
            chain_shared = compute_chain_shared_usage(str(vd.get("chain_id") or ""))
            curator_shared_estimate = int(chain_shared.get("shared_bytes", 0))
            node.update({
                "name": f"VDisk-{vdisk_id}",
                "nfs_file_name": nfs_name,
                "value": primary_usage_bytes if primary_usage_bytes > 0 else 1,
                "real_bytes": primary_usage_bytes,
                "display_source": primary_source,
                "physical_curator_bytes": curator_exclusive,
                "formatted_curator_physical": format_bytes(curator_exclusive),
                "formatted_size": format_bytes(primary_usage_bytes),
                "is_thick_prov_vdisk": is_thick_prov_vdisk,
                "thick_prov_raw_bytes": thick_reserved_raw_bytes,
                "thick_prov_vdisk_bytes": thick_prov_vdisk_bytes,
                "replication_factor": replication_factor,
                "formatted_thick_prov_vdisk_size": format_bytes(thick_prov_vdisk_bytes),
                "inherited_usage_bytes": curator_shared_estimate,
                "formatted_inherited_usage": format_bytes(curator_shared_estimate),
                "curator_shared_estimated_bytes": curator_shared_estimate,
                "formatted_curator_shared_estimated": format_bytes(curator_shared_estimate),
                "chain_stats": chain_stats,
                "shared_formula_source": chain_shared.get("source"),
                "shared_formula_terms": chain_shared.get("terms", {}),
                "classification_reason": "snapshot" if "Immutable" in str(vd.get("mutability_state", "")) else "standard",
                "container_name": c_name,
                "lineage_summary": build_lineage_summary(vdisk_id),
            })
            owner_vm_id = vd.get("owner_id")
            mapped_vm = None
            if owner_vm_id and owner_vm_id in vdisk_to_vm:
                mapped_vm = vdisk_to_vm[owner_vm_id]
            elif owner_vm_id and owner_vm_id in vms:
                mapped_vm = vms[owner_vm_id]["name"]
            elif vd.get("vdisk_name") and vd.get("vdisk_name") in vdisk_to_vm:
                mapped_vm = vdisk_to_vm[vd.get("vdisk_name")]
            elif vdisk_id and str(vdisk_id) in vdisk_to_vm:
                mapped_vm = vdisk_to_vm[str(vdisk_id)]
            else:
                for _, vm_data in vms.items():
                    for v_str in vm_data.get("vdisks", []):
                        if (vd.get("vdisk_name") and vd.get("vdisk_name") in v_str) or (vdisk_id and str(vdisk_id) in v_str):
                            mapped_vm = vm_data["name"]
                            break
                    if mapped_vm:
                        break

            mapped_vg = None
            vg_resolution_method = None
            nfs_file_name = vd.get("nfs_file_name", "")
            vdisk_uuid = str(vd.get("vdisk_uuid") or "").strip()
            if vdisk_uuid and vdisk_uuid in disk_uuid_to_vg:
                mapped_vg = disk_uuid_to_vg[vdisk_uuid]
                vg_resolution_method = "vdisk_uuid"
            elif nfs_file_name in disk_uuid_to_vg:
                mapped_vg = disk_uuid_to_vg[nfs_file_name]
                vg_resolution_method = "nfs_file_name_uuid"
            elif nfs_file_name:
                nfs_item = container_nfs_detail.get(nfs_file_name)
                if nfs_item and nfs_item.get("is_vgdisk_path") and nfs_file_name in disk_uuid_to_vg:
                    mapped_vg = disk_uuid_to_vg[nfs_file_name]
                    vg_resolution_method = "nfs_vgdisk_path"

            is_to_remove = bool(vd.get("to_remove", False))
            is_in_recycle_bin = bool(vd.get("in_recycle_bin", False))
            is_snapshot = "Immutable" in str(vd.get("mutability_state", ""))
            node["is_to_remove"] = is_to_remove
            node["is_in_recycle_bin"] = is_in_recycle_bin
            if is_in_recycle_bin:
                mapped_entity = "Recycle Bin"
            elif is_snapshot:
                mapped_entity = "Snapshots"
            elif mapped_vm:
                mapped_entity = f"VM: {mapped_vm}"
            elif mapped_vg:
                mapped_entity = f"VG: {mapped_vg}"
            else:
                mapped_entity = "VDisks"
            if mapped_entity.startswith("VM:"):
                node["classification_reason"] = "vm"
            elif mapped_entity.startswith("VG:"):
                node["classification_reason"] = "vg"
            elif mapped_entity == "Snapshots":
                node["classification_reason"] = "snapshot"
            elif mapped_entity == "Recycle Bin":
                node["classification_reason"] = "recycle_bin"
            else:
                node["classification_reason"] = node.get("classification_reason", "vdisk")
            node["mapped_vm_name"] = mapped_vm
            node["mapped_vg_name"] = mapped_vg
            node["mapped_entity_name"] = mapped_entity
            node["vg_resolution_method"] = vg_resolution_method
            node["vg_uuid_match"] = vdisk_uuid if (mapped_vg and vg_resolution_method == "vdisk_uuid") else None
            entity_groups.setdefault(mapped_entity, []).append(node)

            raw_parent_vdisk_id = vd.get("parent_vdisk_id")
            child_vdisk_id = str(vd.get("vdisk_id") or "").strip()
            resolved_parent_vdisk_id = parent_by_child.get(child_vdisk_id)
            parent_link_source = parent_link_source_by_child.get(child_vdisk_id)
            chain_id = str(vd.get("chain_id") or "").strip()
            parent_chain_id = None
            if resolved_parent_vdisk_id:
                parent_node = vdisk_by_id.get(str(resolved_parent_vdisk_id), {})
                parent_chain_id = parent_node.get("chain_id")
            has_shared_signal = curator_shared_estimate > 0
            is_snapshot_same_chain = False
            include_same_chain_clone_shared = False
            include_same_chain_vg_shared = False
            added_to_shared_root = False
            if resolved_parent_vdisk_id:
                immediate_parent_id = str(resolved_parent_vdisk_id)
                parent_vd = vdisk_by_id.get(immediate_parent_id, {})
                root_parent_id = lineage_root(immediate_parent_id)
                is_snapshot_same_chain = is_same_chain_snapshot_continuation(vd, parent_vd)
                include_same_chain_clone_shared = bool(
                    is_snapshot_same_chain and chain_shared.get("source") == "curator_chain_x2"
                )
                include_same_chain_vg_shared = bool(
                    is_snapshot_same_chain and str(mapped_entity).startswith("VG:") and has_shared_signal
                )
                if has_shared_signal and (
                    not is_snapshot_same_chain
                    or include_same_chain_clone_shared
                    or include_same_chain_vg_shared
                ):
                    if chain_id in debug_target_chain_ids or root_parent_id in debug_target_root_vdisk_ids:
                        # #region agent log
                        _debug_emit(
                            debug_run_id, "H2",
                            "app/main.py:process_container_centric_logs:real_root_candidate",
                            "Real-root candidate evaluated for target lineage",
                            {
                                "container_name": c_name,
                                "vdisk_id": vdisk_id,
                                "chain_id": chain_id,
                                "resolved_parent_vdisk_id": resolved_parent_vdisk_id,
                                "root_parent_id": root_parent_id,
                                "has_shared_signal": has_shared_signal,
                                "is_snapshot_same_chain": is_snapshot_same_chain,
                                "include_same_chain_clone_shared": include_same_chain_clone_shared,
                                "include_same_chain_vg_shared": include_same_chain_vg_shared,
                                "shared_source": chain_shared.get("source"),
                                "shared_bytes": curator_shared_estimate,
                            }
                        )
                        # #endregion
                    child_shared_primary = curator_shared_estimate
                    if root_parent_id not in shared_root_nodes:
                        shared_root_nodes[root_parent_id] = {
                            "max_curator_shared_estimated_bytes": curator_shared_estimate,
                            "max_primary_shared_bytes": child_shared_primary,
                            "is_dummy_lineage_root": False,
                            "root_chain_id": chain_id,
                            "anchor_vdisk_id": immediate_parent_id,
                            "shared_formula_source": chain_shared.get("source"),
                            "shared_formula_terms": chain_shared.get("terms", {}),
                            "child_vdisk_ids": [vdisk_id],
                            "immediate_parent_ids": [immediate_parent_id]
                        }
                    else:
                        if child_shared_primary >= int(shared_root_nodes[root_parent_id].get("max_primary_shared_bytes", 0)):
                            shared_root_nodes[root_parent_id]["shared_formula_source"] = chain_shared.get("source")
                            shared_root_nodes[root_parent_id]["shared_formula_terms"] = chain_shared.get("terms", {})
                        shared_root_nodes[root_parent_id]["max_curator_shared_estimated_bytes"] = max(
                            shared_root_nodes[root_parent_id]["max_curator_shared_estimated_bytes"], curator_shared_estimate
                        )
                        shared_root_nodes[root_parent_id]["max_primary_shared_bytes"] = max(
                            shared_root_nodes[root_parent_id]["max_primary_shared_bytes"], child_shared_primary
                        )
                        shared_root_nodes[root_parent_id]["anchor_vdisk_id"] = shared_root_nodes[root_parent_id].get("anchor_vdisk_id") or immediate_parent_id
                        shared_root_nodes[root_parent_id]["child_vdisk_ids"].append(vdisk_id)
                        shared_root_nodes[root_parent_id]["immediate_parent_ids"].append(immediate_parent_id)
                    if chain_id:
                        chain_ids_with_real_root.add(chain_id)
                    node["classification_reason"] = "shared_clone_lineage"
                    added_to_shared_root = True
                elif is_snapshot_same_chain:
                    node["classification_reason"] = "snapshot_same_chain_excluded_from_shared"
                if include_same_chain_clone_shared:
                    node["classification_reason"] = "snapshot_same_chain_included_for_clone_shared"
                if include_same_chain_vg_shared:
                    node["classification_reason"] = "snapshot_same_chain_included_for_vg_shared"
            elif (
                has_shared_signal
                and chain_id
                and not chain_has_parent_chain.get(chain_id, False)
                and chain_shared.get("source") == "snapshot_chain_live2_peg_minus_exclusive_sum"
            ):
                synthetic_root_id = f"dummy-root-chain-{chain_id}"
                if chain_id in debug_target_chain_ids:
                    # #region agent log
                    _debug_emit(
                        debug_run_id, "H3",
                        "app/main.py:process_container_centric_logs:dummy_root_candidate",
                        "Dummy-root candidate evaluated for target lineage",
                        {
                            "container_name": c_name,
                            "vdisk_id": vdisk_id,
                            "chain_id": chain_id,
                            "synthetic_root_id": synthetic_root_id,
                            "has_shared_signal": has_shared_signal,
                            "chain_has_parent_chain": bool(chain_has_parent_chain.get(chain_id, False)),
                            "shared_source": chain_shared.get("source"),
                            "shared_bytes": curator_shared_estimate,
                        }
                    )
                    # #endregion
                child_shared_primary = curator_shared_estimate
                chain_dummy = dummy_root_candidates_by_chain.get(chain_id)
                if not chain_dummy:
                    chain_dummy = {
                        "synthetic_root_id": synthetic_root_id,
                        "max_curator_shared_estimated_bytes": curator_shared_estimate,
                        "max_primary_shared_bytes": child_shared_primary,
                        "is_dummy_lineage_root": True,
                        "root_chain_id": chain_id,
                        "anchor_vdisk_id": vdisk_id,
                        "shared_formula_source": chain_shared.get("source"),
                        "shared_formula_terms": chain_shared.get("terms", {}),
                        "child_vdisk_ids": [vdisk_id],
                        "immediate_parent_ids": []
                    }
                    dummy_root_candidates_by_chain[chain_id] = chain_dummy
                else:
                    if child_shared_primary >= int(chain_dummy.get("max_primary_shared_bytes", 0)):
                        chain_dummy["shared_formula_source"] = chain_shared.get("source")
                        chain_dummy["shared_formula_terms"] = chain_shared.get("terms", {})
                        chain_dummy["anchor_vdisk_id"] = vdisk_id
                    chain_dummy["max_curator_shared_estimated_bytes"] = max(
                        chain_dummy["max_curator_shared_estimated_bytes"], curator_shared_estimate
                    )
                    chain_dummy["max_primary_shared_bytes"] = max(
                        chain_dummy["max_primary_shared_bytes"], child_shared_primary
                    )
                    chain_dummy["child_vdisk_ids"].append(vdisk_id)
                node["classification_reason"] = "shared_clone_lineage_dummy_root"
                added_to_shared_root = True

            debug_classification_rows.append({
                "vdisk_id": vdisk_id,
                "raw_parent_vdisk_id": str(raw_parent_vdisk_id) if raw_parent_vdisk_id is not None else None,
                "resolved_parent_vdisk_id": resolved_parent_vdisk_id,
                "parent_link_source": parent_link_source,
                "vdisk_chain_id": vd.get("chain_id"),
                "parent_chain_id": parent_chain_id,
                "mutability_state": vd.get("mutability_state"),
                "curator_shared_estimate": curator_shared_estimate,
                "shared_formula_source": chain_shared.get("source"),
                "shared_formula_terms": chain_shared.get("terms", {}),
                "added_to_shared_root": bool(added_to_shared_root),
                "same_chain_snapshot_excluded": bool(is_snapshot_same_chain),
                "classification_reason": node.get("classification_reason"),
                "resolved_root_parent_id": lineage_root(str(resolved_parent_vdisk_id)) if resolved_parent_vdisk_id else None
            })
        for candidate_chain_id, candidate_info in dummy_root_candidates_by_chain.items():
            if candidate_chain_id in chain_ids_with_real_root:
                continue
            candidate_root_id = str(candidate_info.get("synthetic_root_id"))
            shared_root_nodes[candidate_root_id] = candidate_info
        for group_nodes in entity_groups.values():
            group_nodes.sort(key=lambda x: x.get("real_bytes", 0), reverse=True)

        shared_storage_nodes = []
        for pvid, info in shared_root_nodes.items():
            max_curator_shared_est = int(info.get("max_curator_shared_estimated_bytes", 0))
            primary_shared = int(info.get("max_primary_shared_bytes", 0))
            is_dummy_root = bool(info.get("is_dummy_lineage_root"))
            parent_vd = {} if is_dummy_root else vdisk_by_id.get(pvid, {})
            parent_container_id = parent_vd.get("container_id", c.get("id_short"))
            parent_nfs_name = parent_vd.get("nfs_file_name", "")
            root_chain_id = str(info.get("root_chain_id") or "")
            anchor_vdisk_id = str(info.get("anchor_vdisk_id") or "")
            node_name = f"Lineage Root VDisk-Chain-{root_chain_id}" if is_dummy_root else f"Lineage Root VDisk-{pvid}"
            node_vdisk_id = anchor_vdisk_id if is_dummy_root else pvid
            shared_storage_nodes.append({
                **parent_vd,
                "name": node_name,
                "vdisk_id": node_vdisk_id,
                "parent_vdisk_id": (anchor_vdisk_id if is_dummy_root else pvid),
                "is_shared_parent_vdisk": True,
                "is_dummy_lineage_root": is_dummy_root,
                "is_lineage_root_accounted": True,
                "lineage_role": ("root" if is_dummy_root else lineage_role(pvid)),
                "value": primary_shared if primary_shared > 0 else 1,
                "real_bytes": primary_shared,
                "display_source": str(info.get("shared_formula_source") or "curator_chain_x2"),
                "shared_storage_bytes": primary_shared,
                "shared_storage_curator_estimated_bytes": max_curator_shared_est,
                "shared_formula_source": info.get("shared_formula_source"),
                "shared_formula_terms": info.get("shared_formula_terms", {}),
                "formatted_size": format_bytes(primary_shared),
                "formatted_shared_storage": format_bytes(primary_shared),
                "formatted_inherited_usage": format_bytes(max_curator_shared_est),
                "inherited_usage_bytes": max_curator_shared_est,
                "formatted_shared_storage_curator_estimated": format_bytes(max_curator_shared_est),
                "container_id": parent_container_id,
                "nfs_file_name": parent_nfs_name,
                "child_vdisk_ids": sorted(set(info.get("child_vdisk_ids", []))),
                "immediate_parent_ids": sorted(set(info.get("immediate_parent_ids", []))),
                "container_name": c_name,
                "lineage_summary": (None if is_dummy_root else build_lineage_summary(pvid)),
                "classification_reason": ("shared_storage_root_dummy" if is_dummy_root else "shared_storage_root"),
                "is_to_remove": bool(parent_vd.get("to_remove", False)),
                "root_chain_id": root_chain_id,
            })
            if str(node_vdisk_id) in debug_target_root_vdisk_ids or str(root_chain_id) in debug_target_chain_ids:
                # #region agent log
                _debug_emit(
                    debug_run_id, "H4",
                    "app/main.py:process_container_centric_logs:shared_node_emit",
                    "Shared node emitted for target root or chain",
                    {
                        "container_name": c_name,
                        "node_name": node_name,
                        "node_vdisk_id": node_vdisk_id,
                        "is_dummy_lineage_root": is_dummy_root,
                        "root_chain_id": root_chain_id,
                        "shared_storage_bytes": primary_shared,
                        "child_vdisk_ids": sorted(set(info.get("child_vdisk_ids", []))),
                        "immediate_parent_ids": sorted(set(info.get("immediate_parent_ids", []))),
                    }
                )
                # #endregion
        # #region agent log
        _debug_emit(
            debug_run_id, "H2",
            "app/main.py:process_container_centric_logs:shared_classification",
            "Snapshot/shared classification inputs for parent-child vdisks",
            {
                "container_name": c_name,
                "rows": debug_classification_rows[:300]
            }
        )
        # #endregion

        # #region agent log
        _debug_emit(
            debug_run_id, "H3",
            "app/main.py:process_container_centric_logs:shared_roots",
            "Shared roots generated for container",
            {
                "container_name": c_name,
                "shared_root_ids": sorted(list(shared_root_nodes.keys())),
                "shared_root_nodes_count": len(shared_root_nodes)
            }
        )
        # #endregion
        target_chain_root_entries = []
        for _pvid, _info in shared_root_nodes.items():
            if str(_info.get("root_chain_id") or "") in debug_target_chain_ids:
                target_chain_root_entries.append({
                    "root_id": str(_pvid),
                    "is_dummy_lineage_root": bool(_info.get("is_dummy_lineage_root", False)),
                    "root_chain_id": str(_info.get("root_chain_id") or ""),
                    "max_primary_shared_bytes": int(_info.get("max_primary_shared_bytes", 0) or 0),
                    "child_vdisk_ids": sorted(set(_info.get("child_vdisk_ids", []))),
                })
        if target_chain_root_entries:
            # #region agent log
            _debug_emit(
                debug_run_id, "H5",
                "app/main.py:process_container_centric_logs:target_chain_root_summary",
                "Target chain root entries summary before final shared nodes",
                {
                    "container_name": c_name,
                    "target_chain_root_entries": target_chain_root_entries,
                }
            )
            # #endregion
        shared_storage_nodes.sort(key=lambda x: x.get("real_bytes", 0), reverse=True)
        shared_storage_total = sum(n.get("real_bytes", 0) for n in shared_storage_nodes)

        container_children = []
        for group_name, group_nodes in entity_groups.items():
            group_total = sum(int(v.get("real_bytes", 0) or 0) for v in group_nodes)
            container_children.append({
                "name": group_name,
                "aggregate_exclusive_bytes": group_total,
                "formatted_size": format_bytes(group_total),
                "children": group_nodes
            })
        explicit_res_bytes = int(c.get("explicit_res_logical_bytes", 0) or 0)
        explicit_res_scaled_bytes = explicit_res_bytes * replication_factor
        if shared_storage_nodes:
            container_children.append({
                "name": "Shared Storage",
                "aggregate_exclusive_bytes": shared_storage_total,
                "formatted_size": format_bytes(shared_storage_total),
                "children": shared_storage_nodes
            })

        # Container reservation residual:
        # Explicit Reserved(Logical)*ReplicationFactor minus all other consumers in the container.
        # Thick provisioned vdisks are already included in c_total at vdisk level.
        other_container_total = c_total + shared_storage_total
        explicit_residual_bytes = explicit_res_scaled_bytes - other_container_total
        if explicit_residual_bytes > 0:
            container_children.append({
                "name": "Reserved Available Space",
                "aggregate_exclusive_bytes": explicit_residual_bytes,
                "formatted_size": format_bytes(explicit_residual_bytes),
                "children": [{
                    "name": "Reserved Available Space",
                    "is_explicit_reserve_block": True,
                    "container_name": c_name,
                    "value": explicit_residual_bytes,
                    "real_bytes": explicit_residual_bytes,
                    "raw_explicit_reserve_bytes": explicit_res_bytes,
                    "scaled_explicit_reserve_bytes": explicit_res_scaled_bytes,
                    "other_container_total_bytes": other_container_total,
                    "formula": "reserved_available_space_equals_explicit_res_logical_x_rf_minus_all_container_usage",
                    "scaled_by_replication_factor": True,
                    "display_source": "ncli_container_logical_residual",
                    "formatted_size": format_bytes(explicit_residual_bytes),
                }]
            })

        c_total_with_shared = other_container_total + max(0, explicit_residual_bytes)
        normalize_curator_primary_sources(container_children)
        container_children.sort(
            key=lambda g: (
                -int(g.get("aggregate_exclusive_bytes", 0) or 0),
                str(g.get("name", ""))
            )
        )

        container_node = {
            "name": c_name,
            "container_id": c.get("id_short"),
            "container_vdisk_count": len(container_vdisk_ids),
            "aggregate_exclusive_bytes": c_total_with_shared,
            "formatted_size": format_bytes(c_total_with_shared),
            "container_used_space_physical": c.get("used_space_physical"),
            "container_used_space_physical_bytes": c.get("used_space_physical_bytes", 0),
            "container_free_space_physical": c.get("free_space_physical"),
            "container_max_capacity_physical": c.get("max_capacity_physical"),
            "explicit_res_logical": c.get("explicit_res_logical"),
            "explicit_res_logical_bytes": c.get("explicit_res_logical_bytes", 0),
            "explicit_res_logical_scaled_bytes": explicit_res_scaled_bytes,
            "explicit_res_logical_residual_bytes": max(0, explicit_residual_bytes),
            "thick_prov_logical": c.get("thick_prov_logical"),
            "thick_prov_logical_bytes": c.get("thick_prov_logical_bytes", 0),
            "replication_factor": replication_factor,
            "children": container_children
        }
        container_nodes.append(container_node)
        total_physical += c_total_with_shared

    container_nodes.sort(key=lambda x: x.get("aggregate_exclusive_bytes", 0), reverse=True)
    sp_capacity = sp_info.get("capacity_bytes", 0) or sp_info.get("used_bytes", 0)
    sp_used = sp_info.get("used_bytes", total_physical)
    sp_free = sp_info.get("free_bytes", max(sp_capacity - sp_used, 0))

    return {
        "status": "success",
        "collector_timing": collector_timing,
        "tree": {
            "name": f"Storage Pool: {sp_info.get('name', 'Nutanix_SP')}",
            "formatted_size": format_bytes(sp_capacity),
            "children": [
                {
                    "name": f"Used Space ({format_bytes(sp_used)})",
                    "formatted_size": format_bytes(sp_used),
                    "children": container_nodes
                },
                {
                    "name": f"Free Space ({format_bytes(sp_free)})",
                    "value": sp_free,
                    "is_free": True,
                    "formatted_size": format_bytes(sp_free)
                }
            ]
        }
    }

def _extract_parent_links(vdisks: list):
    parent_by_child = {}
    children_by_parent = {}
    for vd in vdisks:
        child_id = vd.get("vdisk_id")
        if child_id is None:
            continue
        child_s = str(child_id)
        parent_id = vd.get("parent_vdisk_id")
        clone_source_id = vd.get("clone_source_vdisk_id")
        resolved_parent = None
        if parent_id is not None and str(parent_id).strip() and str(parent_id) != "0":
            resolved_parent = str(parent_id)
        elif clone_source_id is not None and str(clone_source_id).strip() and str(clone_source_id) != "0":
            resolved_parent = str(clone_source_id)
        if resolved_parent:
            parent_by_child[child_s] = resolved_parent
            children_by_parent.setdefault(resolved_parent, []).append(child_s)
    return parent_by_child, children_by_parent


def process_container_chain_graph_logs(sections: dict, progress_callback=None):
    progress = ProcessProgress(progress_callback, phase="process")
    progress.emit(1, "Loading log sections for treemap pipeline")

    collector_timing = {}
    try:
        collector_timing = json.loads(sections.get("===COLLECTOR_TIMING_START===", "") or "{}")
    except Exception:
        collector_timing = {}

    progress.emit(2, "Parsing vdisks and parent links")
    vdisks = parse_vdisk_configure_printer(sections.get("===VDISK_CFG_START===", ""))
    vdisk_by_id = {str(vd.get("vdisk_id")): vd for vd in vdisks if vd.get("vdisk_id") is not None}
    parent_by_child, children_by_parent = _extract_parent_links(vdisks)

    def lineage_root(vdisk_id: str):
        cur = str(vdisk_id or "")
        seen = set()
        while cur and cur in parent_by_child and cur not in seen:
            seen.add(cur)
            cur = str(parent_by_child.get(cur) or "")
        return cur or None

    def lineage_role(vdisk_id: str):
        vid = str(vdisk_id or "")
        has_parent = vid in parent_by_child
        has_children = len(children_by_parent.get(vid, [])) > 0
        if has_parent and has_children:
            return "intermediate"
        if has_children:
            return "root"
        return "leaf"

    def lineage_depth_from_root(vdisk_id: str):
        cur = str(vdisk_id or "")
        if not cur:
            return 0
        depth = 0
        seen = set()
        while cur and cur in parent_by_child and cur not in seen:
            seen.add(cur)
            cur = str(parent_by_child.get(cur) or "")
            depth += 1
        return depth

    progress.emit(3, "Parsing containers, VMs, VGs, and storage pool")
    containers = parse_ncli_containers_detailed(sections.get("===NCLI_CTR_START===", ""))
    vms = parse_ncli_vms(sections.get("===NCLI_VM_START===", ""))
    vgs = parse_ncli_volume_groups(sections.get("===NCLI_VG_START===", ""))
    sp_info = parse_ncli_storage_pool(sections.get("===NCLI_SP_START===", ""))

    progress.emit(4, "Parsing curator usage, chain usage, garbage, and data reduction")
    usage_map = parse_curator_usage(sections.get("===CURATOR_START===", ""))
    chain_usage_map = parse_curator_chain_usage(sections.get("===CURATOR_CHAIN_USAGE_START===", ""))
    garbage_map = parse_curator_garbage_report(sections.get("===CURATOR_GARBAGE_START===", ""))
    data_reduction_map = parse_curator_data_reduction_report(
        sections.get("===CURATOR_DATA_REDUCTION_START===", "")
    )
    pd_by_vdisk = parse_cerebro_protection_domains(sections.get("===CEREBRO_PD_START===", ""))
    for vid, pd_info in pd_by_vdisk.items():
        vd = vdisk_by_id.get(str(vid))
        if not vd:
            continue
        if pd_info.get("pd_name"):
            vd["pd_name"] = pd_info["pd_name"]
        if pd_info.get("pd_type"):
            vd["pd_type"] = pd_info["pd_type"]

    vm_by_vdisk_id = {}
    vm_by_owner_key = {}
    for vm_data in vms.values():
        vm_name = vm_data.get("name")
        if not vm_name:
            continue
        vm_uuid = str(vm_data.get("uuid") or "").strip()
        if vm_uuid:
            vm_by_owner_key[vm_uuid] = vm_name
        for vid in vm_data.get("vdisk_ids", []):
            vm_by_vdisk_id[str(vid)] = vm_name
        for token in vm_data.get("vdisks", []):
            tail = str(token).split("::")[-1].strip()
            if tail:
                vm_by_vdisk_id[tail] = vm_name

    disk_uuid_to_vg = {}
    for _, vg in vgs.items():
        for disk_uuid in vg.get("disk_uuids", []):
            disk_uuid_to_vg[disk_uuid] = vg.get("name")

    chain_to_vdisk_ids = {}
    for vd in vdisks:
        cid = str(vd.get("chain_id") or "").strip()
        vid = str(vd.get("vdisk_id") or "").strip()
        if cid and vid:
            chain_to_vdisk_ids.setdefault(cid, [])
            if vid not in chain_to_vdisk_ids[cid]:
                chain_to_vdisk_ids[cid].append(vid)

    # chain_id → lineage_id from parsed vdisk lineage_id (prefer live, non-recycle).
    chain_to_lineage_id = {}
    chain_lineage_rank = {}
    for vd in vdisks:
        cid = str(vd.get("chain_id") or "").strip()
        lid = str(vd.get("lineage_id") or "").strip()
        if not cid or not lid:
            continue
        is_snapshot = "Immutable" in str(vd.get("mutability_state", ""))
        is_recycle = bool(vd.get("in_recycle_bin", False))
        rank = 2 if (not is_snapshot and not is_recycle) else 1
        prev_rank = int(chain_lineage_rank.get(cid, 0) or 0)
        if rank > prev_rank or cid not in chain_to_lineage_id:
            chain_to_lineage_id[cid] = lid
            chain_lineage_rank[cid] = rank

    def compute_chain_shared_usage(chain_id: str, chain_vdisk_ids: list):
        """Compute shared usage for one chain. Caller applies family-level preconditions."""
        stats = chain_usage_map.get(chain_id, {})
        logical_live = int(stats.get("logical_live", 0) or 0)
        logical_clone = int(stats.get("logical_shared_clone", 0) or 0)
        logical_exclusive_snapshot = int(stats.get("logical_exclusive_snapshot", 0) or 0)
        physical_peg = int(stats.get("physical_peg", 0) or 0)
        exclusive_sum = sum(int(usage_map.get(str(vd_id), 0) or 0) for vd_id in chain_vdisk_ids)
        if logical_clone > 0:
            shared_bytes = logical_clone
            source = "curator_logical_shared_clone"
        elif len(chain_vdisk_ids) <= 1:
            shared_bytes = 0
            source = "single_vdisk_zero_clone_no_shared"
        else:
            shared_bytes = 0
            source = "zero_clone_no_shared"
        return {
            "logical_live": logical_live,
            "logical_shared_clone": logical_clone,
            "logical_exclusive_snapshot": logical_exclusive_snapshot,
            "physical_peg": physical_peg,
            "exclusive_sum": exclusive_sum,
            "shared_bytes": int(max(0, shared_bytes)),
            "source": source,
        }

    def chain_tree_family_all_to_remove(member_chain_ids: list) -> bool:
        """True only when the chain-tree family has vdisks and every one is to_remove."""
        family_vids = []
        for cid in member_chain_ids:
            family_vids.extend(chain_nodes.get(cid, ChainNode(chain_id=cid)).vdisk_ids)
        if not family_vids:
            return False
        return all(bool(vdisk_by_id.get(str(vid), {}).get("to_remove", False)) for vid in family_vids)

    # Build chain nodes from configure-printer chains ∪ every curator chain-usage row.
    chain_nodes = {}
    all_chain_ids = set(chain_to_vdisk_ids.keys()) | {
        str(cid).strip() for cid in (chain_usage_map or {}).keys() if str(cid).strip()
    }
    for chain_id in sorted(all_chain_ids):
        chain_vdisk_ids = list(chain_to_vdisk_ids.get(chain_id, []))
        stats = chain_usage_map.get(chain_id, {}) or {}
        chain_nodes[chain_id] = ChainNode(
            chain_id=chain_id,
            vdisk_ids=list(chain_vdisk_ids),
            logical_live=int(stats.get("logical_live", 0) or 0),
            logical_shared_clone=int(stats.get("logical_shared_clone", 0) or 0),
            logical_exclusive=int(stats.get("logical_exclusive", 0) or 0),
            logical_exclusive_snapshot=int(stats.get("logical_exclusive_snapshot", 0) or 0),
            physical_peg=int(stats.get("physical_peg", 0) or 0),
            shared_bytes=0,
            shared_formula_source="pending_family_precondition",
            shared_formula_terms={},
        )

    # Build chain graph edges.
    for vd in vdisks:
        child_chain = str(vd.get("chain_id") or "").strip()
        if not child_chain or child_chain not in chain_nodes:
            continue
        explicit_parent_chain = str(vd.get("parent_chain_id") or "").strip()
        parent_chain_candidates = []
        if explicit_parent_chain and explicit_parent_chain != child_chain:
            parent_chain_candidates.append(explicit_parent_chain)
        parent_vdisk_id = parent_by_child.get(str(vd.get("vdisk_id") or ""))
        if parent_vdisk_id:
            parent_vd = vdisk_by_id.get(str(parent_vdisk_id), {})
            inferred_parent_chain = str(parent_vd.get("chain_id") or "").strip()
            if inferred_parent_chain and inferred_parent_chain != child_chain:
                parent_chain_candidates.append(inferred_parent_chain)
        for parent_chain in parent_chain_candidates:
            if parent_chain not in chain_nodes:
                chain_nodes[parent_chain] = ChainNode(chain_id=parent_chain)
            chain_nodes[child_chain].parent_chain_ids.add(parent_chain)
            chain_nodes[parent_chain].child_chain_ids.add(child_chain)

    container_by_id = {str(c.get("id_short")): c for c in containers if c.get("id_short") is not None}
    progress.emit(5, "Classifying vdisk nodes and entity groups")
    vdisk_nodes = {}
    for vd in vdisks:
        vdisk_id = str(vd.get("vdisk_id") or "").strip()
        if not vdisk_id:
            continue
        chain_id = str(vd.get("chain_id") or "").strip()
        container_id = str(vd.get("container_id") or "").strip()
        is_snapshot = "Immutable" in str(vd.get("mutability_state", ""))
        is_to_remove = bool(vd.get("to_remove", False))
        is_in_recycle_bin = bool(vd.get("in_recycle_bin", False))
        nfs_file_name = str(vd.get("nfs_file_name") or "").strip()
        owner_id = str(vd.get("owner_id") or "").strip()
        vm_name = (
            vm_by_vdisk_id.get(vdisk_id)
            or vm_by_owner_key.get(owner_id)
            or vm_by_vdisk_id.get(str(vd.get("vdisk_name") or "").strip())
            or vm_by_vdisk_id.get(nfs_file_name)
        )
        mapped_vg = None
        vdisk_uuid = str(vd.get("vdisk_uuid") or "").strip()
        if vdisk_uuid and vdisk_uuid in disk_uuid_to_vg:
            mapped_vg = disk_uuid_to_vg[vdisk_uuid]
        elif nfs_file_name and nfs_file_name in disk_uuid_to_vg:
            mapped_vg = disk_uuid_to_vg[nfs_file_name]

        entity_type = "vdisk"
        entity_name = "VDisks"
        if is_in_recycle_bin:
            entity_type, entity_name = "recycle_bin", "Recycle Bin"
        elif is_snapshot:
            entity_type, entity_name = "snapshot", "Snapshots"
        elif vm_name:
            entity_type, entity_name = "vm", f"VM: {vm_name}"
        elif mapped_vg:
            entity_type, entity_name = "vg", f"VG: {mapped_vg}"

        vdisk_nodes[vdisk_id] = VdiskNode(
            vdisk_id=vdisk_id,
            chain_id=chain_id,
            container_id=container_id,
            parent_vdisk_id=parent_by_child.get(vdisk_id),
            parent_chain_id=(str(vd.get("parent_chain_id") or "").strip() or None),
            children_vdisk_ids=list(children_by_parent.get(vdisk_id, [])),
            exclusive_bytes=int(usage_map.get(vdisk_id, 0) or 0),
            entity_type=entity_type,
            entity_name=entity_name,
            vm_name=vm_name,
            vg_name=mapped_vg,
            is_snapshot=is_snapshot,
            is_to_remove=is_to_remove,
            is_in_recycle_bin=is_in_recycle_bin,
        )

    # Remap immutable snapshots onto the VM/VG that owns a live disk in the same chain.
    # to_remove disks still remap so they sit under the owner instead of a Pending folder.
    chain_live_owner = {}
    for vnode in vdisk_nodes.values():
        if vnode.is_snapshot or vnode.is_in_recycle_bin:
            continue
        if not vnode.chain_id:
            continue
        if vnode.vm_name:
            chain_live_owner[vnode.chain_id] = ("vm", f"VM: {vnode.vm_name}", vnode.vm_name, vnode.vg_name)
        elif vnode.vg_name:
            chain_live_owner.setdefault(
                vnode.chain_id,
                ("vg", f"VG: {vnode.vg_name}", vnode.vm_name, vnode.vg_name),
            )
    for vnode in vdisk_nodes.values():
        if not vnode.is_snapshot or vnode.is_in_recycle_bin:
            continue
        owner = chain_live_owner.get(vnode.chain_id)
        if not owner:
            continue
        entity_type, entity_name, owner_vm, owner_vg = owner
        vnode.entity_type = entity_type
        vnode.entity_name = entity_name
        if owner_vm and not vnode.vm_name:
            vnode.vm_name = owner_vm
        if owner_vg and not vnode.vg_name:
            vnode.vg_name = owner_vg

    def _resolve_tree_lineage_id(tree_or_members) -> str:
        if hasattr(tree_or_members, "member_chain_ids"):
            root = str(getattr(tree_or_members, "root_chain_id", "") or "").strip()
            members = list(getattr(tree_or_members, "member_chain_ids", []) or [])
        else:
            root = ""
            members = list(tree_or_members or [])
        if root:
            lid = str(chain_to_lineage_id.get(root) or "").strip()
            if lid:
                return lid
        for cid in members:
            lid = str(chain_to_lineage_id.get(str(cid)) or "").strip()
            if lid:
                return lid
        return ""

    def _chain_parent_map_for_members(member_ids: list) -> dict:
        member_set = {str(c).strip() for c in (member_ids or []) if str(c).strip()}
        parent_by = {}
        for cid in sorted(member_set):
            node = chain_nodes.get(cid)
            if not node:
                continue
            parents = sorted(
                p for p in (str(x).strip() for x in (node.parent_chain_ids or set()))
                if p and p in member_set and p != cid
            )
            if parents:
                parent_by[cid] = parents[0]
        return parent_by

    def _finalize_chain_tree(member_ids: list, *, family_merge_source=None, lineage_id=None) -> ChainTree:
        members = sorted({str(c).strip() for c in (member_ids or []) if str(c).strip()})
        lid = str(lineage_id or "").strip() or _resolve_tree_lineage_id(members)
        if lid and lid in members:
            root_chain_id = lid
        else:
            parent_map_tmp = _chain_parent_map_for_members(members)
            orphan_roots = [c for c in members if c not in parent_map_tmp]
            root_chain_id = (sorted(orphan_roots)[0] if orphan_roots else members[0]) if members else ""
        member_set = set(members)
        leaves = [
            cid for cid in members
            if len([c for c in (chain_nodes.get(cid, ChainNode(chain_id=cid)).child_chain_ids or set()) if c in member_set]) == 0
        ]
        parent_map = _chain_parent_map_for_members(members)

        if chain_tree_family_all_to_remove(members):
            for cid in members:
                node = chain_nodes.get(cid)
                if not node:
                    continue
                node.shared_bytes = 0
                node.shared_formula_source = "skipped_all_family_to_remove"
                node.shared_formula_terms = {
                    "logical_live": int(node.logical_live or 0),
                    "logical_shared_clone": int(node.logical_shared_clone or 0),
                    "physical_peg": int(node.physical_peg or 0),
                    "exclusive_sum": 0,
                }
            tree_id = (
                f"chain-tree-lineage-{lid or root_chain_id}"
                if family_merge_source and (lid or root_chain_id)
                else f"chain-tree-{root_chain_id}"
            )
            return ChainTree(
                chain_tree_id=tree_id,
                root_chain_id=root_chain_id,
                member_chain_ids=members,
                leaf_chain_ids=sorted(leaves),
                selected_shared_chain_id=None,
                selected_shared_bytes=0,
                leaf_candidates=[],
                lineage_id=lid or None,
                family_merge_source=family_merge_source,
                chain_parent_by_id=parent_map,
            )

        for cid in members:
            node = chain_nodes.get(cid)
            if not node:
                continue
            computed = compute_chain_shared_usage(cid, list(node.vdisk_ids))
            node.logical_live = int(computed["logical_live"])
            node.logical_shared_clone = int(computed["logical_shared_clone"])
            node.logical_exclusive_snapshot = int(computed["logical_exclusive_snapshot"])
            node.physical_peg = int(computed["physical_peg"])
            node.shared_bytes = int(computed["shared_bytes"])
            node.shared_formula_source = computed["source"]
            node.shared_formula_terms = {
                "logical_live": int(computed["logical_live"]),
                "logical_shared_clone": int(computed["logical_shared_clone"]),
                "physical_peg": int(computed["physical_peg"]),
                "exclusive_sum": int(computed["exclusive_sum"]),
            }

        root_stats = chain_usage_map.get(root_chain_id, {}) or {}
        root_logical_clone = int(root_stats.get("logical_shared_clone", 0) or 0)
        root_logical_exclusive = int(root_stats.get("logical_exclusive", 0) or 0)
        family_candidates = [
            {
                "chain_id": cid,
                "logical_shared_clone": int(chain_nodes[cid].logical_shared_clone or 0),
                "shared_bytes": int(chain_nodes[cid].logical_shared_clone or 0),
            }
            for cid in members
            if cid in chain_nodes
        ]
        tree_id = (
            f"chain-tree-lineage-{lid}"
            if family_merge_source and lid
            else f"chain-tree-{root_chain_id}"
        )
        return ChainTree(
            chain_tree_id=tree_id,
            root_chain_id=root_chain_id,
            member_chain_ids=members,
            leaf_chain_ids=sorted(leaves),
            selected_shared_chain_id=root_chain_id,
            selected_shared_bytes=int(root_logical_exclusive + root_logical_clone),
            leaf_candidates=family_candidates,
            lineage_id=lid or None,
            family_merge_source=family_merge_source,
            chain_parent_by_id=parent_map,
        )

    # Lineage-first families: same lineage_id => one family; then form parent-chain tree.
    # Chains without lineage_id stay in parent-chain connected components only.
    lineage_buckets = {}
    no_lineage_chains = set()
    for cid in chain_nodes.keys():
        cid = str(cid).strip()
        if not cid:
            continue
        lid = str(chain_to_lineage_id.get(cid) or "").strip()
        if lid:
            lineage_buckets.setdefault(lid, []).append(cid)
        else:
            no_lineage_chains.add(cid)

    progress.emit(6, "Building chain trees and families")
    chain_trees = []
    for lid in sorted(lineage_buckets.keys()):
        members = lineage_buckets[lid]
        chain_trees.append(
            _finalize_chain_tree(members, family_merge_source="lineage_id", lineage_id=lid)
        )

    # Parent-chain DFS only among chains that have no lineage_id.
    visited = set()
    for start_cid in sorted(no_lineage_chains):
        if start_cid in visited:
            continue
        # Prefer starting from a local root (no parent inside no_lineage set).
        node0 = chain_nodes.get(start_cid)
        parents_in_set = [
            p for p in (str(x).strip() for x in ((node0.parent_chain_ids if node0 else set()) or set()))
            if p in no_lineage_chains
        ]
        if parents_in_set and start_cid not in visited:
            # Will be reached from a parent walk; still allow orphan starts below.
            pass
        stack = [start_cid]
        members = []
        while stack:
            cid = stack.pop()
            if cid in visited or cid not in no_lineage_chains:
                continue
            visited.add(cid)
            members.append(cid)
            node = chain_nodes.get(cid)
            if not node:
                continue
            for child in sorted(node.child_chain_ids or set()):
                child = str(child).strip()
                if child in no_lineage_chains and child not in visited:
                    stack.append(child)
            # Also walk upward parents so components are complete regardless of start.
            for parent in sorted(node.parent_chain_ids or set()):
                parent = str(parent).strip()
                if parent in no_lineage_chains and parent not in visited:
                    stack.append(parent)
        if members:
            chain_trees.append(
                _finalize_chain_tree(members, family_merge_source=None, lineage_id=None)
            )

    chain_trees = [t for t in chain_trees if t and t.member_chain_ids]

    container_graphs = {}
    for c in containers:
        container_id = str(c.get("id_short") or "")
        container_name = c.get("name", f"Container-{container_id}")
        try:
            rf = int(str(c.get("replication_factor") or "2").strip())
            if rf <= 0:
                rf = 2
        except Exception:
            rf = 2
        container_graphs[container_id] = ContainerGraph(
            container_id=container_id,
            container_name=container_name,
            replication_factor=rf,
        )

    for v in vdisk_nodes.values():
        cg = container_graphs.get(v.container_id)
        if not cg:
            continue
        cg.vdisk_ids.append(v.vdisk_id)
        cg.entity_groups.setdefault(v.entity_name, []).append(v.vdisk_id)

    for tree in chain_trees:
        member_containers = set()
        for cid in tree.member_chain_ids:
            for vid in chain_nodes.get(cid, ChainNode(chain_id=cid)).vdisk_ids:
                vnode = vdisk_nodes.get(str(vid))
                if vnode:
                    member_containers.add(vnode.container_id)
        for container_id in member_containers:
            cg = container_graphs.get(container_id)
            if cg:
                cg.chain_trees.append(tree)

    def _build_vdisk_leaf(vid, vnode, group_name, rf):
        vd = vdisk_by_id.get(vid, {})
        chain_node = chain_nodes.get(vnode.chain_id, ChainNode(chain_id=vnode.chain_id))
        raw_params = vd.get("params") or {}
        params_reserved = int((raw_params.get("total_reserved_capacity", 0)) or 0)
        has_hint_total_reserved_capacity = "hint_total_reserved_capacity" in vd
        thick_raw = params_reserved if (params_reserved > 0 and not has_hint_total_reserved_capacity) else 0
        thick_scaled = thick_raw * rf if thick_raw > 0 else 0
        primary_usage = thick_scaled if thick_raw > 0 else vnode.exclusive_bytes
        to_remove = bool(vd.get("to_remove", False) or getattr(vnode, "is_to_remove", False))
        children_ids = sorted(
            list(vnode.children_vdisk_ids),
            key=lambda x: int(x) if str(x).isdigit() else str(x),
        )
        # Slim params: only keys the inspector renders.
        slim_params = {}
        for pk in (
            "replica_placement_policy_id",
            "replica_placement_policy_uuid",
            "num_shards",
            "total_reserved_capacity",
        ):
            if pk in raw_params:
                slim_params[pk] = raw_params[pk]
        creation_ctx = vd.get("vdisk_creation_context") or {}
        slim_creation_ctx = None
        if "replication_mode" in creation_ctx:
            slim_creation_ctx = {"replication_mode": creation_ctx.get("replication_mode")}

        # Whitelist leaf fields (no **vd dump) for smaller client payload.
        leaf = {
            "name": str(vid),
            "vdisk_id": vd.get("vdisk_id", vid),
            "value": primary_usage if primary_usage > 0 else 1,
            "real_bytes": primary_usage,
            "formatted_size": format_bytes(primary_usage),
            "display_source": "thick_prov_total_reserved_capacity_x_rf" if thick_raw > 0 else "curator_cli",
            "is_thick_prov_vdisk": thick_raw > 0,
            "thick_prov_raw_bytes": thick_raw,
            "thick_prov_vdisk_bytes": thick_scaled,
            "is_in_recycle_bin": vnode.is_in_recycle_bin,
            "is_snapshot": vnode.is_snapshot,
            "to_remove": to_remove,
            "is_to_remove": to_remove,
            "mapped_vm_name": vnode.vm_name,
            "mapped_vg_name": vnode.vg_name,
            "mapped_entity_name": group_name,
            "parent_vdisk_id": vnode.parent_vdisk_id,
            "children_vdisk_ids": children_ids,
            "chain_id": vd.get("chain_id") or vnode.chain_id,
            "parent_chain_id": vd.get("parent_chain_id"),
            "lineage_id": vd.get("lineage_id"),
            "vdisk_name": vd.get("vdisk_name"),
            "vdisk_uuid": vd.get("vdisk_uuid"),
            "nfs_file_name": vd.get("nfs_file_name"),
            "vdisk_size": vd.get("vdisk_size"),
            "container_id": vd.get("container_id"),
            "vdisk_type": vd.get("vdisk_type"),
            "mutability_state": vd.get("mutability_state"),
            "vdisk_creation_time_usecs": vd.get("vdisk_creation_time_usecs"),
            "creation_time_usecs": vd.get("creation_time_usecs"),
            "last_modification_time_usecs": vd.get("last_modification_time_usecs"),
            "vdisk_snapshot_time_usecs": vd.get("vdisk_snapshot_time_usecs"),
            "originating_vdisk_snapshot_time_usecs": vd.get("originating_vdisk_snapshot_time_usecs"),
            "time_to_live_usecs_hint": vd.get("time_to_live_usecs_hint"),
            "originating_cluster_id": vd.get("originating_cluster_id"),
            "originating_cluster_incarnation_id": vd.get("originating_cluster_incarnation_id"),
            "originating_vdisk_id": vd.get("originating_vdisk_id"),
            "snapshot_chain_id": vd.get("snapshot_chain_id"),
            "clone_source_vdisk_id": vd.get("clone_source_vdisk_id"),
            "closest_named_ancestor": vd.get("closest_named_ancestor"),
            "parent_nfs_file_name_hint": vd.get("parent_nfs_file_name_hint"),
            "may_be_parent": vd.get("may_be_parent"),
            "has_incomplete_ancestor": vd.get("has_incomplete_ancestor"),
            "shell_vdisk": vd.get("shell_vdisk"),
            "never_hosted": vd.get("never_hosted"),
            "has_complete_data": vd.get("has_complete_data"),
            "is_metadata_vdisk": vd.get("is_metadata_vdisk"),
            "root_of_removable_subtree": vd.get("root_of_removable_subtree"),
            "always_write_emap_extents": vd.get("always_write_emap_extents"),
            "avoid_vblock_copy_when_leaf": vd.get("avoid_vblock_copy_when_leaf"),
            "iscsi_multipath_protocol": vd.get("iscsi_multipath_protocol"),
            "snapshot_draining": vd.get("snapshot_draining"),
            "parent_draining": vd.get("parent_draining"),
            "clone_parent_draining": vd.get("clone_parent_draining"),
            "oplog_type": vd.get("oplog_type"),
            "data_log_id": vd.get("data_log_id"),
            "flush_log_id": vd.get("flush_log_id"),
            "last_updated_pithos_version": vd.get("last_updated_pithos_version"),
            "vdisk_snapshot_uuid": vd.get("vdisk_snapshot_uuid"),
            "pd_name": vd.get("pd_name"),
            "pd_type": vd.get("pd_type"),
            "params": slim_params or None,
            # Slim lineage_summary: role/root/depth only (no duplicated parent/children arrays).
            "lineage_summary": {
                "lineage_root_vdisk_id": lineage_root(vnode.vdisk_id),
                "depth_from_root": lineage_depth_from_root(vnode.vdisk_id),
                "lineage_role": lineage_role(vnode.vdisk_id),
            },
            # Quad metrics: raw curator logical usage (not RF/compression-scaled).
            "chain_stats": {
                "logical_exclusive": int(
                    getattr(chain_node, "logical_exclusive", 0)
                    or (chain_usage_map.get(str(vnode.chain_id or ""), {}) or {}).get("logical_exclusive", 0)
                    or 0
                ),
                "logical_live": int(chain_node.logical_live or 0),
                "logical_shared_clone": int(chain_node.logical_shared_clone or 0),
                "logical_exclusive_snapshot": int(chain_node.logical_exclusive_snapshot or 0),
                "physical_peg": int(chain_node.physical_peg or 0),
            },
            "shared_formula_source": chain_node.shared_formula_source,
            "shared_formula_terms": chain_node.shared_formula_terms,
        }
        if slim_creation_ctx is not None:
            leaf["vdisk_creation_context"] = slim_creation_ctx
        # Drop None-valued optional keys to shrink JSON further.
        return primary_usage, {k: v for k, v in leaf.items() if v is not None}

    container_nodes = []
    total_physical = 0
    container_graph_items = list(container_graphs.items())
    container_count = max(1, len(container_graph_items))
    for container_idx, (container_id, cg) in enumerate(container_graph_items):
        c = container_by_id.get(container_id, {})
        container_children = []
        c_total = 0
        drr = get_container_data_reduction_ratios(data_reduction_map, container_id)
        drr_eff = resolve_effective_drr_ratios(c, drr)
        compression_ratio = drr_eff["compression_ratio"]
        dedup_ratio = drr_eff["dedup_ratio"]
        erasure_coding_ratio = drr_eff["erasure_coding_ratio"]
        combined_drr_ratio = drr_eff["combined_drr_ratio"]

        # --- Stage 1: chain-only Shared Storage + VM/VG Exclusive Storage ---
        # Family Shared Clone = max(logical_shared_clone * RF / DRR) over family.
        # Exclusive = logical_exclusive * RF / DRR; mapped if exactly one live VM/VG owner.
        # DRR = compression × dedup × erasure_coding (ratio=1 when feature is off).
        def scale_chain_metric(raw_bytes):
            return int((int(raw_bytes or 0) * cg.replication_factor) / combined_drr_ratio)

        def _drr_term_fields():
            return {
                "replication_factor": cg.replication_factor,
                "compression_ratio": compression_ratio,
                "dedup_ratio": dedup_ratio,
                "erasure_coding_ratio": erasure_coding_ratio,
                "combined_drr_ratio": combined_drr_ratio,
                "compression_enabled": drr_eff["compression_enabled"],
                "dedup_enabled": drr_eff["dedup_enabled"],
                "erasure_coding_enabled": drr_eff["erasure_coding_enabled"],
            }

        def _member_chain_metrics(member_chain_ids):
            """Raw curator chain metrics per member (no RF/DRR scaling)."""
            out = {}
            for cid in member_chain_ids or []:
                cid = str(cid or "").strip()
                if not cid:
                    continue
                stats = chain_usage_map.get(cid, {}) or {}
                out[cid] = {
                    "logical_exclusive": int(stats.get("logical_exclusive", 0) or 0),
                    "logical_exclusive_snapshot": int(stats.get("logical_exclusive_snapshot", 0) or 0),
                    "logical_live": int(stats.get("logical_live", 0) or 0),
                    "logical_shared_clone": int(stats.get("logical_shared_clone", 0) or 0),
                }
            return out

        def _chain_snapshot_vdisk_count(chain_id):
            """Count Immutable / ImmutableSnapshot vdisks in a single chain."""
            cid = str(chain_id or "").strip()
            if not cid:
                return 0
            cnode = chain_nodes.get(cid)
            vids = list(getattr(cnode, "vdisk_ids", None) or []) if cnode else []
            count = 0
            for vid in vids:
                vnode = vdisk_nodes.get(str(vid))
                if vnode is not None and bool(getattr(vnode, "is_snapshot", False)):
                    count += 1
            return count

        def _family_max_clone(member_chain_ids):
            """max(logical_shared_clone * RF / DRR) across family members."""
            best_bytes = 0
            best_cid = ""
            best_clone = 0
            member_clones = {}
            for cid in member_chain_ids or []:
                cid = str(cid or "").strip()
                if not cid:
                    continue
                stats = chain_usage_map.get(cid, {}) or {}
                clone = int(stats.get("logical_shared_clone", 0) or 0)
                member_clones[cid] = clone
                sized = scale_chain_metric(clone)
                if sized > best_bytes or (sized == best_bytes and (not best_cid or cid < best_cid)):
                    best_bytes = sized
                    best_cid = cid
                    best_clone = clone
            return {
                "shared_bytes": best_bytes,
                "winning_chain_id": best_cid,
                "logical_shared_clone": best_clone,
                "member_clone_bytes": member_clones,
                "member_chain_metrics": _member_chain_metrics(member_chain_ids),
                **_drr_term_fields(),
            }

        def _chain_tree_for_cid(cid):
            want = str(cid or "").strip()
            if not want:
                return None
            for tree in cg.chain_trees:
                members = [str(c).strip() for c in (tree.member_chain_ids or []) if str(c).strip()]
                if want in members or want == str(tree.root_chain_id or "").strip():
                    return tree
            return None

        def _root_metrics_all_zero(root_cid):
            stats = chain_usage_map.get(str(root_cid), {}) or {}
            return (
                int(stats.get("logical_exclusive", 0) or 0) == 0
                and int(stats.get("logical_exclusive_snapshot", 0) or 0) == 0
                and int(stats.get("logical_live", 0) or 0) == 0
                and int(stats.get("logical_shared_clone", 0) or 0) == 0
            )

        def _live_owners_for_chain(chain_id):
            owners = set()
            chain_obj = chain_nodes.get(str(chain_id))
            if not chain_obj:
                return owners
            for vid in list(chain_obj.vdisk_ids or []):
                vnode = vdisk_nodes.get(str(vid))
                if not vnode or vnode.is_snapshot or vnode.is_in_recycle_bin:
                    continue
                ename = str(vnode.entity_name or "")
                if ename.startswith("VM: ") or ename.startswith("VG: "):
                    owners.add(ename)
            return owners

        def _chain_in_this_container(cid):
            chain_obj = chain_nodes.get(str(cid))
            if not chain_obj:
                return False
            vids = list(chain_obj.vdisk_ids or [])
            if not vids:
                return True
            for vid in vids:
                vnode = vdisk_nodes.get(str(vid))
                if vnode and str(vnode.container_id) == str(container_id):
                    return True
            return False

        def _nest_exclusive_vdisk_children(cid, chain_usage, owner_filter=None):
            """Display-only vdisk exclusives + residual under a chain exclusive block.

            Fill order: vdisk leaves first (curator exclusive), then one residual
            block for the remainder so ∑vdisk + residual == counted − recycle
            (max(chain_usage, thick_sum) minus recycle-bin exclusives moved to
            the container Recycle Bin block). Parent must omit `value` when
            children exist so d3.sum does not double-count.

            Returns (children, thick_sum, exclusive_sum, residual, recycle_sum).
            """
            children = []
            thick_sum = 0
            exclusive_sum = 0
            recycle_sum = 0
            chain_obj = chain_nodes.get(str(cid))
            if not chain_obj:
                return children, thick_sum, exclusive_sum, 0, 0

            for vid in list(chain_obj.vdisk_ids or []):
                vid = str(vid)
                vnode = vdisk_nodes.get(vid)
                if not vnode:
                    continue
                if str(vnode.container_id) != str(container_id):
                    continue
                curator_excl = int(vnode.exclusive_bytes or 0)
                # Recycle-bin exclusives fill the Recycle Bin block instead of residual.
                if vnode.is_in_recycle_bin:
                    if curator_excl > 0:
                        recycle_sum += curator_excl
                    continue
                ename = str(vnode.entity_name or "")
                if owner_filter is not None and ename != str(owner_filter):
                    # Keep Immutable / ImmutableSnapshot leaves under the nest so the
                    # chain timeline can list every snapshot (including exclusive=0).
                    if not vnode.is_snapshot:
                        continue

                _primary, leaf = _build_vdisk_leaf(
                    vid, vnode, ename or owner_filter or "Exclusive Storage", cg.replication_factor
                )
                thick_scaled = int(leaf.get("thick_prov_vdisk_bytes", 0) or 0)
                if thick_scaled > 0:
                    thick_sum += thick_scaled

                # Include every chain vdisk in Storage Hierarchy (even exclusive=0).
                # Zero exclusive omits treemap value so residual fill stays proportional.
                leaf["real_bytes"] = curator_excl
                leaf["formatted_size"] = format_bytes(curator_excl)
                leaf["display_source"] = "curator_cli"
                leaf["skip_from_container_rollup"] = True
                leaf["display_only"] = True
                leaf["nested_under_chain_exclusive"] = True
                leaf["include_in_aggregate"] = False
                if curator_excl > 0:
                    leaf["value"] = curator_excl
                    exclusive_sum += curator_excl
                else:
                    leaf.pop("value", None)
                children.append(leaf)

            def _vdisk_id_sort_key(node):
                raw = node.get("vdisk_id", node.get("name", 0))
                try:
                    return (0, int(raw))
                except (TypeError, ValueError):
                    return (1, str(raw))

            # Default order: vdisk id descending (largest id first); residual appended after.
            children.sort(key=_vdisk_id_sort_key, reverse=True)
            chain_usage_i = int(chain_usage or 0)
            counted = int(max(chain_usage_i, thick_sum))
            # Remainder after live/snap exclusives and recycle (moved to Recycle Bin).
            residual = int(max(0, counted - exclusive_sum - recycle_sum))
            if residual > 0:
                children.append({
                    "name": "Non-exclusive Usage",
                    "is_non_exclusive_usage_block": True,
                    "chain_id": cid,
                    "root_chain_id": cid,
                    "value": residual,
                    "real_bytes": residual,
                    "formatted_size": format_bytes(residual),
                    "skip_from_container_rollup": True,
                    "display_only": True,
                    "nested_under_chain_exclusive": True,
                    "include_in_aggregate": False,
                    "shared_formula_terms": {
                        "chain_usage_bytes": chain_usage_i,
                        "thick_sum_bytes": thick_sum,
                        "counted_bytes": counted,
                        "exclusive_sum": exclusive_sum,
                        "recycle_sum": recycle_sum,
                        "non_exclusive_bytes": residual,
                        **_drr_term_fields(),
                    },
                    "display_source": "counted_minus_vdisk_exclusives",
                    "container_name": cg.container_name,
                })
            return children, thick_sum, exclusive_sum, residual, recycle_sum

        family_shared_blocks = []
        shared_snapshot_blocks = []
        exclusive_by_owner = {}  # entity_name -> {chain_id: Exclusive Storage leaf}
        chain_usage_total = 0
        all_container_chains = set()

        progress.emit(
            7,
            f"Building Family Shared Clone tiles ({cg.container_name})",
            percent=70 + int(5 * container_idx / container_count),
        )
        for tree in cg.chain_trees:
            root_cid = str(tree.root_chain_id or "").strip()
            members = [str(c).strip() for c in (tree.member_chain_ids or []) if str(c).strip()]
            for cid in members:
                all_container_chains.add(cid)
            if not root_cid or not members:
                continue
            if chain_tree_family_all_to_remove(members):
                continue
            shared_info = _family_max_clone(members)
            shared_bytes = int(shared_info.get("shared_bytes", 0) or 0)
            if shared_bytes <= 0:
                continue

            lineage_id = str(
                getattr(tree, "lineage_id", None)
                or chain_to_lineage_id.get(root_cid)
                or ""
            ).strip()
            if _root_metrics_all_zero(root_cid):
                display_name = root_cid
                display_name_reason = "root_chain_all_zero_metrics"
            else:
                display_name = lineage_id or root_cid
                display_name_reason = "root_lineage_id" if lineage_id else "root_chain_id_fallback"

            winning_cid = str(shared_info.get("winning_chain_id") or root_cid)
            logical_shared_clone = int(shared_info.get("logical_shared_clone", 0) or 0)
            chain_parent_by_id = dict(getattr(tree, "chain_parent_by_id", None) or {})
            family_merge_source = getattr(tree, "family_merge_source", None)
            member_chain_metrics = shared_info.get("member_chain_metrics") or _member_chain_metrics(members)
            # Title second N: snapshots on the chain UUID shown (root), not the whole family.
            snapshot_vdisk_count = _chain_snapshot_vdisk_count(root_cid)
            # Keep member_chain_metrics only at top-level on the block (not nested in terms).
            formula_terms = {
                "logical_shared_clone": logical_shared_clone,
                "shared_storage_bytes": shared_bytes,
                "winning_chain_id": winning_cid,
                "snapshot_vdisk_count": snapshot_vdisk_count,
                "formula": "max(logical_shared_clone * RF / (compression * dedup * erasure_coding))",
                "display_name_reason": display_name_reason,
                **_drr_term_fields(),
            }
            family_shared_blocks.append({
                "name": display_name,
                "vdisk_id": None,
                "chain_id": root_cid,
                "root_chain_id": root_cid,
                "lineage_id": lineage_id or None,
                "chain_tree_id": tree.chain_tree_id,
                "member_chain_ids": tree.member_chain_ids,
                "member_chain_count": len(members),
                "snapshot_vdisk_count": snapshot_vdisk_count,
                "leaf_chain_ids": tree.leaf_chain_ids,
                "leaf_candidates": tree.leaf_candidates,
                "chain_parent_by_id": chain_parent_by_id,
                "family_merge_source": family_merge_source,
                "member_chain_metrics": member_chain_metrics,
                "selected_shared_chain_id": winning_cid,
                "selected_shared_bytes": shared_bytes,
                "is_family_shared_clone_block": True,
                "is_shared_clone_block": True,
                "is_shared_parent_vdisk": True,
                "is_shared_storage_block": True,
                "display_name_reason": display_name_reason,
                "value": shared_bytes if shared_bytes > 0 else 1,
                "real_bytes": shared_bytes,
                "aggregate_exclusive_bytes": shared_bytes,
                "shared_storage_bytes": shared_bytes,
                "shared_clone_usage_bytes": logical_shared_clone,
                **_drr_term_fields(),
                "shared_formula_source": "max_logical_shared_clone_x_rf_div_drr",
                "shared_formula_terms": formula_terms,
                "display_source": "max_logical_shared_clone_x_rf_div_drr",
                "formatted_size": format_bytes(shared_bytes),
                "container_name": cg.container_name,
                "children": [],
            })
            chain_usage_total += shared_bytes

        for vid in cg.vdisk_ids:
            vnode = vdisk_nodes.get(vid)
            if vnode and vnode.chain_id:
                all_container_chains.add(str(vnode.chain_id))

        nest_chain_ids = [cid for cid in sorted(all_container_chains) if _chain_in_this_container(cid)]
        nest_total = max(1, len(nest_chain_ids))
        for nest_idx, cid in enumerate(nest_chain_ids):
            # Step 8 spans 70→85 across containers; bump within each nest loop.
            nest_pct = 70 + int(15 * (container_idx + ((nest_idx + 1) / nest_total)) / container_count)
            if nest_idx == 0 or nest_idx + 1 == nest_total or (nest_idx + 1) % 25 == 0:
                progress.emit(
                    8,
                    f"Building exclusive nests ({cg.container_name}: {nest_idx + 1}/{nest_total})",
                    percent=min(85, nest_pct),
                )
            stats = chain_usage_map.get(cid, {}) or {}
            logical_exclusive = int(stats.get("logical_exclusive", 0) or 0)
            chain_usage = scale_chain_metric(logical_exclusive)
            lineage_id = str(chain_to_lineage_id.get(cid) or "").strip()
            owners = _live_owners_for_chain(cid)
            owner_filter = next(iter(owners)) if len(owners) == 1 else None
            nest_children, thick_sum, exclusive_sum, residual, recycle_sum = _nest_exclusive_vdisk_children(
                cid, chain_usage, owner_filter=owner_filter
            )
            counted = int(max(chain_usage, thick_sum))
            # Thick floor won max(chain_usage, thick_sum) → mark for Thick Provisioned legend.
            has_thick_provision = bool(thick_sum > chain_usage)
            # Recycle exclusives move to the Recycle Bin block; keep parent tile =
            # live/snap exclusives + residual (counted − recycle).
            block_bytes = int(max(0, counted - recycle_sum))
            if block_bytes <= 0 and not nest_children:
                continue
            formula_terms = {
                "logical_exclusive": logical_exclusive,
                "chain_usage_bytes": chain_usage,
                "thick_sum_bytes": thick_sum,
                "counted_bytes": counted,
                "exclusive_sum": exclusive_sum,
                "recycle_sum": recycle_sum,
                "non_exclusive_bytes": residual,
                "exclusive_storage_bytes": block_bytes,
                "has_thick_provision": has_thick_provision,
                "formula": "max(logical_exclusive * RF / (compression * dedup * erasure_coding), sum(thick_scaled))",
                **_drr_term_fields(),
            }
            chain_stats = {
                "logical_exclusive": logical_exclusive,
                "logical_live": int(stats.get("logical_live", 0) or 0),
                "logical_shared_clone": int(stats.get("logical_shared_clone", 0) or 0),
                "logical_exclusive_snapshot": int(stats.get("logical_exclusive_snapshot", 0) or 0),
                "physical_peg": int(stats.get("physical_peg", 0) or 0),
            }
            display_source = (
                "max_chain_usage_or_thick_sum"
                if has_thick_provision
                else "logical_exclusive_x_rf_div_drr"
            )
            fam_tree = _chain_tree_for_cid(cid)
            fam_members = (
                [str(c).strip() for c in (fam_tree.member_chain_ids or []) if str(c).strip()]
                if fam_tree else [cid]
            )
            if cid not in fam_members:
                fam_members = [cid] + fam_members
            fam_parent_map = dict(getattr(fam_tree, "chain_parent_by_id", None) or {}) if fam_tree else {}
            fam_root = str(getattr(fam_tree, "root_chain_id", None) or cid).strip() or cid
            # Raw logical metrics for inspector quad: excl / exclSnap / live / clone.
            # Keep metrics only at top-level on the block (not nested in formula_terms).
            member_chain_metrics = _member_chain_metrics(fam_members or [cid])
            # Title second N: snapshots on this chain only (not family-wide).
            snapshot_vdisk_count = _chain_snapshot_vdisk_count(cid)
            formula_terms = {
                **formula_terms,
                "snapshot_vdisk_count": snapshot_vdisk_count,
            }

            if len(owners) == 1:
                owner = next(iter(owners))
                block = {
                    "name": "Exclusive Storage",
                    "chain_id": cid,
                    "root_chain_id": fam_root or cid,
                    "lineage_id": lineage_id or None,
                    "is_mapped_exclusive_block": True,
                    "is_exclusive_storage_group": True,
                    "has_thick_provision": has_thick_provision,
                    "real_bytes": block_bytes,
                    "aggregate_exclusive_bytes": block_bytes,
                    "formatted_size": format_bytes(block_bytes),
                    "display_source": display_source,
                    "shared_formula_source": display_source,
                    "shared_formula_terms": formula_terms,
                    "chain_stats": chain_stats,
                    "member_chain_ids": fam_members,
                    "member_chain_count": len(fam_members or [cid]),
                    "snapshot_vdisk_count": snapshot_vdisk_count,
                    "chain_parent_by_id": fam_parent_map,
                    "member_chain_metrics": member_chain_metrics,
                    "family_merge_source": getattr(fam_tree, "family_merge_source", None) if fam_tree else None,
                    **_drr_term_fields(),
                    "container_name": cg.container_name,
                    "live_owners": sorted(owners),
                    "children": nest_children,
                }
                # Only leaf blocks set value. Nested parents must leave value unset
                # so d3.sum = ∑children (vdisks + residual) and tiles fill the parent.
                if not nest_children:
                    block["value"] = block_bytes if block_bytes > 0 else 1
                exclusive_by_owner.setdefault(owner, {})[cid] = block
            else:
                block = {
                    "name": cid,
                    "chain_id": cid,
                    "root_chain_id": fam_root,
                    "lineage_id": lineage_id or None,
                    "is_shared_snapshots_block": True,
                    "has_thick_provision": has_thick_provision,
                    "real_bytes": block_bytes,
                    "aggregate_exclusive_bytes": block_bytes,
                    "formatted_size": format_bytes(block_bytes),
                    "display_source": display_source,
                    "shared_formula_source": display_source,
                    "shared_formula_terms": formula_terms,
                    "chain_stats": chain_stats,
                    "member_chain_ids": fam_members,
                    "member_chain_count": len(fam_members or [cid]),
                    "snapshot_vdisk_count": snapshot_vdisk_count,
                    "chain_parent_by_id": fam_parent_map,
                    "member_chain_metrics": member_chain_metrics,
                    "family_merge_source": getattr(fam_tree, "family_merge_source", None) if fam_tree else None,
                    **_drr_term_fields(),
                    "container_name": cg.container_name,
                    "live_owner_count": len(owners),
                    "live_owners": sorted(owners),
                    "children": nest_children,
                }
                if not nest_children:
                    block["value"] = block_bytes if block_bytes > 0 else 1
                shared_snapshot_blocks.append(block)
            chain_usage_total += block_bytes

        shared_children = []
        family_shared_blocks.sort(key=lambda x: int(x.get("real_bytes", 0) or 0), reverse=True)
        family_shared_total = sum(int(n.get("real_bytes", 0) or 0) for n in family_shared_blocks)
        shared_children.extend(family_shared_blocks)

        shared_snapshot_blocks.sort(key=lambda x: int(x.get("real_bytes", 0) or 0), reverse=True)
        shared_snapshots_total = sum(int(n.get("real_bytes", 0) or 0) for n in shared_snapshot_blocks)
        if shared_snapshot_blocks:
            shared_children.append({
                "name": "Snapshots / Files",
                "is_shared_snapshots_group": True,
                "aggregate_exclusive_bytes": shared_snapshots_total,
                "formatted_size": format_bytes(shared_snapshots_total),
                "children": shared_snapshot_blocks,
            })

        shared_folder_total = family_shared_total + shared_snapshots_total
        if shared_children:
            container_children.append({
                "name": "Shared Storage",
                "is_shared_storage_group": True,
                "aggregate_exclusive_bytes": shared_folder_total,
                "formatted_size": format_bytes(shared_folder_total),
                "children": shared_children,
            })

        for owner in sorted(exclusive_by_owner.keys()):
            chains_map = exclusive_by_owner[owner]
            chain_nodes_out = []
            owner_total = 0
            for cid in sorted(chains_map.keys()):
                leaf = chains_map[cid]
                leaf_bytes = int(leaf.get("real_bytes", 0) or 0)
                owner_total += leaf_bytes
                # Promote Exclusive Storage onto the chain node so the treemap
                # shows one chain title (not a redundant "Exclusive Storage" band).
                promoted = dict(leaf)
                promoted["name"] = cid
                promoted["is_chain_exclusive_node"] = True
                promoted["aggregate_exclusive_bytes"] = leaf_bytes
                promoted["formatted_size"] = format_bytes(leaf_bytes)
                promoted["container_name"] = cg.container_name
                chain_nodes_out.append(promoted)
            if chain_nodes_out:
                owner_name = str(owner or "")
                container_children.append({
                    "name": owner_name,
                    "is_vm_group": owner_name.startswith("VM:"),
                    "is_vg_group": owner_name.startswith("VG:"),
                    "aggregate_exclusive_bytes": owner_total,
                    "formatted_size": format_bytes(owner_total),
                    "children": chain_nodes_out,
                })

        progress.emit(
            9,
            f"Building Recycle Bin, garbage, and reserve ({cg.container_name})",
            percent=85 + int(5 * (container_idx + 1) / container_count),
        )
        # Recycle Bin: in_recycle_bin vdisk exclusives (moved out of chain nests above).
        # These bytes ARE part of container totals (chain_usage_total += recycle_total).
        recycle_children = []
        recycle_total = 0
        recycle_vids = list(cg.entity_groups.get("Recycle Bin") or [])
        for vid in recycle_vids:
            vid = str(vid)
            vnode = vdisk_nodes.get(vid)
            if not vnode or not vnode.is_in_recycle_bin:
                continue
            if str(vnode.container_id) != str(container_id):
                continue
            _primary, leaf = _build_vdisk_leaf(vid, vnode, "Recycle Bin", cg.replication_factor)
            curator_excl = int(vnode.exclusive_bytes or 0)
            leaf["real_bytes"] = curator_excl
            leaf["formatted_size"] = format_bytes(curator_excl)
            leaf["display_source"] = "curator_cli"
            leaf["is_in_recycle_bin"] = True
            leaf["nested_under_recycle_bin"] = True
            leaf["include_in_aggregate"] = True
            leaf["skip_from_container_rollup"] = False
            leaf["display_only"] = False
            if curator_excl > 0:
                leaf["value"] = curator_excl
                recycle_total += curator_excl
            else:
                leaf.pop("value", None)
            recycle_children.append(leaf)

        def _recycle_vdisk_id_sort_key(node):
            raw = node.get("vdisk_id", node.get("name", 0))
            try:
                return (0, int(raw))
            except (TypeError, ValueError):
                return (1, str(raw))

        recycle_children.sort(key=_recycle_vdisk_id_sort_key, reverse=True)
        if recycle_children:
            recycle_block = {
                "name": "Recycle Bin",
                "is_recycle_bin_group": True,
                "aggregate_exclusive_bytes": recycle_total,
                "formatted_size": format_bytes(recycle_total),
                "real_bytes": recycle_total,
                "include_in_aggregate": True,
                "container_name": cg.container_name,
                "children": recycle_children,
            }
            # Parent omits value when children exist so d3.sum fills from vdisk tiles.
            if recycle_total <= 0:
                recycle_block["value"] = 1
            container_children.append(recycle_block)
            # Count Recycle Bin in container total (exclusives were removed from chain nests).
            chain_usage_total += recycle_total

        c_total = chain_usage_total
        shared_total = 0

        garbage_info = garbage_map.get(str(container_id), {}) or {}
        partial_extents_bytes = int(garbage_info.get("partial_extents_bytes", 0) or 0)
        total_garbage_bytes = int(garbage_info.get("total_garbage_wo_peg_bytes", 0) or 0)
        # Flat leaves (no wrapper folder): treemap has no title bar; tree has no expand folder.
        if partial_extents_bytes > 0:
            container_children.append({
                "name": "Partial Extents",
                "is_partial_extents_block": True,
                "container_id": container_id,
                "container_name": cg.container_name,
                "value": partial_extents_bytes,
                "real_bytes": partial_extents_bytes,
                "aggregate_exclusive_bytes": partial_extents_bytes,
                "formatted_size": format_bytes(partial_extents_bytes),
                "display_source": "curator_display_garbage_report",
            })
        if total_garbage_bytes > 0:
            container_children.append({
                "name": "Total Garbage w/o PEG",
                "is_total_garbage_block": True,
                "container_id": container_id,
                "container_name": cg.container_name,
                "value": total_garbage_bytes,
                "real_bytes": total_garbage_bytes,
                "aggregate_exclusive_bytes": total_garbage_bytes,
                "formatted_size": format_bytes(total_garbage_bytes),
                "display_source": "curator_display_garbage_report",
            })

        explicit_res_bytes = int(c.get("explicit_res_logical_bytes", 0) or 0)
        explicit_res_scaled_bytes = explicit_res_bytes * cg.replication_factor
        # c_total already includes Shared Storage nests + Recycle Bin.
        other_total = c_total + shared_total + partial_extents_bytes + total_garbage_bytes
        explicit_residual_bytes = explicit_res_scaled_bytes - other_total
        if explicit_residual_bytes > 0:
            container_children.append({
                "name": "Reserved Available Space",
                "aggregate_exclusive_bytes": explicit_residual_bytes,
                "formatted_size": format_bytes(explicit_residual_bytes),
                "children": [{
                    "name": "Reserved Available Space",
                    "is_explicit_reserve_block": True,
                    "container_name": cg.container_name,
                    "value": explicit_residual_bytes,
                    "real_bytes": explicit_residual_bytes,
                    "raw_explicit_reserve_bytes": explicit_res_bytes,
                    "scaled_explicit_reserve_bytes": explicit_res_scaled_bytes,
                    "other_container_total_bytes": other_total,
                    "formula": "reserved_available_space_equals_explicit_res_logical_x_rf_minus_all_container_usage",
                    "scaled_by_replication_factor": True,
                    "display_source": "ncli_container_logical_residual",
                    "formatted_size": format_bytes(explicit_residual_bytes),
                }]
            })

        c_total_with_shared = other_total + max(0, explicit_residual_bytes)
        total_physical += c_total_with_shared
        container_children.sort(key=lambda g: (-int(g.get("aggregate_exclusive_bytes", 0) or 0), str(g.get("name", ""))))
        drr_techniques = get_container_data_reduction_techniques(data_reduction_map, container_id)
        container_nodes.append({
            "name": cg.container_name,
            "container_id": container_id,
            "container_id_full": c.get("id_full"),
            "container_uuid": c.get("uuid"),
            "container_vdisk_count": len(cg.vdisk_ids),
            "aggregate_exclusive_bytes": c_total_with_shared,
            "formatted_size": format_bytes(c_total_with_shared),
            "storage_pool_id": c.get("storage_pool_id"),
            "storage_pool_uuid": c.get("storage_pool_uuid"),
            "container_used_space_physical": c.get("used_space_physical"),
            "container_used_space_physical_bytes": c.get("used_space_physical_bytes", 0),
            "container_free_space_physical": c.get("free_space_physical"),
            "container_free_space_physical_bytes": c.get("free_space_physical_bytes", 0),
            "container_max_capacity_physical": c.get("max_capacity_physical"),
            "container_max_capacity_physical_bytes": c.get("max_capacity_physical_bytes", 0),
            "container_used_by_others_physical": c.get("used_by_others_physical"),
            "container_used_by_others_physical_bytes": c.get("used_by_others_physical_bytes", 0),
            "explicit_res_logical": c.get("explicit_res_logical"),
            "explicit_res_logical_bytes": explicit_res_bytes,
            "explicit_res_logical_scaled_bytes": explicit_res_scaled_bytes,
            "explicit_res_logical_residual_bytes": max(0, explicit_residual_bytes),
            "thick_prov_logical": c.get("thick_prov_logical"),
            "thick_prov_logical_bytes": c.get("thick_prov_logical_bytes", 0),
            "replication_factor": cg.replication_factor,
            "oplog_replication_factor": c.get("oplog_replication_factor"),
            "nfs_whitelist_inherited": c.get("nfs_whitelist_inherited"),
            "container_nfs_whitelist": c.get("container_nfs_whitelist"),
            "vstore_names": c.get("vstore_names"),
            "random_io_pri_order": c.get("random_io_pri_order"),
            "sequential_io_pri_order": c.get("sequential_io_pri_order"),
            "compression": c.get("compression"),
            "compression_delay": c.get("compression_delay"),
            "fingerprint_on_write": c.get("fingerprint_on_write"),
            "on_disk_dedup": c.get("on_disk_dedup"),
            "erasure_code": c.get("erasure_code"),
            "placement_policy_name": c.get("placement_policy_name"),
            "software_encryption": c.get("software_encryption"),
            "dataReductionRatios": drr,
            "dataReductionReport": drr_techniques,
            # entity_groups omitted: unused by client; saves large id lists per container.
            "chain_trees": [t.__dict__ for t in cg.chain_trees],
            "children": container_children,
        })

    progress.emit(10, "Assembling storage pool treemap JSON")
    container_nodes.sort(key=lambda x: int(x.get("aggregate_exclusive_bytes", 0) or 0), reverse=True)
    sp_capacity = sp_info.get("capacity_bytes", 0) or sp_info.get("used_bytes", 0)
    sp_used = sp_info.get("used_bytes", total_physical)
    sp_free = sp_info.get("free_bytes", max(sp_capacity - sp_used, 0))

    # Raw discovery totals from live/offline collector (vdisk_config_printer),
    # with fallback to unique ids parsed from the log when timing is absent.
    parsed_chain_ids = {
        str(vd.get("chain_id") or "").strip()
        for vd in vdisks
        if str(vd.get("chain_id") or "").strip()
    }
    try:
        raw_vdisk_count = int(collector_timing.get("vdisk_count") or 0)
    except (TypeError, ValueError):
        raw_vdisk_count = 0
    try:
        raw_chain_count = int(collector_timing.get("chain_count") or 0)
    except (TypeError, ValueError):
        raw_chain_count = 0
    if raw_vdisk_count <= 0:
        raw_vdisk_count = len(vdisk_by_id)
    if raw_chain_count <= 0:
        raw_chain_count = len(parsed_chain_ids)
    collector_timing["vdisk_count"] = raw_vdisk_count
    collector_timing["chain_count"] = raw_chain_count

    return {
        "status": "success",
        "collector_timing": collector_timing,
        "model_version": "chain_v2",
        "tree": {
            "name": f"Storage Pool: {sp_info.get('name', 'Nutanix_SP')}",
            "formatted_size": format_bytes(sp_capacity),
            "raw_vdisk_count": raw_vdisk_count,
            "raw_chain_count": raw_chain_count,
            "children": [
                {
                    "name": f"Used Space ({format_bytes(sp_used)})",
                    "formatted_size": format_bytes(sp_used),
                    "raw_vdisk_count": raw_vdisk_count,
                    "raw_chain_count": raw_chain_count,
                    "children": container_nodes
                },
                {
                    "name": f"Free Space ({format_bytes(sp_free)})",
                    "value": sp_free,
                    "is_free": True,
                    "formatted_size": format_bytes(sp_free)
                }
            ]
        }
    }


def process_raw_logs(raw_output: str, run_id: str = "run-unknown", progress_callback=None):
    progress = ProcessProgress(progress_callback, phase="process")
    progress.emit(1, "Extracting log sections")
    sections = extract_log_sections(raw_output)
    if sections.get("===CURATOR_START===") and sections.get("===VDISK_CFG_START==="):
        return process_container_chain_graph_logs(sections, progress_callback=progress_callback)

    vdisk_log = sections.get("===VDISK_CFG_START===", "")
    curator_chain_log = sections.get("===CURATOR_CHAIN_USAGE_START===", "")
    snapshot_chain_ids_log = sections.get("===SNAPSHOT_TREE_CHAIN_IDS_START===", "")
    
    if not vdisk_log or "vdisk_id:" not in vdisk_log:
        raise Exception("No VDisk configuration entries found in CVM output.")

    vdisks = parse_vdisk_configure_printer(vdisk_log)
    chain_usage_map = parse_curator_chain_usage(curator_chain_log) if curator_chain_log else {}
    explicit_chain_vdisks = parse_snapshot_tree_chain_ids(snapshot_chain_ids_log) if snapshot_chain_ids_log else {}
    usage_map = parse_curator_usage(sections.get("===CURATOR_START===", ""))
    chain_map = parse_snapshot_tree_printer(sections.get("===SNAPSHOT_TREE_START===", ""))
    vms = parse_ncli_vms(sections.get("===NCLI_VM_START===", ""))
    vgs = parse_ncli_volume_groups(sections.get("===NCLI_VG_START===", ""))
    ctr_map = parse_ncli_containers(sections.get("===NCLI_CTR_START===", ""))
    ctr_name_to_id = {v: k for k, v in ctr_map.items()}
    sp_info = parse_ncli_storage_pool(sections.get("===NCLI_SP_START===", ""))
    garbage_map = parse_curator_garbage_report(sections.get("===CURATOR_GARBAGE_START===", ""))


    disk_uuid_to_vg = {}
    for vg_uuid, vg in vgs.items():
        for disk_uuid in vg.get("disk_uuids", []):
            disk_uuid_to_vg[disk_uuid] = vg["name"]

    vdisk_to_vm = {}
    for vm_key, vm_data in vms.items():
        vm_name = vm_data["name"]
        vm_uuid = vm_data.get("uuid")
        if vm_uuid: vdisk_to_vm[vm_uuid] = vm_name
        for vdisk_str in vm_data.get("vdisks", []):
            clean_vdisk = vdisk_str.split("::")[-1].strip()
            if clean_vdisk: vdisk_to_vm[clean_vdisk] = vm_name

    vdisk_to_chain = {vd.get("vdisk_id"): vd.get("chain_id") for vd in vdisks if vd.get("chain_id")}
    for vd in vdisks:
        if vd.get("chain_id") and not vd.get("parent_chain_id"):
            parent_vid = vd.get("parent_vdisk_id") or vd.get("clone_source_vdisk_id")
            if parent_vid and parent_vid in vdisk_to_chain:
                resolved_pcid = vdisk_to_chain[parent_vid]
                if resolved_pcid != vd.get("chain_id"):
                    vd["parent_chain_id"] = resolved_pcid

    vdisk_map = {vd.get("vdisk_id"): vd for vd in vdisks}

    # --- STEP 1: Build Core Chain Logic & Properties ---
    chains = {}
    
    for cid, v_ids in explicit_chain_vdisks.items():
        chains[cid] = {
            "chain_id": cid,
            "isChildren": False,
            "isParent": False,
            "parent_chain_id": None,
            "children_chain_ids": [],
            "vdisk_ids": list(v_ids),
            "isCalculated": False,
            "container_id": None
        }

    for vd in vdisks:
        cid = vd.get("chain_id")
        vid = vd.get("vdisk_id")
        if cid:
            if cid not in chains:
                chains[cid] = {
                    "chain_id": cid, "isChildren": False, "isParent": False, 
                    "parent_chain_id": None, "children_chain_ids": [], 
                    "vdisk_ids": [], "isCalculated": False, "container_id": None
                }
            if vid not in chains[cid]["vdisk_ids"]:
                chains[cid]["vdisk_ids"].append(vid)

    for cid, c_node in list(chains.items()):
        for vid in c_node["vdisk_ids"]:
            vd = vdisk_map.get(vid)
            if vd:
                if not c_node["container_id"]:
                    c_node["container_id"] = vd.get("container_id", "Unknown")
                    
                pcid = vd.get("parent_chain_id")
                if pcid:
                    c_node["isChildren"] = True
                    c_node["parent_chain_id"] = pcid
                    
                    if pcid not in chains:
                        chains[pcid] = {
                            "chain_id": pcid, "isChildren": False, "isParent": False, 
                            "parent_chain_id": None, "children_chain_ids": [], 
                            "vdisk_ids": [], "isCalculated": False, "container_id": vd.get("container_id", "Unknown")
                        }
                    
                    chains[pcid]["isParent"] = True
                    if cid not in chains[pcid]["children_chain_ids"]:
                        chains[pcid]["children_chain_ids"].append(cid)


    # --- STEP 2: Shared Clone Calculation Algorithm ---
    container_shared_nodes = {}
    shared_family_vdisks = set()
    shared_family_chain_ids = set()
    
    for cid, c_node in chains.items():
        stats = chain_usage_map.get(cid, {})
        logical_live = int(stats.get("logical_live", 0) or 0)
        logical_clone = stats.get("logical_shared_clone", 0)
        physical_peg = stats.get("physical_peg", 0)
        chain_vdisks = set(c_node.get("vdisk_ids", []))
        exclusive_sum = sum(int(usage_map.get(str(vd_id), 0) or 0) for vd_id in chain_vdisks)
        if logical_clone > 0:
            shared_size = int(logical_clone or 0)
            shared_formula_source = "curator_logical_shared_clone"
        elif len(chain_vdisks) <= 1:
            shared_size = 0
            shared_formula_source = "single_vdisk_zero_clone_no_shared"
        else:
            shared_size = 0
            shared_formula_source = "zero_clone_no_shared"
        if shared_size <= 0:
            continue

        shared_family_chain_ids.add(cid)
        shared_family_vdisks.update(chain_vdisks)

        c_id = c_node.get("container_id") or "Unknown"
        c_name = ctr_map.get(str(c_id), f"Container-{c_id}")
        if c_name not in container_shared_nodes:
            container_shared_nodes[c_name] = []
        is_rootless_chain = (not bool(c_node.get("parent_chain_id"))) and (
            shared_formula_source == "snapshot_chain_live2_peg_minus_exclusive_sum"
        )

        container_shared_nodes[c_name].append({
            "name": f"Chain: {cid}",
            "chain_id": cid,
            "is_shared_clone_block": True,
            "is_dummy_lineage_root": is_rootless_chain,
            "value": shared_size,
            "physical_size": shared_size,
            "logical_clone_bytes": logical_clone,
            "logical_live_bytes": logical_live,
            "total_physical_peg_bytes": physical_peg,
            "shared_formula_source": shared_formula_source,
            "shared_formula_terms": {
                "logical_live": logical_live,
                "logical_shared_clone": int(logical_clone or 0),
                "physical_peg": int(physical_peg or 0),
                "exclusive_sum": int(exclusive_sum),
            },
            "formatted_size": format_bytes(shared_size),
            "formatted_logical_clone": format_bytes(logical_clone),
            "formatted_logical_live": format_bytes(logical_live),
            "formatted_total_peg": format_bytes(physical_peg),
            "vdisk_ids": sorted(list(chain_vdisks))
        })

    # --- STEP 3: Exclusive VDisk Usage Calculation ---
    container_tree = {}
    NOMINAL_LAYOUT_BYTES = 10 * 1024 * 1024

    for vd in vdisks:
        cont_id = vd.get("container_id", "Unknown")
        c_name = ctr_map.get(str(cont_id), f"Container-{cont_id}")
        
        vdisk_id = vd.get("vdisk_id")
        owner_vm_id = vd.get("owner_id")
        vdisk_name = vd.get("vdisk_name", "")
        nfs_file_name = vd.get("nfs_file_name", "")
        is_to_remove = bool(vd.get("to_remove", False))
        is_in_recycle_bin = bool(vd.get("in_recycle_bin", False))
        is_snapshot = "Immutable" in vd.get("mutability_state", "")

        mapped_vm = None
        if owner_vm_id and owner_vm_id in vdisk_to_vm: mapped_vm = vdisk_to_vm[owner_vm_id]
        elif owner_vm_id and owner_vm_id in vms: mapped_vm = vms[owner_vm_id]["name"]
        elif vdisk_name and vdisk_name in vdisk_to_vm: mapped_vm = vdisk_to_vm[vdisk_name]
        elif vdisk_id and str(vdisk_id) in vdisk_to_vm: mapped_vm = vdisk_to_vm[str(vdisk_id)]
        else:
            for vm_uuid_key, vm_data in vms.items():
                for v_str in vm_data.get("vdisks", []):
                    if (vdisk_name and vdisk_name in v_str) or (vdisk_id and str(vdisk_id) in v_str):
                        mapped_vm = vm_data["name"]
                        break
                if mapped_vm: break

        mapped_vg = None
        vg_resolution_method = None
        vdisk_uuid = str(vd.get("vdisk_uuid") or "").strip()
        if vdisk_uuid and vdisk_uuid in disk_uuid_to_vg:
            mapped_vg = disk_uuid_to_vg[vdisk_uuid]
            vg_resolution_method = "vdisk_uuid"
        elif nfs_file_name in disk_uuid_to_vg:
            mapped_vg = disk_uuid_to_vg[nfs_file_name]
            vg_resolution_method = "nfs_file_name_uuid"

        if is_in_recycle_bin:
            mapped_entity = "Recycle Bin"
        elif is_snapshot:
            mapped_entity = "Snapshots"
        elif mapped_vm:
            mapped_entity = f"VM: {mapped_vm}"
        elif mapped_vg:
            mapped_entity = f"VG: {mapped_vg}"
        else:
            mapped_entity = "Other VDisks"

        if c_name not in container_tree:
            container_tree[c_name] = {}
        if mapped_entity not in container_tree[c_name]:
            container_tree[c_name][mapped_entity] = []

        exclusive_bytes = usage_map.get(str(vdisk_id), 0)
        node_data = vd.copy()
        node_data.update({
            "name": f"VDisk-{vdisk_id}" + (" (To Remove)" if is_to_remove else ""),
            "chain_info": chain_map.get(str(vdisk_id), []),
            "value": exclusive_bytes if exclusive_bytes > 0 else NOMINAL_LAYOUT_BYTES,
            "real_bytes": exclusive_bytes,
            "formatted_size": format_bytes(exclusive_bytes),
            "is_in_recycle_bin": is_in_recycle_bin,
            "mapped_vm_name": mapped_vm,
            "mapped_vg_name": mapped_vg,
            "mapped_entity_name": mapped_entity,
            "vg_resolution_method": vg_resolution_method,
        })
        container_tree[c_name][mapped_entity].append(node_data)

    # --- STEP 4: Aggregate Final JSON Payload ---
    container_nodes = []
    all_c_names = set(container_tree.keys()).union(container_shared_nodes.keys())

    for c_name in all_c_names:
        entities = container_tree.get(c_name, {})
        c_total_exclusive = 0
        container_vdisk_ids = set()
        
        shared_clone_blocks = container_shared_nodes.get(c_name, [])
        if shared_clone_blocks:
            entities["Shared Clones"] = shared_clone_blocks

        c_id = ctr_name_to_id.get(c_name)
        garbage_info = garbage_map.get(str(c_id), {}) or {} if c_id is not None else {}
        partial_extents_bytes = int(garbage_info.get("partial_extents_bytes", 0) or 0)
        total_garbage_bytes = int(garbage_info.get("total_garbage_wo_peg_bytes", 0) or 0)
        if partial_extents_bytes > 0:
            entities["Partial Extents"] = [{
                "name": "Partial Extents",
                "is_partial_extents_block": True,
                "container_id": c_id,
                "container_name": c_name,
                "value": partial_extents_bytes,
                "real_bytes": partial_extents_bytes,
                "formatted_size": format_bytes(partial_extents_bytes),
                "display_source": "curator_display_garbage_report",
            }]
        if total_garbage_bytes > 0:
            entities["Total Garbage w/o PEG"] = [{
                "name": "Total Garbage w/o PEG",
                "is_total_garbage_block": True,
                "container_id": c_id,
                "container_name": c_name,
                "value": total_garbage_bytes,
                "real_bytes": total_garbage_bytes,
                "formatted_size": format_bytes(total_garbage_bytes),
                "display_source": "curator_display_garbage_report",
            }]

        e_nodes = []
        for e_name, v_list in entities.items():
            if e_name == "Shared Clones":
                e_exclusive = sum(node["physical_size"] for node in v_list)
            else:
                e_exclusive = sum(v.get("real_bytes", 0) for v in v_list)
                for v in v_list:
                    vid = v.get("vdisk_id")
                    if vid is not None and str(vid).strip():
                        container_vdisk_ids.add(str(vid))

            c_total_exclusive += e_exclusive
            # Flat leaves for Partial Extents / Total Garbage (no folder wrapper).
            if e_name in ("Partial Extents", "Total Garbage w/o PEG") and len(v_list) == 1:
                leaf = dict(v_list[0])
                leaf["aggregate_exclusive_bytes"] = e_exclusive
                leaf["formatted_size"] = format_bytes(e_exclusive)
                leaf.pop("children", None)
                e_nodes.append(leaf)
            else:
                e_nodes.append({
                    "name": e_name,
                    "aggregate_exclusive_bytes": e_exclusive,
                    "formatted_size": format_bytes(e_exclusive),
                    "children": v_list
                })
        e_nodes.sort(
            key=lambda g: (
                -int(g.get("aggregate_exclusive_bytes", 0) or 0),
                str(g.get("name", ""))
            )
        )

        container_nodes.append({
            "name": c_name,
            "container_id": ctr_name_to_id.get(c_name),
            "container_vdisk_count": len(container_vdisk_ids),
            "aggregate_exclusive_bytes": c_total_exclusive,
            "formatted_size": format_bytes(c_total_exclusive),
            "children": e_nodes
        })

    sp_capacity = sp_info.get("capacity_bytes", 0)
    sp_used = sp_info.get("used_bytes", 0)
    sp_free = sp_info.get("free_bytes", 0)

    if sp_capacity == 0:
        sp_capacity = sp_used

    collector_timing = {}
    try:
        collector_timing = json.loads(sections.get("===COLLECTOR_TIMING_START===", "") or "{}")
    except Exception:
        collector_timing = {}
    return {
        "status": "success", 
        "collector_timing": collector_timing,
        "tree": {
            "name": f"Storage Pool: {sp_info.get('name', 'Nutanix_SP')}",
            "formatted_size": format_bytes(sp_capacity),
            "children": [
                {
                    "name": f"Used Space ({format_bytes(sp_used)})",
                    "formatted_size": format_bytes(sp_used),
                    "children": container_nodes
                },
                {
                    "name": f"Free Space ({format_bytes(sp_free)})",
                    "value": sp_free,
                    "is_free": True,
                    "formatted_size": format_bytes(sp_free)
                }
            ]
        }
    }

@app.get("/")
def read_root():
    index_path = os.path.join(STATIC_DIR, "index.html")
    if not os.path.exists(index_path):
        raise HTTPException(status_code=404, detail="index.html not found in static directory.")
    return FileResponse(index_path)


@app.get("/goaccess")
@app.get("/goaccess/")
def read_goaccess_report():
    report_path = os.path.join(LOG_DIR, "goaccess.html")
    exists = os.path.exists(report_path)
    size = os.path.getsize(report_path) if exists else 0
    if not exists or size <= 0:
        raise HTTPException(status_code=503, detail="GoAccess report is not ready yet.")
    return FileResponse(report_path, media_type="text/html")


@app.get("/api/offline-script")
def download_offline_script():
    script_path = os.path.join(PROJECT_ROOT, "collect_offline_log.py")
    if not os.path.exists(script_path):
        raise HTTPException(status_code=404, detail=f"Offline script not found at '{script_path}'.")
    return FileResponse(
        script_path,
        media_type="text/x-python",
        filename="vdisk_sniffer.py",
    )

@app.post("/api/scan")
def scan_cvm(req: ScanRequest):
    try:
        collector = CVMCollector(host=req.cvm_ip, username=req.username, password=req.password)
        raw_output = collector.fetch_all_cvm_data(max_vdisks=req.max_vdisks)
        persist_raw_cvm_output(raw_output)
        return process_raw_logs(raw_output, run_id="live-ssh")
    except Exception as e:
        logger.error(f"SSH Scan failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/scan/start")
def scan_cvm_start(req: ScanRequest):
    _cleanup_expired_scan_jobs()
    scan_id = str(uuid.uuid4())
    now = time.time()
    with scan_jobs_lock:
        scan_jobs[scan_id] = {
            "scan_id": scan_id,
            "status": "queued",
            "created_at": now,
            "updated_at": now,
            "events": [],
            "next_seq": 1,
            "result": None,
            "error": None,
        }
    _publish_scan_event(scan_id, "status", {"message": "Scan queued."})
    worker = threading.Thread(target=_run_scan_job, args=(scan_id, req), daemon=True)
    worker.start()
    return {"scan_id": scan_id}


@app.get("/api/scan/events/{scan_id}")
def scan_cvm_events(scan_id: str):
    _cleanup_expired_scan_jobs()
    with scan_jobs_lock:
        if scan_id not in scan_jobs:
            raise HTTPException(status_code=404, detail="scan_id not found or expired")

    def event_stream():
        last_seq = 0
        while True:
            payloads = []
            done = False
            with scan_jobs_lock:
                job = scan_jobs.get(scan_id)
                if not job:
                    break
                payloads = [e for e in job.get("events", []) if int(e.get("seq", 0)) > last_seq]
                status = job.get("status")
                error = job.get("error")
                if payloads:
                    last_seq = max(int(e.get("seq", 0)) for e in payloads)
                done = status in ("done", "error")
            for payload in payloads:
                evt = payload.get("event", "status")
                body = json.dumps(payload, ensure_ascii=True)
                yield f"event: {evt}\ndata: {body}\n\n"
            if done:
                break
            time.sleep(SCAN_EVENT_POLL_SEC)

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@app.get("/api/scan/result/{scan_id}")
def scan_cvm_result(scan_id: str):
    _cleanup_expired_scan_jobs()
    with scan_jobs_lock:
        job = scan_jobs.get(scan_id)
        if not job:
            raise HTTPException(status_code=404, detail="scan_id not found or expired")
        status = job.get("status")
        if status == "done":
            return job.get("result")
        if status == "error":
            raise HTTPException(status_code=500, detail=job.get("error") or "scan failed")
        return {"status": status}

def _run_upload_job(job_id: str, raw_text: str, filename: str):
    with scan_jobs_lock:
        job = scan_jobs.get(job_id)
        if not job:
            return
        job["status"] = "running"
        job["updated_at"] = time.time()
    try:
        _publish_scan_event(job_id, "status", {
            "phase": "process",
            "percent": 0,
            "message": f"Processing offline log ({filename})…",
        })

        def _on_process_progress(**kwargs):
            _publish_process_progress(job_id, **kwargs)

        result = process_raw_logs(
            raw_text,
            run_id=f"offline-job:{filename}",
            progress_callback=_on_process_progress,
        )
        with scan_jobs_lock:
            job = scan_jobs.get(job_id)
            if not job:
                return
            job["result"] = result
            job["status"] = "done"
            job["updated_at"] = time.time()
        _publish_scan_event(job_id, "done", {
            "message": "Offline log processing completed.",
            "phase": "process",
            "percent": 92,
        })
    except Exception as e:
        logger.error(f"Offline upload job failed: {str(e)}")
        with scan_jobs_lock:
            job = scan_jobs.get(job_id)
            if job:
                job["status"] = "error"
                job["error"] = str(e)
                job["updated_at"] = time.time()
        _publish_scan_event(job_id, "error", {"message": str(e)})


@app.post("/api/upload/start")
async def upload_offline_log_start(file: UploadFile = File(...)):
    _cleanup_expired_scan_jobs()
    filename = file.filename or "offline.log"
    try:
        contents = await file.read()
        raw_text = decode_uploaded_log_bytes(contents, filename)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to read upload: {e}")

    job_id = str(uuid.uuid4())
    now = time.time()
    with scan_jobs_lock:
        scan_jobs[job_id] = {
            "scan_id": job_id,
            "job_type": "upload",
            "status": "queued",
            "created_at": now,
            "updated_at": now,
            "events": [],
            "next_seq": 1,
            "result": None,
            "error": None,
            "filename": filename,
        }
    _publish_scan_event(job_id, "status", {"message": "Upload queued.", "phase": "process", "percent": 0})
    worker = threading.Thread(
        target=_run_upload_job,
        args=(job_id, raw_text, filename),
        daemon=True,
    )
    worker.start()
    return {"job_id": job_id, "scan_id": job_id}


@app.get("/api/upload/events/{job_id}")
def upload_offline_events(job_id: str):
    return scan_cvm_events(job_id)


@app.get("/api/upload/result/{job_id}")
def upload_offline_result(job_id: str):
    return scan_cvm_result(job_id)


@app.post("/api/upload")
async def upload_offline_log(file: UploadFile = File(...)):
    """Sync fallback (no SSE). Prefer /api/upload/start for progress UI."""
    try:
        contents = await file.read()
        raw_text = decode_uploaded_log_bytes(contents, file.filename or "")
        return process_raw_logs(raw_text, run_id=f"offline-single:{file.filename}")
    except Exception as e:
        logger.error(f"File upload failed: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to process offline file: {str(e)}")

