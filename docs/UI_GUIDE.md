# Nutanix Storage Sniffer — User Interface Guide

A practical guide for new users. Open the app at `http://<host>:8000`.

---

## 1. What this tool is for

Storage Sniffer visualizes how space is used on a Nutanix storage pool: containers, VMs/VGs, live vdisks, snapshots, shared clone storage, exclusive chain usage, recycle bin, and related garbage/reserve blocks.

You explore three linked views:

| Area | Role |
|------|------|
| **Treemap** (right) | Space-proportional map of storage |
| **Storage Hierarchy** (left top) | Tree navigation of the same model |
| **Inspector** (left middle) | Details for the selected object |

---

## 2. Screen layout

```
┌─ Header: title · Live CVM / Offline · Analyze ─────────────────────────┐
├─ Sidebar ──┬─ Treemap ────────────────────────────────────────────────┤
│ Hierarchy  │ Breadcrumbs · Search · Zoom · Reset View                 │
│────────────│                                                           │
│ Inspector  │                    Treemap canvas                         │
│────────────│                                                           │
│ Legend     │                                                           │
└────────────┴───────────────────────────────────────────────────────────┘
```

- **Hamburger** (top-left): show/hide the sidebar
- **Vertical bar** between sidebar and treemap: drag to resize width
- **Amber bar** between Hierarchy and Inspector: drag to resize those sections

---

## 3. Loading data

### 3.1 Live CVM

1. Select **Live CVM**.
2. Enter **CVM IP**, **Username** (default `nutanix`), **Password**.
3. Optional **max** field: abort if unique vdisks exceed this count (default **200000**; **0** = unlimited).
4. Click **Analyze**.

Progress shows in the overlay (collect + process). When finished, hierarchy and treemap populate.

### 3.2 Offline Mode

1. Select **Offline Mode**.
2. **↓ script** — download the collector script (`vdisk_sniffer.py` / `collect_offline_log.py`).
3. Run it on a CVM (examples):

```bash
python collect_offline_log.py
# optional:
FAST_MODE=1 python collect_offline_log.py
python collect_offline_log.py --max-vdisks 200000
```

4. Upload the produced `vdisk_sniffer_offline.log.gz` (plain `.log` / `.txt` still accepted).
5. Click **Analyze**.

**Guardrail:** if `vdisk_config_printer` returns more unique vdisks than the limit, collection stops before curator batching. Raise `--max-vdisks` / `MAX_VDISKS` only after consulting STL when needed.

---

## 4. Treemap (main canvas)

Tiles are sized by storage usage. Larger area ≈ more space.

### 4.1 Click and inspect

| Action | Result |
|--------|--------|
| **Single-click** a tile | Opens details in **Inspector**; highlights selection |
| **Hover** entity tiles | Floating tooltip; white **Hover** border |
| **Double-click** a folder/title | Drill into that hierarchy level (treemap “zoom into node”) |
| **Hover** Storage Hierarchy entity rows | Same floating tooltip as treemap + white border on matching tile |
| **Hover** Inspector chain rows | White border on the matching treemap tile |

### 4.2 Snapshot timeline bar chart

When you **drill into** any of these levels, a switch appears on the **far right of the title** (if the view contains Immutable snapshots):

- **Used Space**
- **Container**
- **Shared Storage**
- **Snapshots / Files**
- **VM:** / **VG:**
- **Chain** Exclusive Storage / Shared Snapshots block

| Action | Result |
|--------|--------|
| Click switch | Flip between **treemap** and a **timeline bar chart** of descendant snapshots |
| Bars shown | Only `Immutable` / `ImmutableSnapshot` vdisks under the current node (including exclusive = 0) |
| Bar height | Exclusive usage; **stacked** when multiple snapshots share the current time slot |
| Time slots | Adapt with zoom: **month → week → day → hour → minute** (finest = 1 minute) |
| Y-axis | Rescales to the tallest **in-view** bar/stack as you zoom or pan |
| Stack vs break-down | Same slot → stacked segments (column total = sum); finer zoom → separate columns |
| Scroll / drag (bar mode) | Zoom / pan the time axis (down to a 1-minute window) |
| Timeline overview bar | After zoom-in: track = full time span; **dots** mark bar/slot positions; **hover** reveals a handle for the visible window (drag / click / wheel to pan) |
| Hover a segment | Same floating tooltip as hovering that vdisk tile |
| Drill back up (leave the host level) | Automatically returns to **treemap** mode |

### 4.3 Camera zoom (Google Maps–style)

This is separate from hierarchy drill-down:

| Gesture | Effect |
|---------|--------|
| **Scroll / trackpad** | Zoom toward cursor |
| **Drag** | Pan |
| **Ctrl** (or ⌘) **+ drag** | Draw a rectangle and zoom into it |
| **Escape** | Cancel box-zoom |
| **Right-click** while zoomed in | Reset camera to 1× fit |
| **Right-click** at 1× fit | Go up to **parent** hierarchy node |
| **Reset View** | Reset camera only (keeps current hierarchy level) |
| Zoom readout | e.g. `1.00×` next to Reset View |

Zoom-out can briefly go to ~0.8×, then snaps back to fit. Clicking tiles does **not** reset camera zoom.

### 4.4 Chain titles on tiles

Chain-related title bars often look like:

`5-3-f08cf149-9a05-463c-9dbd-21cb365270dc` (shortened when narrow)

- First **`N`** = member chain count in the chain family
- Second **`N`** = snapshot vdisk count (`Immutable` / `ImmutableSnapshot`) in the **current chain** (the UUID shown)
- Leading **`N-N-`** is colored like **Shared Storage**
- Hover tooltip uses the **full** UUID form

### 4.5 Selection colors

- **Cyan** border — primary selected tile
- **Amber / Selected** legend color — related chain / lineage highlight
- Greyed tiles — filtered out by legend or search

---

## 5. Breadcrumbs and search

### 5.1 Breadcrumb bar

- Shows the path of the current treemap focus
- Click a crumb to jump back up
- **Path** toggle switches path vs keyword display when searching
- **Search** or press **`/`** opens search

### 5.2 Search modal

Search text fields such as:

- VDisk ID, Parent VDisk ID
- Chain ID (e.g. `Chain ID: <uuid>`)
- VDisk UUID / name, NFS file name
- Container / VM / VG names

**Creation-time filters**

- **Basic:** last 24 hours / week / month / year, or custom relative window
- **Advanced:** after / before / between datetimes

**Enter** applies; **Escape** / Clear removes filters. Non-matching tiles grey out.

---

## 6. Storage Hierarchy

Tree of the same storage model (virtualized for large lists).

| Action | Result |
|--------|--------|
| Click caret | Expand / collapse |
| Click row | Select → Inspector + treemap highlight |
| Double-click zoomable row | Drill treemap into that node |
| Hover entity row (vdisk, chain, …) | Same floating tooltip as the treemap; highlight matching tile |

Chain rows show the **full UUID** (`N-N-<full-uuid>`). If the sidebar is narrow, the UI ellipsizes with `…`.

---

## 7. Inspector

Shows properties for the current selection. Content depends on type, for example:

- **VM / VG** — exclusive sizes list as `exclusive / provisioned` (e.g. `1.64 GiB / 60.00 GiB`)
- **Exclusive Storage / Snapshots / Files** — usage formula, residual notes, nested vdisks
- **Family Shared Clone** — root/lineage, RF/DRR (compression × dedup × erasure coding when enabled), member count
- **Chain Hierarchy** — root, member count, family tree with metrics
  `excl / exclSnap / live / clone (logical)`
  Hover a chain in that tree to highlight it on the treemap

Clickable UUIDs / IDs can be selected for copy where the UI supports it.

---

## 8. Legend, text, and colors

Bottom of the sidebar:

| Control | Purpose |
|---------|---------|
| **Filter dropdown** | Keep only one category visible (others grey out) |
| **Aa** | Treemap text: color, outline, size, dark title bars |
| **Palette** | Entity palette colors |
| **Hover** swatch | Border color used on hover highlight |

### Legend categories (typical)

- Recycle Bin
- VMs / Volume Groups
- Snapshots
- Shared Storage
- Non-exclusive Usage
- Live vDisks
- Reserved Available Space
- Thick Provisioned
- **Selected** (highlight for the active selection / lineage)
- Partial Extents
- Total Garbage w/o PEG

Choose **All** to clear the legend filter.

---

## 9. Keyboard shortcuts

| Key | Action |
|-----|--------|
| `/` | Open search (when not typing in an input) |
| `Escape` | Close modals / cancel box-zoom / clear search or selection highlight (context-dependent) |
| `Ctrl` / `⌘` | Hold for box-zoom on the treemap |

---

## 10. Suggested first walkthrough

1. Load data (Live CVM or Offline).
2. In the treemap, find **Used Space** → a container → **Live vDisks** or a VM.
3. Single-click a vdisk or Exclusive Storage tile → read Inspector.
4. Hover the same object in Hierarchy → confirm treemap border.
5. Scroll-zoom into a busy area; **Reset View** when done.
6. Press `/`, search a known vdisk or chain ID.
7. Use legend **Selected** / **Shared Storage** to focus related tiles.

---

## 11. Concepts (short glossary)

| Term | Meaning |
|------|---------|
| **Live vDisk** | Mutable, not in recycle bin (mutability n/a for the Live legend match) |
| **Exclusive Storage** | Chain exclusive usage (with thick / residual nesting) |
| **Snapshots / Files** | Shared snapshot-side exclusive nesting when multiple live owners |
| **Family Shared Clone / Shared Storage** | Shared clone footprint for a chain family |
| **Selected** | Highlight for the object (and related chain/lineage) you clicked |
| **Camera zoom** | Pan/zoom the current treemap picture without changing hierarchy |
| **Hierarchy drill** | Double-click / breadcrumb / right-click-at-fit to change the focused subtree |

---

## 12. Related URLs

| URL | Purpose |
|-----|---------|
| `http://<host>:8000` | Main UI |
| `http://<host>:8000/api/offline-script` | Offline collector download |
| `http://<host>:8000/goaccess` | Visitor analytics (if enabled) |
