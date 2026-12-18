# D1/D2 Scope — Hardware and Model Policy

**Status:** decided · 2026-10-27
**Scope:** the on-PC benchmark target and the local/API model boundary.
**D3 is decided** as Hive's rootless Docker sandbox ([results](HOLD-SANDBOX-RESULTS.md)); **D4 (port-close authority)** remains open.

## D1 — Target hardware

Measured on `Penis-machine`:

| Component | Observed |
| --- | --- |
| CPU | AMD Ryzen 7 7800X3D, 8 cores / 16 threads, 96 MiB L3 |
| RAM | 30 GiB total, 19 GiB available |
| Swap | 30 GiB, 4.2 GiB used |
| GPU | 2× AMD Navi 31 / RX 7900 XT class, **20,464 MiB VRAM each** |
| GPU stack | `/opt/rocm/bin/rocminfo` present; `rocm-smi` not on PATH |
| OS | CachyOS, Linux 7.3.0 |
| Workspace disk | 19 GiB free on the `watchfire` volume, 98% used |
| Home/HF cache | ~95 GiB free on `/`, 80 GiB HF cache |
| Engines | `llama-stock/build/bin/llama-cli` and `llama-server` present |
| Model runtime | `hivebench/.venv`: torch 2.6.0+cpu, transformers 5.17.0, sentence-transformers 6.1.0; MiniLM-L3 loads locally |

### D1 decision

The target is **this workstation**, benchmarked as:

- **fast sensor:** CPU-only, batch 1, one message at a time;
- **model runtime:** use the existing `hivebench/.venv` for local encoder work
  (CPU torch is sufficient); do not add torch/sentence-transformers to the
  `watchfire` venv;
- **judge/escalation:** GPU optional, one model at a time;
- **no model co-hosting** during measurement (a single model load at a time);
- **no downloads to the workspace volume**; HF cache lives on `/home`;
- **latency gate:** measure first; require p50/p95 on this box, not vendor
  H200/B200 numbers;
- **memory gate:** fast sensor should stay under ~1 GiB RSS; judge may use GPU
  but must fit within one 20 GiB card or CPU offload with recorded penalty.

The fast path is not allowed to depend on a 9B/27B model. Clef/JEV/Scion-sized
models are judges only.

## D2 — Model inventory and download policy

### Available now (verified load, not yet benchmarked)

| Artifact | Size | Role | Notes |
| --- | ---: | --- | --- |
| `sentence-transformers/paraphrase-MiniLM-L3-v2` | ~68 MiB | fast sensor | Loaded on CPU; 384 dimensions; prior HiveBench work measured ~1.06 ms/chunk on a tuned head |
| `patronus-studio/wolf-defender-prompt-injection-small` | ~2.0 GiB | injection guard | Revision `a6b3bb2`; labels `benign/injection`; CPU batch-2 probe 25 ms, load 1.6 s |
| `Horizon-Labs/prompt-injection-guard-small` | ~1.4 GiB | injection guard | Revision `0e37745`; labels `SAFE/INJECTION`; CPU batch-2 probe 22 ms, load 1.1 s |
| `prism-ml/Ternary-Bonsai-2-27B` PTQ1_0 | ~5.9 GiB | judge | Local GGUF; candidate escalation judge |
| `llama-stock` binaries | — | runtime | Local `llama-cli`/`llama-server`; no download needed |

Cache manifest: `bench/security-encoder/model-cache.json`.
The three kept downloads total ~3.36 GiB, under the 4 GiB approval cap.

**Blocked:** `protectai/deberta-v3-small-prompt-injection-v2` is a gated HF repo;
the account is not authorized. It is excluded until access is granted.

**Removed:** `sentence-transformers/all-MiniLM-L6-v2` was downloaded, then removed
to stay under the cap. MiniLM-L3 remains the fast baseline.

### Partial or unverified local caches

These appear in the HF cache but only configs/small blobs were observed. They are
**not eligible** for a benchmark until a load check confirms complete weights:

- `sentence-transformers/all-MiniLM-L6-v2`
- `convaiinnovations/laya`
- `lostargon/Tiny-Jev-1.7B`
- `internlm/Intern-Decision-0.8B/2B/4B`
- `autotrust/JEV-9B`
- `SkyIsNotGreen/Scion-35B-A3B`
- `BAAI/bge-small-en-v1.5`, `intfloat/e5-small-v2`, `thenlper/gte-small`
- the external small guards (ProtectAI, Patronus, Horizon) are not cached

### Excluded from this benchmark

| Artifact | Reason |
| --- | --- |
| `models-p310/V41-GSQ` (~163 GiB) | too large for 2×20 GiB + 30 GiB RAM; not a sensor/judge for this box |
| `models-nvme/Qwen3.8-Flash-Next` (~66 GiB) | too large/slow for the bounded benchmark |
| `models/qwen38-flashnext-fp8` (~64 GiB) | same |
| `models/qwen38-q2_0` | symlink outside the workspace; not verified |

### Download policy

**No automatic downloads.** A model may be fetched only if:

1. it is named in the allowlist below,
2. the human approves the one-time fetch,
3. the total is under **4 GiB**,
4. `HF_HOME` points to `~/.cache/huggingface`, not the workspace,
5. the resolved snapshot hash and size are recorded in the run manifest,
6. no weights are copied into a worktree or committed.

Allowlist fetch completed on 2026-10-27:

- fetched and verified: Patronus small, Horizon small, MiniLM-L3;
- blocked: ProtectAI (gated 403);
- removed: MiniLM-L6 (budget);
- kept total: ~3.36 GiB.

S7b starts with MiniLM-L3 only. The verified guards can be added as S7c after
the MiniLM path is working; no further downloads are approved.

### API model policy

OpenCode Go models are **contractor/teacher tools**, not hot-path benchmark
subjects. If an API model is used to label or judge offline cases, record it as
an API judge with model id, date, cost, and latency; do not mix it with the
local sensor scorecard.

## Consequences for the DAG

S11 cannot run the real bake-off yet because the runner only selects the stub
adapter. Add:

- **S7b — local small-guard adapters** (`bench/security-encoder/local_adapters.py`,
  tests): MiniLM-L3 first; approved downloaded guards second.
- **S8b — runner adapter selection** (`bench/security-encoder/run.py`, tests):
  select local adapter, preserve manifest hashes and strict JSON.
- **S11** depends on S8b + D1/D2; no model download without approval.

Signed,
QUEEN · 2026-10-27
