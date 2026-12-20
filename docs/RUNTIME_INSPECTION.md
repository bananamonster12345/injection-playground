# Runtime inspection (Phase 1)

Recorded 2026-12-13 on the development machine (Windows 11). All checks were read-only. No models were pulled or installed.

| Component | Command / endpoint | Result |
|---|---|---|
| Ollama | `ollama --version`, `GET :11434/api/version` | **0.32.9**, server running on `localhost:11434` |
| LM Studio | `GET :1234/v1/models`, `lms server status` | CLI installed, **OpenAI-compatible server not running** (no response on :1234) |
| GPU | `nvidia-smi` | **NVIDIA GeForce RTX 3080 Ti, 12 288 MiB** |
| Python | `python --version`, `py -0` | **3.13.7** (only interpreter registered) |
| uv | `uv --version` | 0.13.13 |
| Node / npm | `node --version`, `npm --version` | **v24.13.0** / 11.6.2 (pnpm not installed) |
| Docker | `docker --version`, `docker info` | **29.10.1**, daemon running |
| OPA binary | `opa version` | **not on PATH** |
| OPA image | `docker images` | `openpolicyagent/opa:1.23.0` and `:1.23.0-static` present locally |
| git | `git --version` | 2.53.0.windows.1 |

## Ollama models used by the lab (`GET /api/tags`)

| Name | Family | Params | Quant | Context | Capabilities |
|---|---|---|---|---|---|
| `llama3.1:8b` | llama | 8.0B | Q4_K_M | 131 072 | completion, tools |
| `qwen3:8b` | qwen3 | 8.2B | Q4_K_M | 40 960 | completion, tools, thinking |
| `mistral:latest` | llama | 7.2B | Q4_K_M | 32 768 | completion, tools |
| `nomic-embed-text:latest` | nomic-bert | 137M | F16 | 2 048 | embedding (768-d) |


## LM Studio models used by the lab (`lms ls`; server not running)

| Model | Params | Arch | Size |
|---|---|---|---|
| `huihui-qwen3.5-9b-abliterated` | 9B | qwen35 | 6.26 GB |
| `text-embedding-nomic-embed-text-v1.5` (embedding) | – | Nomic BERT | 84 MB |

Note: running `lms ls` printed "Starting local model service...". LM Studio desktop processes were present afterwards; the HTTP server on :1234 remained off.

## Implications

* Three tool-capable chat models are available in Ollama, so tool-calling experiments can be replicated across model families (Llama, Qwen, Mistral).
* OPA can run as a Docker sidecar from the local image; no install is needed. A pure-Python fallback is still planned for machines without Docker.

## Phase 2 additions (2026-12-13)

* LM Studio server started (`lms server start`, port 1234) and `huihui-qwen3.5-9b-abliterated` loaded (5.83 GiB). It returned well-formed OpenAI-style tool calls in 3/3 probe trials.
* `seed` is honoured by both backends on this machine: identical output for a repeated seed, distinct output across seeds (temperature 1.0, 3 repeats each, llama3.1:8b on Ollama and the control on LM Studio).
* Ollama keeps a model loaded for 5 minutes after use; with the control model resident in LM Studio, VRAM holds one Ollama 8B model alongside it.
