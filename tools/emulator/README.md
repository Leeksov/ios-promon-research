# Promon runtime emulator (chomper/Unicorn)

The research harness that runs the original protector dylibs under emulation to observe the detectors,
the response paths and the AppAttestation token. Every claim it backs is marked **E** in the docs.
This is the runtime3 superset (XNU-exact MIG replies + launchd XPC pipe model). No bypass material.

## Requirements (not shipped in this repo)

| Env var | What it points to |
|---|---|
| `PROMON_ROOTFS` | an extracted iOS 17.2.1 rootfs (for dyld + the shared cache) |
| `PROMON_SAMPLES` | the sample frameworks (`<build>.framework/<build>`) |
| `PROMON_RESEARCH` | the extracted-IPA workspace (bundles, `ii.txt`/`bi.txt`, CodeResources) used by `mkbundle.sh` |
| `PROMON_RT_ROOTFS` | optional override for the overlay rootfs `mkbundle.sh` writes into |

Python: `/usr/bin/python3` with `chomper` and `unicorn`. The original IPAs, App Store binaries and the
iOS rootfs are **not** included (see [`docs/00-samples.md`](../../docs/00-samples.md)); supply your own.

## Layout

- `rt.py` — the harness (Mach-O loader, syscall/MIG models, cooperative scheduler, sandbox model,
  detector plans, scenarios). Entry: `rt.Harness(sample, env).boot()` then `run_load()` / `run()`.
- `gthreads.py` — cooperative thread scheduler.
- `xpcwire.py` — libxpc-exact XPC serialization for the launchd jailbreak probes.
- `mkbundle.sh <sample>` — builds the app bundle inside the overlay rootfs.
- `run_scenarios.sh`, `queue.sh`, `batch*.sh` — run queues.
- builders (`build_events.py`, `build_observed.py`, `observed.py`, `summ3.py`, `code1.py`,
  `build_detectors3.py`, `timeline.py`, `keytimeline.py`, `fatal_sites.py`) — turn run logs into the
  JSON under `data/catalog`.
- helpers (`dec*.py`, `odis.py`, `immscan.py`, `stubdis.py`, `xr.py`, `fof.py`, `ida_*.py`).

## Usage sketch

```
export PROMON_ROOTFS=/path/to/ios-rootfs
export PROMON_SAMPLES=/path/to/samples
export PROMON_RESEARCH=/path/to/ipa-workspace
./mkbundle.sh laserx
/usr/bin/python3 rt.py laserx --env clean --phase all --out out/laserx/clean
```

The AppAttestation emulator ([`../attestation`](../attestation)) imports `rt` from here to run the real
`+[AppAttestation check:]` and produce the full 80-byte token.
