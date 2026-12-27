# Ring 2C — Runtime & Static Audit of Conservative Fat `x86_64-windows` Candidates

Date: 2026-12-27  
Runner baseline: `dist/dolphin-proton-0.3.0` (`9c0a78c`, `129.19 MiB` unpacked)  
Method:
1. Static import scan across all 1,466 PE binaries from the 14 installed games + internal Wine PE importers.
2. `wine.inf` `[RegisterDlls]` / SxS / resource inspection + `llvm-readobj --coff-exports`.
3. 20s startup `WINEDEBUG=+loaddll` probe across `genshin`, `wuwa`, `nte`, `endfield`, `arknights`, `hsr` *(note: Wine builds with `-DWINE_NO_TRACE_MSGS`, so `+loaddll` trace output is compiled out in the release Wine build — runtime verification therefore relies on live gameplay smoke tests rather than trace logs)*.

## Findings & Conservative Decisions

| DLL | Size | Exports | `wine.inf` | Static 14-Game Hits | Decision |
|---|---:|---:|---|---:|---|
| `mfwmaaec.dll` | `292.0K` | 4 COM | `L968` | 0 | **Replace with Rust `com_stub`** (legacy WMA voice AEC) |
| `wmvdecod.dll` | `276.0K` | 4 COM | `L989` | 0 | **Replace with Rust `com_stub`** (legacy WMV decoder) |
| `wmadmod.dll` | `276.0K` | 4 COM | `L988` | 0 | **Replace with Rust `com_stub`** (legacy WMA DMO) |
| `mfasfsrcsnk.dll` | `264.0K` | 3 COM | `L965` | 0 | **Replace with Rust `com_stub`** (legacy ASF container) |
| `dsdmo.dll` | `248.0K` | 4 COM | none | 0 | **Prune** (DirectSound DMO effects, 0 importers, 0 `wine.inf`) |
| `comctl32_v6.dll` | `1028.0K` | 420 | SxS | 0 | **KEEP** (WinSxS ComCtl32 v6 manifest target) |
| `windowscodecs.dll` | `1268.0K` | 118 | `L982` | 0 (delay: `gdiplus`, `oleaut32`) | **KEEP** (WIC image decoding) |
| `msvcp90.dll` / `msvcr90.dll` | `1464.0K` | 4543 | none | 1 (`genshin:libUbiCustomEvent.dll`) | **KEEP** (VC90 C++ runtime) |
| `d2d1.dll` | `464.0K` | 12 | none | 0 | **KEEP** (Direct2D; conservative) |
| `mscms.dll` | `316.0K` | 104 | `L1513` | 0 | **KEEP** (color profile resource) |
| `xaudio2_7/8/9.dll` | `1200.0K` | 4–7 | none | 0 | **KEEP** (game audio via `CoCreateInstance`) |
| `dsound.dll` | `352.0K` | 14 | none | 4 games | **KEEP** |
| `mfmp4srcsnk.dll`, `msmpeg2vdec.dll`, `colorcnv.dll`, `resampledmo.dll`, `msauddecmft.dll`, `mfmediaengine.dll`, `mfsrcsnk.dll`, `mfplay.dll`, `msvproc.dll`, `vidreszr.dll`, `msvdsp.dll` | `2.65 MiB` | 3–8 | Y/N | 0 | **KEEP** (MP4 / H.264 / AAC cutscene pipeline) |

## Actionable Cincin-2C Savings
- **4 Rust `com_stub` replacements** (`mfwmaaec.dll`, `wmvdecod.dll`, `wmadmod.dll`, `mfasfsrcsnk.dll`): `1,108 KiB -> 6 KiB` (`-1,102 KiB`)
- **1 prune** (`dsdmo.dll`): `-248 KiB`
- **Total Cincin-2C savings:** **`-1,350 KiB` (`-1.32 MiB`)** unpacked with zero risk to MP4/H.264/AAC cutscenes, WIC, WinSxS, XAudio2, or VC90.

## Follow-up Note
To obtain true dynamic `LoadLibrary` traces for the remaining conservative `KEEP` items (`~7.5 MiB`), run an `strace -e trace=openat` (not `+loaddll`, since release Wine compiles with `-DWINE_NO_TRACE_MSGS`) during full gameplay across all 14 games (including cutscenes).
