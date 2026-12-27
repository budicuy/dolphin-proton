# Dolphin Proton — Fase 0 Full Dead-Weight Audit Report

- **Runner:** `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/dist/dolphin-proton-0.3.0`
- **Timestamp:** `2026-12-27T12:41:22Z`
- **Runtime E2E Executed:** `True` (rc=1)
- **Total Inventoried Files:** `588` (71.46 MiB)

## Summary by Bucket

| Bucket | Files | Size (MiB) |
|---|---:|---:|
| `ember1_dead` | 197 | 10.04 |
| `ember2_rust_rewrite` | 0 | 0.00 |
| `ember3_core_or_conservative` | 391 | 61.42 |

## Ember 1 — Dead (0 Static / Closure / Runtime / Code Hits)

> **Safety note:** Verify `wine.inf` sections (`[Services]`, `[RegisterDllsSection]`, `[NlsFiles]`, `[WinmdFiles]`, `[Fonts]`) and `in_seed` before disabling/pruning.

| Category | File | Size | `wine.inf` Sections | In Seed | Reason |
|---|---|---:|---|---|---|
| `share/wine/winmd` | `windows.globalization.winmd` | 18.5K | WinmdFiles | - | `zero_hit` |
| `share/wine/winmd` | `windows.ui.winmd` | 17.0K | WinmdFiles | - | `zero_hit` |
| `share/wine/winmd` | `windows.media.winmd` | 16.5K | WinmdFiles | - | `zero_hit` |
| `share/wine/winmd` | `windows.storage.winmd` | 16.5K | WinmdFiles | - | `zero_hit` |
| `share/wine/winmd` | `windows.system.winmd` | 12.0K | WinmdFiles | - | `zero_hit` |
| `share/wine/winmd` | `windows.applicationmodel.winmd` | 11.5K | WinmdFiles | - | `zero_hit` |
| `share/wine/winmd` | `windows.ui.xaml.winmd` | 7.5K | WinmdFiles | - | `zero_hit` |
| `share/wine/winmd` | `windows.networking.winmd` | 5.0K | WinmdFiles | - | `zero_hit` |
| `share/wine/winmd` | `windows.graphics.winmd` | 2.0K | WinmdFiles | - | `zero_hit` |
| `share/wine/winmd` | `windows.perception.winmd` | 2.0K | WinmdFiles | - | `zero_hit` |
| `x86_64-windows` | `winecfg.exe` | 508.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `scrrun.dll` | 268.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `webservices.dll` | 244.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `threadpoolwinrt.dll` | 204.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `dllhost.exe` | 200.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `taskmgr.exe` | 188.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `regedit.exe` | 176.0K | Classes, FakeDlls | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `windows.storage.dll` | 156.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `twinapi.appcore.dll` | 136.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.devices.enumeration.dll` | 116.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.media.playback.backgroundmediaplayer.dll` | 104.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.media.playback.mediaplayer.dll` | 104.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wintypes.dll` | 104.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wmvcore.dll` | 100.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.perception.stub.dll` | 96.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `dataexchange.dll` | 92.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `msscript.ocx` | 92.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `windows.devices.bluetooth.dll` | 92.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `graphicscapture.dll` | 88.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.applicationmodel.dll` | 88.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wsdapi.dll` | 88.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `coremessaging.dll` | 80.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `iyuv_32.dll` | 76.0K | SystemIni | Y | `zero_hit` |
| `x86_64-windows` | `msctfp.dll` | 76.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `schedsvc.dll` | 76.0K | TaskSchedulerServiceKeys | Y | `zero_hit` |
| `x86_64-windows` | `windows.media.mediacontrol.dll` | 76.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `adsldpc.dll` | 72.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `cryptowinrt.dll` | 72.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.globalization.dll` | 72.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `capabilityaccessmanagerclient.dll` | 68.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `msvcm80.dll` | 68.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.networking.connectivity.dll` | 68.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.networking.hostname.dll` | 68.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.security.authentication.onlineid.dll` | 68.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.storage.applicationdata.dll` | 68.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `fwpuclnt.dll` | 64.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `odbccp32.dll` | 64.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `prntvpt.dll` | 64.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `rometadata.dll` | 64.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.system.profile.systemid.dll` | 64.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.devices.usb.dll` | 60.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.media.devices.dll` | 60.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `ia2comproxy.dll` | 56.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `mprapi.dll` | 56.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.security.credentials.ui.userconsentverifier.dll` | 56.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.ui.core.textinput.dll` | 56.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.ui.xaml.dll` | 56.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.web.dll` | 56.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wmiutils.dll` | 56.0K | FakeDlls, FakeDllsWow64 | Y | `zero_hit` |
| `x86_64-windows` | `activeds.tlb` | 52.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `geolocation.dll` | 52.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `mapistub.dll` | 52.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `mscorwks.dll` | 52.0K | FakeDlls, FakeDllsWow64 | - | `zero_hit` |
| `x86_64-windows` | `msttsengine.dll` | 52.0K | FakeDlls, FakeDllsWow64 | Y | `zero_hit` |
| `x86_64-windows` | `msvcm90.dll` | 52.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `pstorec.dll` | 52.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windowscodecsext.dll` | 52.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `aclui.dll` | 48.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `hvsimanagementapi.dll` | 48.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `msdrm.dll` | 48.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `msident.dll` | 48.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `mspatcha.dll` | 48.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `ntdsapi.dll` | 48.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `olepro32.dll` | 48.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `vssapi.dll` | 48.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wdscore.dll` | 48.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.gaming.ui.gamebar.dll` | 48.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.system.profile.systemmanufacturers.dll` | 48.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `bcp47langs.dll` | 44.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `qmgrprxy.dll` | 44.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `resutils.dll` | 44.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `twaindsm.dll` | 44.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `winbio.dll` | 44.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wsnmp32.dll` | 44.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `atmlib.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `feclient.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `ksproxy.ax` | 40.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `ksuser.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `ktmw32.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `msidb.exe` | 40.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `msnet32.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `ntprint.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `odbccu32.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `olethk32.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `photometadatahandler.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `pidgen.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `pwrshplugin.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `query.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `regapi.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `rtutils.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `samlib.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `sppc.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `srvcli.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `strmdll.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `tasklist.exe` | 40.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `updspapi.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wineconsole.exe` | 40.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `wnaspi32.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wuaueng.dll` | 40.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `acledit.dll` | 36.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `amsi.dll` | 36.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `authz.dll` | 36.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `belauncher.exe` | 36.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `comcat.dll` | 36.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `connect.dll` | 36.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `cryptext.dll` | 36.0K | Classes | Y | `zero_hit` |
| `x86_64-windows` | `cryptxml.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `ctl3d32.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `davclnt.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `dciman32.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `dmusic32.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `dpnhupnp.dll` | 36.0K | DirectX | Y | `zero_hit` |
| `x86_64-windows` | `drmclien.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `dxtrans.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `gamingtcui.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `gpkcsp.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `icmui.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `loadperf.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `localui.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `magnification.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `mf3216.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `mgmtapi.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `msctfmonitor.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `msdelta.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `msports.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `nddeapi.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `ninput.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `odbcbcp.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `olecli32.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `olesvr32.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `sas.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `scarddlg.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `scardsvr.dll` | 36.0K | ScardSvrServiceKeys | Y | `zero_hit` |
| `x86_64-windows` | `sccbase.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `serialui.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `slbcsp.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `slc.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `srclient.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `svrapi.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `t2embed.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `traffic.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `tzres.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `url.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `utildll.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `vdmdbg.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `virtdisk.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wimgapi.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `winbrand.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `windows.networking.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `winepath.exe` | 36.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `winnls32.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wlanui.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wmasf.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `wofutil.dll` | 36.0K | - | Y | `zero_hit` |
| `x86_64-windows` | `cdosys.dll` | 32.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `fntcache.dll` | 32.0K | FontCacheServiceKeys | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `inkobj.dll` | 32.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `msisys.ocx` | 32.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `runas.exe` | 32.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `srvsvc.dll` | 32.0K | LanmanServerServiceKeys | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `taskkill.exe` | 32.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `wing32.dll` | 32.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `winmgmt.exe` | 32.0K | WinmgmtService | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `wuauserv.exe` | 32.0K | FakeDllsWow64, wuauService | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `attrib.exe` | 28.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `chcp.com` | 28.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `control.exe` | 28.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `dplaysvr.exe` | 28.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `dpnsvr.exe` | 28.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `dpvsetup.exe` | 28.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `ngen.exe` | 28.0K | FakeDlls, FakeDllsWow64 | - | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `rsabase.dll` | 28.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `setx.exe` | 28.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `vga.dll` | 28.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `winver.exe` | 28.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `arp.exe` | 24.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `aspnet_regiis.exe` | 24.0K | FakeDlls, FakeDllsWow64 | - | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `certutil.exe` | 24.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `dotnetfx35.exe` | 24.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `getminidump.exe` | 24.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `icinfo.exe` | 24.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `igd10iumd64.dll` | 24.0K | FakeDlls, FakeDllsWow64 | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `nvcuda.dll` | 24.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `regini.exe` | 24.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `servicemodelreg.exe` | 24.0K | FakeDlls, FakeDllsWow64 | - | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `unlodctr.exe` | 24.0K | - | Y | `zero_hit_phase0_candidate` |
| `x86_64-windows` | `msimsg.dll` | 8.0K | - | Y | `zero_hit_phase0_candidate` |

## Ember 2 — Active Fase 0 Candidates (`#![no_std]` Rust Rewrite)

| Category | File | Size | Game Hits | Runtime Hits | Internal Dep | `wine.inf` | Code Refs |
|---|---|---:|---|---|---|---|---|
| - | *(none)* | - | - | - | - | - | - |

## Ember 3 — Core / Heavy / Conservative Keep (Fase 1–6)

| Category | File | Size | Reason | Game Hits | Runtime Hits | `wine.inf` |
|---|---|---:|---|---|---|---|
| `share/wine/fonts` | `tahoma.ttf` | 140.5K | `locale_or_font_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | Fonts |
| `share/wine/fonts` | `tahomabd.ttf` | 134.6K | `locale_or_font_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | Fonts |
| `share/wine/fonts` | `symbol.ttf` | 25.4K | `locale_or_font_keep` | - | arknights,nte | Fonts |
| `share/wine/fonts` | `sserifer.fon` | 20.5K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `sserife.fon` | 19.8K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `sserifet.fon` | 19.7K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `ssee1257.fon` | 19.6K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `sserifeg.fon` | 19.5K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `ssee1256.fon` | 18.5K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `ssee1255.fon` | 18.2K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `ssee874.fon` | 17.6K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `sseriffr.fon` | 15.8K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `sseriff.fon` | 15.2K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `sserifft.fon` | 15.1K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `ssef1257.fon` | 15.0K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `sseriffg.fon` | 15.0K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `ssef1256.fon` | 14.0K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `ssef1255.fon` | 13.7K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `ssef874.fon` | 13.1K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `cvgasys.fon` | 12.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `svgasys.fon` | 12.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `sserifee.fon` | 11.0K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `wingding.ttf` | 9.3K | `locale_or_font_keep` | - | arknights,nte | - |
| `share/wine/fonts` | `jvgasys.fon` | 7.2K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `vgasysr.fon` | 6.7K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `vgasyse.fon` | 6.5K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `sseriffe.fon` | 6.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `vgas1257.fon` | 6.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `vgasysg.fon` | 6.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `hvgasys.fon` | 6.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `vgasys.fon` | 6.4K | `locale_or_font_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `share/wine/fonts` | `vgasyst.fon` | 6.3K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `vgas1255.fon` | 6.3K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `marlett.ttf` | 6.0K | `locale_or_font_keep` | - | - | Fonts |
| `share/wine/fonts` | `vgas1256.fon` | 5.9K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `jvgafix.fon` | 5.9K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `vgas874.fon` | 5.9K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `vgafix.fon` | 5.2K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `coue1255.fon` | 4.8K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `coue1256.fon` | 4.8K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `coue1257.fon` | 4.8K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `coure.fon` | 4.8K | `locale_or_font_keep` | - | nte | - |
| `share/wine/fonts` | `couree.fon` | 4.8K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `coureg.fon` | 4.8K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `courer.fon` | 4.8K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `couret.fon` | 4.8K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `smaller.fon` | 4.5K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `smae1255.fon` | 4.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `smae1256.fon` | 4.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `smae1257.fon` | 4.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `smalle.fon` | 4.4K | `locale_or_font_keep` | - | arknights,nte | - |
| `share/wine/fonts` | `smalleg.fon` | 4.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `smallet.fon` | 4.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `smallee.fon` | 4.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `jsmalle.fon` | 4.4K | `locale_or_font_keep` | - | - | - |
| `share/wine/fonts` | `webdings.ttf` | 4.2K | `locale_or_font_keep` | - | arknights,nte | Fonts |
| `share/wine/nls` | `sortdefault.nls` | 3301.2K | `locale_or_font_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | SortFiles |
| `share/wine/nls` | `locale.nls` | 776.3K | `locale_or_font_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | NlsFiles |
| `share/wine/nls` | `c_936.nls` | 192.0K | `locale_or_font_keep` | - | aniimo,arknights,endfield,gfl2,nte | NlsFiles |
| `share/wine/nls` | `c_949.nls` | 192.0K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `c_950.nls` | 192.0K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `c_932.nls` | 159.0K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `normidna.nls` | 84.4K | `locale_or_font_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | NlsFiles |
| `share/wine/nls` | `normnfkc.nls` | 81.0K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `normnfkd.nls` | 74.5K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `c_437.nls` | 65.0K | `locale_or_font_keep` | - | nte | NlsFiles |
| `share/wine/nls` | `c_850.nls` | 65.0K | `locale_or_font_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | NlsFiles |
| `share/wine/nls` | `c_866.nls` | 65.0K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `c_874.nls` | 65.0K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `c_1250.nls` | 64.5K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `c_1251.nls` | 64.5K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `c_1252.nls` | 64.5K | `locale_or_font_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | NlsFiles |
| `share/wine/nls` | `c_1254.nls` | 64.5K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `c_1258.nls` | 64.5K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `c_20127.nls` | 64.5K | `locale_or_font_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | NlsFiles |
| `share/wine/nls` | `c_28591.nls` | 64.5K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `c_28605.nls` | 64.5K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `normnfc.nls` | 58.8K | `locale_or_font_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | NlsFiles |
| `share/wine/nls` | `normnfd.nls` | 52.0K | `locale_or_font_keep` | - | - | NlsFiles |
| `share/wine/nls` | `l_intl.nls` | 5.4K | `locale_or_font_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | NlsFiles |
| `x86_64-unix` | `win32u.so` | 2267.1K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `ntdll.so` | 660.8K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `winevulkan.so` | 651.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `winex11.so` | 438.8K | `active_used` | - | arknights,endfield,genshin,hi3,nte | - |
| `x86_64-unix` | `winewayland.so` | 265.0K | `active_used` | - | aniimo,gfl2,hsr,petit_planet,pgr | - |
| `x86_64-unix` | `winegstreamer.so` | 244.6K | `active_used` | - | gfl2,pgr,stella_sora,zzz | - |
| `x86_64-unix` | `winepipewire.so` | 121.7K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `winebus.so` | 86.1K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `winepulse.so` | 84.6K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `winealsa.so` | 65.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `nsiproxy.so` | 61.6K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `bcrypt.so` | 57.2K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `secur32.so` | 33.8K | `active_used` | - | arknights,endfield,genshin,hi3,nte | - |
| `x86_64-unix` | `mountmgr.so` | 27.8K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `dwrite.so` | 17.0K | `active_used` | - | aniimo,arknights,endfield,nte,silver_palace | - |
| `x86_64-unix` | `wineusb.so` | 15.4K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `wine64-preloader` | 13.7K | `conservative_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `wine-preloader` | 13.6K | `conservative_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `ws2_32.so` | 12.0K | `already_rust` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `mmdevapi.so` | 10.5K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `msv1_0.so` | 9.8K | `active_used` | - | arknights,endfield,genshin,hi3,nte | - |
| `x86_64-unix` | `dnsapi.so` | 9.4K | `already_rust` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `crypt32.so` | 9.2K | `already_rust` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `amd_ags_x64.so` | 9.0K | `conservative_keep` | - | - | - |
| `x86_64-unix` | `wine` | 8.9K | `conservative_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | Debugger,Fonts,LicenseInformation,Misc,ProtonOverrides,TTS |
| `x86_64-unix` | `wine64` | 8.9K | `conservative_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-unix` | `winspool.so` | 6.4K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `shell32.dll` | 8720.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | Classes,RegisterDllsSection,SessionMgr |
| `x86_64-windows` | `user32.dll` | 1692.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `windowscodecs.dll` | 1268.0K | `conservative_keep` | - | aniimo,gfl2,pgr,stella_sora,wuwa | RegisterDllsSection |
| `x86_64-windows` | `kernelbase.dll` | 1152.0K | `active_used` | hi3 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `comctl32_v6.dll` | 1028.0K | `conservative_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | FakeDlls,FakeDllsWow64 |
| `x86_64-windows` | `msvcp90.dll` | 896.0K | `conservative_keep` | genshin | hsr,silver_palace | - |
| `x86_64-windows` | `comctl32.dll` | 880.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `ucrtbase.dll` | 732.0K | `active_used` | aniimo,arknights,endfield,hi3,nte | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `msvcp140.dll` | 684.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,nte,pgr | - |
| `x86_64-windows` | `ole32.dll` | 660.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `rpcrt4.dll` | 616.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `ntdll.dll` | 596.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `oleaut32.dll` | 572.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `msvcr90.dll` | 568.0K | `conservative_keep` | genshin | wuwa | - |
| `x86_64-windows` | `msvcrt.dll` | 528.0K | `active_used` | gfl2,nte,wuwa | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `uiautomationcore.dll` | 492.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `setupapi.dll` | 472.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `riched20.dll` | 468.0K | `conservative_keep` | - | pgr,wuwa | - |
| `x86_64-windows` | `d2d1.dll` | 464.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `ntoskrnl.exe` | 440.0K | `core_runtime` | aniimo,endfield,genshin,hi3,hsr | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `mf.dll` | 436.0K | `conservative_keep` | arknights,endfield,genshin,gfl2,hi3 | arknights,gfl2,nte,silver_palace,stella_sora | - |
| `x86_64-windows` | `gdi32.dll` | 416.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `gdiplus.dll` | 416.0K | `active_used` | aniimo,gfl2,nte,pgr,wuwa | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `urlmon.dll` | 416.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | aniimo,arknights,endfield,gfl2,hi3 | RegisterDllsSection |
| `x86_64-windows` | `comdlg32.dll` | 412.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `xaudio2_9.dll` | 408.0K | `conservative_keep` | - | genshin,hi3,wuwa,zzz | - |
| `x86_64-windows` | `xaudio2_8.dll` | 404.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `crypt32.dll` | 392.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `xaudio2_7.dll` | 388.0K | `conservative_keep` | - | arknights | - |
| `x86_64-windows` | `shlwapi.dll` | 368.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `combase.dll` | 364.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `kernel32.dll` | 364.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `evr.dll` | 360.0K | `active_used` | - | - | - |
| `x86_64-windows` | `cryptui.dll` | 356.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | aniimo,arknights,gfl2,hi3,hsr | - |
| `x86_64-windows` | `dsound.dll` | 352.0K | `conservative_keep` | aniimo,genshin,gfl2,hi3 | genshin,nte,silver_palace | - |
| `x86_64-windows` | `wldap32.dll` | 352.0K | `active_used` | aniimo,arknights,endfield,genshin,hi3 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `dbghelp.dll` | 332.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `dwrite.dll` | 332.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | aniimo,arknights,endfield,nte,silver_palace | - |
| `x86_64-windows` | `mscms.dll` | 316.0K | `conservative_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | ColorFiles |
| `x86_64-windows` | `winegstreamer.dll` | 316.0K | `active_used` | - | gfl2,pgr,silver_palace,stella_sora,zzz | RegisterDllsSection |
| `x86_64-windows` | `dinput8.dll` | 312.0K | `active_used` | endfield,genshin,hi3,hsr | genshin,hi3,nte,petit_planet,stella_sora | - |
| `x86_64-windows` | `mfplat.dll` | 312.0K | `conservative_keep` | arknights,endfield,genshin,gfl2,hi3 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `win32u.dll` | 308.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `winhttp.dll` | 308.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `mfmediaengine.dll` | 296.0K | `conservative_keep` | - | stella_sora | - |
| `x86_64-windows` | `msvcp_win.dll` | 296.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `wow64win.dll` | 288.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `avifil32.dll` | 280.0K | `conservative_keep` | wuwa | wuwa | - |
| `x86_64-windows` | `cards.dll` | 280.0K | `active_used` | - | aniimo | - |
| `x86_64-windows` | `colorcnv.dll` | 276.0K | `conservative_keep` | - | aniimo,arknights,gfl2,hi3,hsr | RegisterDllsSection |
| `x86_64-windows` | `dxgi.dll` | 276.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `resampledmo.dll` | 276.0K | `conservative_keep` | - | aniimo,gfl2,hi3,nte,pgr | RegisterDllsSection |
| `x86_64-windows` | `iphlpapi.dll` | 272.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `mfreadwrite.dll` | 272.0K | `conservative_keep` | arknights,endfield,genshin,gfl2,hi3 | arknights,genshin,hi3,wuwa,zzz | - |
| `x86_64-windows` | `mfsrcsnk.dll` | 272.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `wininet.dll` | 272.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `mfmp4srcsnk.dll` | 268.0K | `conservative_keep` | - | aniimo,gfl2,hi3,nte,pgr | RegisterDllsSection |
| `x86_64-windows` | `propsys.dll` | 268.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `mfplay.dll` | 256.0K | `conservative_keep` | - | nte,silver_palace,wuwa | - |
| `x86_64-windows` | `mlang.dll` | 256.0K | `active_used` | - | - | - |
| `x86_64-windows` | `winevulkan.dll` | 256.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | RegisterDllsSection |
| `x86_64-windows` | `msctf.dll` | 248.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `msmpeg2vdec.dll` | 244.0K | `conservative_keep` | - | aniimo,arknights,gfl2,hi3,nte | RegisterDllsSection |
| `x86_64-windows` | `rsaenh.dll` | 244.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `wineboot.exe` | 240.0K | `core_runtime` | - | aniimo,arknights,endfield,genshin,gfl2 | FakeDllsWow64 |
| `x86_64-windows` | `atl100.dll` | 236.0K | `conservative_keep` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `cmd.exe` | 236.0K | `core_runtime` | - | - | SessionMgr |
| `x86_64-windows` | `msauddecmft.dll` | 236.0K | `conservative_keep` | - | aniimo,gfl2,hi3,nte,pgr | RegisterDllsSection |
| `x86_64-windows` | `msvproc.dll` | 236.0K | `conservative_keep` | - | aniimo,arknights,gfl2,hi3,nte | RegisterDllsSection |
| `x86_64-windows` | `winmm.dll` | 216.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `jsproxy.dll` | 212.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `msdmo.dll` | 212.0K | `active_used` | - | aniimo,arknights,gfl2,hi3,hsr | - |
| `x86_64-windows` | `advapi32.dll` | 208.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `dxva2.dll` | 208.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | arknights,endfield,wuwa,zzz | - |
| `x86_64-windows` | `coml2.dll` | 204.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `msftedit.dll` | 200.0K | `conservative_keep` | - | pgr,wuwa | - |
| `x86_64-windows` | `wbemprox.dll` | 196.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | FakeDlls,FakeDllsWow64 |
| `x86_64-windows` | `uxtheme.dll` | 192.0K | `active_used` | aniimo,arknights,endfield,genshin,hi3 | aniimo,arknights,endfield,hi3,nte | - |
| `x86_64-windows` | `mmdevapi.dll` | 176.0K | `active_used` | aniimo,gfl2,nte,silver_palace,wuwa | aniimo,arknights,endfield,genshin,gfl2 | AudioEndpointBuilderServiceKeys |
| `x86_64-windows` | `vccorlib140.dll` | 168.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `d3dcompiler_47.dll` | 156.0K | `active_used` | arknights,endfield,silver_palace | arknights,nte,silver_palace,wuwa,zzz | - |
| `x86_64-windows` | `wow64.dll` | 148.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `cfgmgr32.dll` | 140.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `concrt140.dll` | 140.0K | `active_used` | hi3,hsr,pgr,wuwa | silver_palace,wuwa | - |
| `x86_64-windows` | `d3d9.dll` | 140.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | aniimo,arknights,endfield,nte,pgr | - |
| `x86_64-windows` | `explorer.exe` | 136.0K | `core_runtime` | - | aniimo,arknights,bootstrap,endfield,genshin | CurrentVersion,FakeDlls |
| `x86_64-windows` | `windows.gaming.input.dll` | 136.0K | `active_used` | - | petit_planet,stella_sora | - |
| `x86_64-windows` | `winspool.drv` | 136.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | aniimo,arknights,endfield,genshin,gfl2 | SpoolerServiceKeys |
| `x86_64-windows` | `netio.sys` | 132.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `netapi32.dll` | 124.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,hi3 | - |
| `x86_64-windows` | `odbc32.dll` | 124.0K | `conservative_keep` | pgr,wuwa | - | - |
| `x86_64-windows` | `sechost.dll` | 124.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `ws2_32.dll` | 124.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | EtcFiles,SessionMgr |
| `x86_64-windows` | `hnetcfg.dll` | 120.0K | `active_used` | - | arknights,nte,silver_palace | - |
| `x86_64-windows` | `wbemdisp.dll` | 120.0K | `active_used` | - | endfield | FakeDlls,FakeDllsWow64 |
| `x86_64-windows` | `wintrust.dll` | 120.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | RegisterDllsSection |
| `x86_64-windows` | `msvdsp.dll` | 116.0K | `conservative_keep` | - | aniimo,gfl2,hi3,nte,pgr | RegisterDllsSection |
| `x86_64-windows` | `vidreszr.dll` | 116.0K | `conservative_keep` | - | aniimo,gfl2,pgr,stella_sora,zzz | RegisterDllsSection |
| `x86_64-windows` | `windows.ui.dll` | 116.0K | `active_used` | - | arknights,nte,silver_palace | - |
| `x86_64-windows` | `credui.dll` | 112.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | zzz | - |
| `x86_64-windows` | `cabinet.dll` | 104.0K | `active_used` | nte,silver_palace,wuwa | - | - |
| `x86_64-windows` | `conhost.exe` | 104.0K | `core_runtime` | - | aniimo,arknights,endfield,genshin,gfl2 | FakeDllsWow64 |
| `x86_64-windows` | `cryptnet.dll` | 100.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | RegisterDllsSection |
| `x86_64-windows` | `imm32.dll` | 100.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `amd_ags_x64.dll` | 96.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `bcrypt.dll` | 96.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `esent.dll` | 96.0K | `active_used` | arknights,endfield,genshin,hi3,hsr | zzz | - |
| `x86_64-windows` | `icu.dll` | 96.0K | `active_used` | - | wuwa | - |
| `x86_64-windows` | `shcore.dll` | 96.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `msasn1.dll` | 92.0K | `active_used` | - | aniimo,endfield,nte,silver_palace,wuwa | - |
| `x86_64-windows` | `ndis.sys` | 92.0K | `active_used` | endfield,nte,pgr,silver_palace,stella_sora | aniimo,arknights,endfield,genshin,gfl2 | NDISService |
| `x86_64-windows` | `apisetschema.dll` | 88.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `oleacc.dll` | 88.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `secur32.dll` | 88.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | arknights,endfield,genshin,hi3,nte | Misc |
| `x86_64-windows` | `msacm32.dll` | 84.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `dnsapi.dll` | 80.0K | `active_used` | arknights,endfield,hi3 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `services.exe` | 80.0K | `core_runtime` | - | aniimo,arknights,bootstrap,endfield,genshin | FakeDllsWow64 |
| `x86_64-windows` | `windows.media.dll` | 80.0K | `active_used` | - | nte,silver_palace | - |
| `x86_64-windows` | `xmllite.dll` | 80.0K | `active_used` | - | - | - |
| `x86_64-windows` | `atidxx64.dll` | 76.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `mpr.dll` | 76.0K | `active_used` | aniimo,arknights,endfield,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `msvfw32.dll` | 76.0K | `active_used` | genshin,wuwa,zzz | wuwa | - |
| `x86_64-windows` | `winedmo.dll` | 76.0K | `active_used` | - | aniimo,gfl2,hi3,nte,pgr | - |
| `x86_64-windows` | `tabtip.exe` | 72.0K | `core_runtime` | - | aniimo,arknights,bootstrap,endfield,genshin | - |
| `x86_64-windows` | `amdxc64.dll` | 68.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `bluetoothapis.dll` | 68.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | aniimo,endfield,genshin | - |
| `x86_64-windows` | `fltmgr.sys` | 68.0K | `active_used` | aniimo,endfield,genshin,nte,pgr | endfield,wuwa | - |
| `x86_64-windows` | `pdh.dll` | 68.0K | `active_used` | arknights,endfield,nte,pgr,silver_palace | endfield,nte,pgr,silver_palace,stella_sora | - |
| `x86_64-windows` | `reg.exe` | 68.0K | `core_runtime` | - | - | - |
| `x86_64-windows` | `advpack.dll` | 64.0K | `active_used` | - | aniimo,arknights,endfield,gfl2,hi3 | - |
| `x86_64-windows` | `apphelp.dll` | 64.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `imagehlp.dll` | 64.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `vcomp140.dll` | 64.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `d3d10_1.dll` | 60.0K | `active_used` | - | - | - |
| `x86_64-windows` | `dbgeng.dll` | 60.0K | `active_used` | aniimo,gfl2,nte | - | - |
| `x86_64-windows` | `gameinput.dll` | 60.0K | `active_used` | - | nte | - |
| `x86_64-windows` | `ncrypt.dll` | 60.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | arknights,endfield,zzz | - |
| `x86_64-windows` | `sxs.dll` | 60.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `xapofx1_5.dll` | 60.0K | `conservative_keep` | - | wuwa | - |
| `x86_64-windows` | `hidclass.sys` | 56.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | InfFiles |
| `x86_64-windows` | `hidparse.sys` | 56.0K | `active_used` | endfield,nte,pgr,silver_palace,stella_sora | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `mountmgr.sys` | 56.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | FakeDllsPreInstall,MountMgrService |
| `x86_64-windows` | `netprofm.dll` | 56.0K | `active_used` | - | arknights,nte | - |
| `x86_64-windows` | `vulkan-1.dll` | 56.0K | `active_used` | - | endfield | - |
| `x86_64-windows` | `clusapi.dll` | 52.0K | `active_used` | - | hsr | - |
| `x86_64-windows` | `cryptdlg.dll` | 52.0K | `active_used` | - | aniimo,arknights,gfl2,hi3,hsr | RegisterDllsSection |
| `x86_64-windows` | `d3d10core.dll` | 52.0K | `active_used` | - | - | - |
| `x86_64-windows` | `dssenh.dll` | 52.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `dwmapi.dll` | 52.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,nte,petit_planet | - |
| `x86_64-windows` | `ksecdd.sys` | 52.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `msv1_0.dll` | 52.0K | `active_used` | - | arknights,endfield,genshin,hi3,nte | - |
| `x86_64-windows` | `oledlg.dll` | 52.0K | `active_used` | pgr,wuwa | - | - |
| `x86_64-windows` | `opencl.dll` | 52.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `rtworkq.dll` | 52.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `winebus.sys` | 52.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | InfFiles |
| `x86_64-windows` | `winsta.dll` | 52.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `wintab32.dll` | 52.0K | `active_used` | - | aniimo,arknights,nte | - |
| `x86_64-windows` | `wpc.dll` | 52.0K | `active_used` | - | arknights,nte,silver_palace,zzz | - |
| `x86_64-windows` | `wsock32.dll` | 52.0K | `active_used` | aniimo | - | - |
| `x86_64-windows` | `hal.dll` | 48.0K | `active_used` | endfield,genshin,hi3,hsr,nte | endfield,hi3,wuwa | - |
| `x86_64-windows` | `hid.dll` | 48.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `http.sys` | 48.0K | `conservative_keep` | - | - | HTTPService |
| `x86_64-windows` | `httpapi.dll` | 48.0K | `active_used` | hi3 | - | - |
| `x86_64-windows` | `iertutil.dll` | 48.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `rasapi32.dll` | 48.0K | `conservative_keep` | endfield,nte,pgr,silver_palace,stella_sora | endfield,nte,pgr,silver_palace,stella_sora | - |
| `x86_64-windows` | `vcruntime140_1.dll` | 48.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,nte,pgr | - |
| `x86_64-windows` | `wer.dll` | 48.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `wtsapi32.dll` | 48.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,nte,silver_palace | - |
| `x86_64-windows` | `cryptsp.dll` | 44.0K | `active_used` | arknights,stella_sora | endfield,silver_palace,wuwa | - |
| `x86_64-windows` | `kerberos.dll` | 44.0K | `active_used` | - | zzz | - |
| `x86_64-windows` | `msls31.dll` | 44.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `packager.dll` | 44.0K | `active_used` | - | stella_sora | - |
| `x86_64-windows` | `sspicli.dll` | 44.0K | `active_used` | - | - | - |
| `x86_64-windows` | `start.exe` | 44.0K | `core_runtime` | - | aniimo,arknights,endfield,genshin,gfl2 | FakeDllsWin32 |
| `x86_64-windows` | `winexinput.sys` | 44.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | InfFiles |
| `x86_64-windows` | `bthprops.cpl` | 40.0K | `conservative_keep` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,endfield,genshin | - |
| `x86_64-windows` | `cng.sys` | 40.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `compstui.dll` | 40.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `dcomp.dll` | 40.0K | `active_used` | arknights,pgr,stella_sora,wuwa | arknights,nte,silver_palace,wuwa,zzz | - |
| `x86_64-windows` | `dhcpcsvc.dll` | 40.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | arknights,endfield,nte,silver_palace,wuwa | - |
| `x86_64-windows` | `fltlib.dll` | 40.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `mouhid.sys` | 40.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | InfFiles |
| `x86_64-windows` | `msacm32.drv` | 40.0K | `active_used` | - | wuwa | - |
| `x86_64-windows` | `msvcp140_2.dll` | 40.0K | `active_used` | - | petit_planet | - |
| `x86_64-windows` | `mswsock.dll` | 40.0K | `active_used` | - | gfl2,wuwa | - |
| `x86_64-windows` | `npptools.dll` | 40.0K | `active_used` | - | zzz | - |
| `x86_64-windows` | `nsi.dll` | 40.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `regsvr32.exe` | 40.0K | `core_runtime` | - | - | - |
| `x86_64-windows` | `rpcss.exe` | 40.0K | `core_runtime` | - | aniimo,arknights,bootstrap,endfield,genshin | FakeDllsWow64,RpcSsService |
| `x86_64-windows` | `schannel.dll` | 40.0K | `active_used` | - | genshin,hi3,nte,petit_planet,pgr | Misc |
| `x86_64-windows` | `scsiport.sys` | 40.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `tdh.dll` | 40.0K | `active_used` | aniimo,gfl2 | aniimo,gfl2 | - |
| `x86_64-windows` | `tdi.sys` | 40.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `vcruntime140.dll` | 40.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,nte,pgr | - |
| `x86_64-windows` | `winebrowser.exe` | 40.0K | `conservative_keep` | - | - | Classes |
| `x86_64-windows` | `wineusb.sys` | 40.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | InfFiles |
| `x86_64-windows` | `avicap32.dll` | 36.0K | `already_rust` | wuwa | wuwa | - |
| `x86_64-windows` | `avrt.dll` | 36.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | arknights,endfield,gfl2,hi3,petit_planet | - |
| `x86_64-windows` | `cryptbase.dll` | 36.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `cryptdll.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `d3d12core.dll` | 36.0K | `active_used` | - | endfield,gfl2,silver_palace | - |
| `x86_64-windows` | `dhcpcsvc6.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `dxcore.dll` | 36.0K | `active_used` | nte | nte | - |
| `x86_64-windows` | `faultrep.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `fontsub.dll` | 36.0K | `active_used` | arknights,endfield,pgr,silver_palace,stella_sora | - | - |
| `x86_64-windows` | `hrtfapo.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `initpki.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `mscat32.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `mssign32.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `mssip32.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `msvcp140_atomic_wait.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `netutils.dll` | 36.0K | `active_used` | - | aniimo,arknights,endfield,genshin,hi3 | - |
| `x86_64-windows` | `newdev.dll` | 36.0K | `active_used` | - | - | - |
| `x86_64-windows` | `plugplay.exe` | 36.0K | `core_runtime` | - | aniimo,arknights,bootstrap,endfield,genshin | FakeDllsWow64,PlugPlayService |
| `x86_64-windows` | `powrprof.dll` | 36.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,genshin,gfl2,hi3 | - |
| `x86_64-windows` | `profapi.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `psapi.dll` | 36.0K | `active_used` | aniimo,endfield,genshin,gfl2,hi3 | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `qwave.dll` | 36.0K | `active_used` | aniimo,endfield,petit_planet,zzz | petit_planet,zzz | - |
| `x86_64-windows` | `rstrtmgr.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `rundll32.exe` | 36.0K | `core_runtime` | - | aniimo,arknights,endfield,genshin,gfl2 | Classes |
| `x86_64-windows` | `sfc_os.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `softpub.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `svchost.exe` | 36.0K | `core_runtime` | - | aniimo,arknights,bootstrap,endfield,genshin | AudioEndpointBuilderService,BITSService,EventLogService,FontCacheService,LanmanServerService,ScardSvrService,StiService,TaskSchedulerService |
| `x86_64-windows` | `tbs.dll` | 36.0K | `active_used` | endfield,silver_palace,wuwa | endfield,silver_palace,wuwa | - |
| `x86_64-windows` | `usbd.sys` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `userenv.dll` | 36.0K | `active_used` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `wdfldr.sys` | 36.0K | `active_used` | genshin,hi3,hsr,nte,petit_planet | hi3 | - |
| `x86_64-windows` | `websocket.dll` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `wevtapi.dll` | 36.0K | `active_used` | arknights,endfield,genshin,hi3,hsr | endfield,silver_palace,wuwa,zzz | - |
| `x86_64-windows` | `winewayland.drv` | 36.0K | `active_used` | - | aniimo,gfl2,hsr,petit_planet,pgr | - |
| `x86_64-windows` | `winex11.drv` | 36.0K | `active_used` | - | arknights,endfield,genshin,hi3,nte | Debugger |
| `x86_64-windows` | `winprint.dll` | 36.0K | `active_used` | - | pgr,stella_sora | FakeDlls,FakeDllsWow64,RegisterDllsSection |
| `x86_64-windows` | `winusb.dll` | 36.0K | `active_used` | arknights,endfield,genshin,hi3,hsr | - | - |
| `x86_64-windows` | `wlanapi.dll` | 36.0K | `active_used` | hi3,hsr | arknights,hi3,hsr,zzz | - |
| `x86_64-windows` | `wldp.dll` | 36.0K | `active_used` | - | aniimo,endfield,nte,silver_palace,wuwa | - |
| `x86_64-windows` | `wmilib.sys` | 36.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `x3daudio1_7.dll` | 36.0K | `conservative_keep` | - | wuwa | - |
| `x86_64-windows` | `atlthunk.dll` | 32.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `bcryptprimitives.dll` | 32.0K | `active_used` | arknights,endfield,pgr,silver_palace,stella_sora | arknights,nte,silver_palace,wuwa | - |
| `x86_64-windows` | `difxapi.dll` | 32.0K | `already_rust` | - | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `icuuc.dll` | 32.0K | `active_used` | - | nte | - |
| `x86_64-windows` | `lsass.exe` | 32.0K | `core_runtime` | - | aniimo,arknights,bootstrap,endfield,genshin | SamSsService |
| `x86_64-windows` | `msimg32.dll` | 32.0K | `active_used` | pgr,wuwa | nte | - |
| `x86_64-windows` | `msvcp140_1.dll` | 32.0K | `active_used` | arknights,endfield,nte | arknights,endfield,nte | - |
| `x86_64-windows` | `nsiproxy.sys` | 32.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | NsiProxyService |
| `x86_64-windows` | `sensapi.dll` | 32.0K | `already_rust` | - | nte | - |
| `x86_64-windows` | `wevtsvc.dll` | 32.0K | `already_rust` | - | aniimo,arknights,endfield,genshin,gfl2 | EventLogServiceKeys |
| `x86_64-windows` | `wow64cpu.dll` | 32.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | CurrentVersionWow64.ntamd64,SessionMgr |
| `x86_64-windows` | `icuin.dll` | 28.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `shfolder.dll` | 28.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `winedevice.exe` | 28.0K | `core_runtime` | - | aniimo,arknights,bootstrap,endfield,genshin | FakeDllsPreInstall |
| `x86_64-windows` | `winehid.sys` | 28.0K | `active_used` | - | aniimo,arknights,endfield,genshin,gfl2 | InfFiles |
| `x86_64-windows` | `audioses.dll` | 24.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `iprop.dll` | 24.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `msvcp140_codecvt_ids.dll` | 24.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `stdole2.tlb` | 24.0K | `conservative_keep` | - | nte | FakeDllsWow64 |
| `x86_64-windows` | `wined3d.dll` | 16.5K | `already_rust` | - | aniimo,arknights,endfield,nte,pgr | - |
| `x86_64-windows` | `xinput1_4.dll` | 15.5K | `already_rust` | nte,silver_palace,zzz | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `xinput1_3.dll` | 15.0K | `already_rust` | - | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `xinputuap.dll` | 15.0K | `already_rust` | - | - | - |
| `x86_64-windows` | `lz32.dll` | 12.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `mferror.dll` | 12.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `stdole32.tlb` | 12.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `opengl32.dll` | 9.5K | `already_rust` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `icmp.dll` | 8.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `normaliz.dll` | 8.0K | `active_used` | arknights,endfield,genshin,hi3,hsr | aniimo,arknights,endfield,genshin,gfl2 | SessionMgr |
| `x86_64-windows` | `security.dll` | 8.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `sfc.dll` | 8.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `usp10.dll` | 8.0K | `active_used` | arknights,endfield,genshin,gfl2,hi3 | arknights,endfield,zzz | - |
| `x86_64-windows` | `wmi.dll` | 8.0K | `conservative_keep` | - | - | - |
| `x86_64-windows` | `steam.exe` | 4.5K | `core_runtime` | - | genshin,hi3,hsr,petit_planet,zzz | Classes,SteamClient,SteamClient64 |
| `x86_64-windows` | `xinput9_1_0.dll` | 3.5K | `already_rust` | - | nte | - |
| `x86_64-windows` | `version.dll` | 2.0K | `already_rust` | aniimo,arknights,endfield,genshin,gfl2 | aniimo,arknights,endfield,genshin,gfl2 | - |
| `x86_64-windows` | `l3codecx.ax` | 1.5K | `already_rust` | - | aniimo,gfl2,hi3,nte,pgr | RegisterDllsSection |
| `x86_64-windows` | `mfasfsrcsnk.dll` | 1.5K | `already_rust` | - | aniimo,gfl2,hi3,nte,pgr | RegisterDllsSection |
| `x86_64-windows` | `mfh264enc.dll` | 1.5K | `already_rust` | - | aniimo,gfl2,hi3,nte,pgr | RegisterDllsSection |
| `x86_64-windows` | `mfwmaaec.dll` | 1.5K | `already_rust` | - | aniimo,gfl2,hi3,nte,pgr | RegisterDllsSection |
| `x86_64-windows` | `msdaps.dll` | 1.5K | `already_rust` | - | - | FakeDlls,FakeDllsWow64 |
| `x86_64-windows` | `msisip.dll` | 1.5K | `already_rust` | - | aniimo,gfl2,hi3,nte,pgr | RegisterDllsSection |
| `x86_64-windows` | `msxml3.dll` | 1.5K | `already_rust` | - | - | FakeDlls,FakeDllsWow64 |
| `x86_64-windows` | `msxml6.dll` | 1.5K | `already_rust` | - | - | FakeDlls,FakeDllsWow64 |
| `x86_64-windows` | `oledb32.dll` | 1.5K | `already_rust` | - | - | FakeDlls,FakeDllsWow64 |
| `x86_64-windows` | `wmadmod.dll` | 1.5K | `already_rust` | - | - | RegisterDllsSection |
| `x86_64-windows` | `wmvdecod.dll` | 1.5K | `already_rust` | - | - | RegisterDllsSection |

## Field Findings Note

- `actxprxy.dll`: absent from baseline `dist/`; verify manually on fresh-prefix WuWa login webview (`KRWebClient.exe` / built-in vs system browser).
- `c_10000.nls`: absent from baseline `dist/`; verify manually on fresh-prefix HSR startup + `ZFGameBrowser`.

## Post-Prune Verification Summary (Wine `v11` + Ember 2 Rust)

### Test Suite Results
- `cargo test --workspace`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings**
- `python3 -m unittest discover -s tests -p "test_*.py" -v`: **PASS** (incl. `test_audit_dist_usage.py`, `test_trim_wine_share.py`, `test_rust_pe.py`)
- `bash tests/packaging_smoke.sh`: **`ALL CHECKS PASSED`**
- `dist/dolphin-proton-0.3.0/proton doctor`: **all `[OK]`** (`ntsync`, `x86-64-v3`, `nvapi`, `gstreamer` + bundled fallback)
- `scripts/e2e-games-test.py --duration 30` (fresh prefix): **`14 PASS, 0 WARN, 0 FAIL`** (`hsr` `33.7s`, `wuwa` `33.0s`, `endfield` `32.7s`, `silver_palace` `32.9s`, all 14 games green)

### Size & File Count Comparison vs Baseline (`f92ad4c`)
| Metric | Baseline (`f92ad4c`) | Fase 0 (`exp/phase0-dead-weight`) | Delta |
|---|---:|---:|---:|
| Total unpacked | `125,069,848 B` (`119.28 MiB`) | `106,371,081 B` (`101.44 MiB`) | **`-17.84 MiB` (`-15.0%`)** |
| Tarball `.tar.zst` | `28,709,148 B` (`27.38 MiB`) | `26,529,281 B` (`25.30 MiB`) | **`-2.08 MiB` (`-7.6%`)** |
| `shell32.dll` | `8,929,280 B` (`8.52 MiB`) | `1,265,664 B` (`1.21 MiB`) | **`-7.31 MiB`** |
| `seed.bin.zlib` | `420,169 B` (`410.3 KiB`) | `328,313 B` (`320.6 KiB`) | **`-89.7 KiB` (`-21.9%`)** |
| `x86_64-windows` | `471` files (`59.69 MiB`) | `283` files (`42.05 MiB`) | **`-188` files (`-17.64 MiB`)** |
| `share/wine/winmd` | `10` files (`108.5 KiB`) | `0` files (`0.0 KiB`) | **`-10` files (`-108.5 KiB`)** |

### Ember 2 Rust `#![no_std]` Replacements (Stripped Sizes)
- `avicap32.dll`: `36 KiB` → **`1,536 B`** (4 exact exports, 0 imports; `wuwa` static + runtime)
- `difxapi.dll`: `32 KiB` → **`1,536 B`** (12 exact exports, 0 imports; 14/14 games runtime; `i386-windows` kept as WoW64 stub source)
- `sensapi.dll`: `32 KiB` → **`1,536 B`** (3 exact exports, 0 imports; `nte` runtime)
- `wevtsvc.dll`: `32 KiB` → **`2,560 B`** (`ServiceMain`, `advapi32`+`kernel32` only; 14/14 games runtime)

### Interactive Fresh-Prefix Webview Verification (PASS)
- `wuwa` (`--duration 180`): **`PASS` (`183.4s`, `20,724` lines, `dxvk,vkd3d,swapchain`)** — `KRWebRender.exe` ran normally (`160` log lines), `0` `actxprxy.dll` / `import_dll` / `loader_section` errors.
- `hsr` (`--duration 180`): **`PASS` (`183.1s`, `1,503` lines, `dxvk,vkd3d,swapchain`)** — `ZFGameBrowser.exe` ran normally (`10` log lines), `0` `c_10000.nls` / `err:nls` / `import_dll` / `loader_section` errors.
