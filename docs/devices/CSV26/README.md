# Rayprus CSV26 / Sony AITRIOS firmware

## Candidate image

The inspected archive is the official production firmware package for Rayprus CSV26 (also targets SZP123S-001), Console REST API V2:

CSV26 is a commercial compact edge AI camera based on Sony's IMX500 sensor. Sony's device page lists it for sale through distribution partners ([device details](https://www.aitrios.sony-semicon.com/edge-ai-devices)). The 1.6.0 package is dated March 24, 2026; Sony's July 21, 2026 release notes still list 1.6.0 as the latest V2 firmware ([release notes](https://developer.aitrios.sony-semicon.com/en/release-notes/2026-07-21)).

- Package: `CSV26_SZP123S-001_V2_20260130_1.6.0_prod.zip`
- Package version: `1.6.0`, package type `V2`
- Official download page: [AITRIOS Developer Edition, Console V2](https://developer.aitrios.sony-semicon.com/en/downloads/developer-edition/console-v2#edge)
- Local copy inspected: `/home/cocomelonc/Downloads/CSV26_SZP123S-001_V2_20260130_1.6.0_prod.zip`
- ZIP size: 4,379,239 bytes
- ZIP SHA-256: `db1c7ffa3d033bce97d13eeb7a9347f7885c3c08e427470be96b1f7c76c7f643`

The package manifest lists three update payloads:

| File | Size | Manifest type | SHA-256 |
| --- | ---: | --- | --- |
| `ota.bin` | 3,948,544 | processor firmware | `ae9d44e363aa4efd6c49596be311f80598e472209c33af90b552bb4baeab1e09` |
| `firmware.fpk` | 321,488 | sensor firmware | `775f093da5e84bfd2b3979613ecf4253bef54250554b2c1b33e96e0bd643ae5c` |
| `loader.fpk` | 29,328 | sensor loader | `391e94e59962de08caa411ccf98b4788694e537528800e23f0760b334742a618` |

## `.aot` scan

No `.aot` file is present as a ZIP member, and a byte scan of the extracted members found no WAMR AOT magic `00 61 6f 74` (`\0aot`; see [the format notes](../../FORMAT.md)). `binwalk` also found no recognized embedded files in the three payloads.

This package is **not a confirmed extractable `.aot` sample**. The payloads appear opaque and have very high byte entropy, especially `ota.bin`; the raw scan therefore cannot rule out an AOT module hidden inside compressed, encrypted, or otherwise wrapped firmware data. The public package manifest describes processor firmware, sensor firmware, and sensor loader, with no separate Edge Application payload.

AITRIOS distributes Edge Applications separately from device firmware. Its V1 application artifact may be a single `.wasm` or `.aot` file; V2 uses an Edge Application Package. See the [AITRIOS reference application notes](https://github.com/SonySemiconductorSolutions/aitrios-refapp-human-detection) and [Edge Application SDK](https://github.com/SonySemiconductorSolutions/aitrios-sdk-edge-app).

## Reproduce the archive scan

```sh
python3 - <<'PY'
from pathlib import Path
from zipfile import ZipFile
import re

archive = Path('/home/cocomelonc/Downloads/CSV26_SZP123S-001_V2_20260130_1.6.0_prod.zip')
magic = b'\x00aot'
with ZipFile(archive) as z:
    for item in z.infolist():
        if item.is_dir():
            continue
        data = z.read(item)
        hits = [m.start() for m in re.finditer(re.escape(magic), data)]
        print(item.filename, len(data), 'WAMR magic offsets:', hits)
PY
```
