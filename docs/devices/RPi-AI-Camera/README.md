# sony aitrios edge apps (raspberry pi ai camera / imx500) — confirmed vendor .aot

status: **positive** (2026-10-01). first vendor-built, publicly downloadable wamr `.aot`.

## source
- repo: SonySemiconductorSolutions/aitrios-sdk-edge-app, release **1.1.6** (2025-05-21)
- assets: `edge_app_<name>_arm64.aot_1.1.6.zip` x7 (classification, detection, draw,
  passthrough, posenet, segmentation, switch_dnn)
- package = `manifest.json` (`compiled_flg: true`) + dtdl `*_interface.json` +
  `*_configuration.json` + `<name>.arm64.aot`
- later releases (1.2.1 .. 1.7.0) ship only `.wasm` (`*_wasm_v2_*.zip`); aot is
  compiled per target. sdk readme documents `wamrc --target=xtensa --xip
  --enable-multi-thread` for xtensa targets (csv26 class).
- target device: raspberry pi (aarch64) + ai camera (imx500), evp agent.

## unaot results
- all 7 parse: **aot version 3** (older than prebuilt wamrc's v5), aarch64v8,
  features=0x6, ~290-330 funcs, 9 exports, ~2.4k `.rela.text` relocs.
- **known gap hit:** module imports host funcs (wasi + aitrios sdk natives), so
  export indices (e.g. `__main_argc_argv`=307 with 289 defined funcs) are absolute
  wasm indices -> symbolized table is shifted. need real `import_func_count`
  from INIT_DATA.

corpus: `reference/corpus/aitrios/{1.1.6,1.7.0}`
