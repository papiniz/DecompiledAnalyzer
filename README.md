# DecompiledAnalyser

A console-based reverse engineering helper for Windows, written in C++20. It does three things:

1. **Decompiler output analysis:** Parses `.c` / `.cpp` files exported from IDA/Hex-Rays or Ghidra and extracts functions, API calls, strings, IOCTL codes and the call graph.
2. **Static PE inspection:** Examines `.exe` / `.dll` / `.sys` files **without executing them**.
3. **Live memory acquisition:** Dumps a running process and rebuilds its Import Address Table (IAT) to produce a runnable PE.

> Use this tool only on files you own or are authorized to analyze. It is not a malware detection engine; findings are based on signatures and heuristic rules.

---

## Features

### Decompiler output analysis (`-i`)
- Function-boundary chunking with parallel processing (`parallel_workers`).
- API categorization: evasion/anti-analysis, code injection, persistence, cryptography (extensible via `config.yaml`).
- Hashed API resolution detection using **ROR13, DJB2, FNV-1a and CRC32** lookup tables.
- Anti-tamper analysis: debugger detection, timing checks, memory protection tricks, anti-dump techniques; findings are severity-weighted into a 0-100 risk score.
- Call graph extraction and role heuristics for kernel driver (`.sys`) patterns.
- x64dbg label script generation.

### Static PE inspection (`--pe-analyze`)
- Architecture, subsystem, SHA-256, **imphash**, section table, import/export listing.
- Entropy calculation, overlay and Rich Header detection, TLS callback parsing.
- Packer indicators (UPX, VMProtect, Themida, etc.).
- Authenticode signature status and signer via `WinVerifyTrust`.
- Anti-tamper findings on the PE itself.

### Live acquisition and PE reconstruction
- `--dump-pid`: delayed acquisition and dump.
- `--reconstruct-pid`: Scylla-style IAT scan with immediate PE reconstruction; OEP candidates are discovered automatically or supplied with `--oep`.
- `--analyze-exe`: launches the target in an isolated session, monitors it, dumps it and rebuilds the PE.
- `--inspect-pid`: summary of modules, threads and the virtual memory map.
- Minidump creation (full memory, handle and thread info).
- Windows Sandbox `.wsb` configuration generation (`--generate-wsb`); networking disabled, source folder mapped read-only.
- Dump validation and memory map building.

### Reporting
For each target, output is written to `output/<target>/`:

| File | Contents |
|---|---|
| `ozet.md`, `triage.md` | Short summary and triage notes |
| `report.md`, `report.html` | Full report |
| `summary.json`, `strings.json` | Machine-readable summary and strings |
| `analysis/apis.json`, `ioctls.json` | API and IOCTL lists |
| `analysis/anti_tamper.json` | Anti-tamper findings |
| `analysis/call_graph.json` | Call graph |
| `analysis/x64dbg_labels.txt` | Labels for x64dbg |
| `static/pe_analysis.json` | Static PE results |
| `runtime/*_reconstructed.exe`, `reconstruction_report.json` | Rebuilt PE and its report |

To list previous analyses: `DecompiledAnalyser.exe --history`

### Interactive UI (TUI)
Running with no arguments (or `--interactive`) opens a menu-driven console UI: process and window lists, module / virtual memory / thread views (`[D]` delayed acquire, `[R]` immediate PE rebuild), analysis tabs and a settings screen (worker count, delay, export formats, decompiler path, saving `config.yaml`).

---

## Requirements

- Windows 10/11 x64
- A C++20 compiler: **MinGW-w64 g++** (expected at `C:\msys64\ucrt64\bin` by default) or **MSVC**
- Linked Windows libraries: `psapi`, `dbghelp`, `user32`, `bcrypt`, `advapi32`, `wintrust`, `crypt32`
- Optional: Ghidra (`analyzeHeadless`) for automatic decompilation
- Optional: Windows Sandbox for isolated execution

Process dumping and reconstruction need access to the target process. The tool tries to acquire `SeDebugPrivilege`; some processes may require **running as Administrator**.

## Build

```bat
build.bat
```

`build.bat` looks for `g++` first (`-O3 -static`) and falls back to MSVC `cl`. Output: `DecompiledAnalyser.exe`.

With CMake:

```bat
cmake -S . -B build
cmake --build build --config Release
```

## Usage

```text
DecompiledAnalyser [options] | [target_file]

Modes:
  --interactive            Interactive TUI (default when no arguments)
  -i, --input <file.c>     Analyze Hex-Rays/Ghidra decompiled output
  --pe-analyze <binary>    Static PE inspection (.exe/.dll/.sys)
  --analyze-exe <target>   Run PE in isolated session, monitor, dump and rebuild
  --dump-pid <pid>         Delayed acquisition and dump of a running PID
  --reconstruct-pid <pid>  Immediate IAT/PE reconstruction from a PID
  --inspect-pid <pid>      Module/thread/memory summary of a PID
  --list-processes         Enumerate running processes
  --list-windows           Enumerate visible top-level windows
  --history                List analyzed targets in the output directory
  --generate-wsb <exe>     Generate a Windows Sandbox (.wsb) config

Options:
  -o, --output <dir>       Output directory (default: ./output)
  -d, --delay <sec>        Acquisition delay (default: config value or 18)
  -w, --workers <n>        Worker threads (0 = auto)
  -c, --config <yaml>      Config file path (default: config.yaml)
  --oep <hex>              Custom OEP (VA/RVA) for --reconstruct-pid
  --no-reconstruct         Skip PE rebuild during dump/sandbox runs
  -h, --help               Show help
```

Examples:

```bat
:: Analyze decompiled driver code
DecompiledAnalyser.exe -i Decompiled_WinNotifyCL.sys.c -o output

:: Inspect a PE without running it
DecompiledAnalyser.exe --pe-analyze C:\target\sample.dll

:: Dump a running process after 10 s and rebuild the PE
DecompiledAnalyser.exe --dump-pid 4242 -d 10

:: Immediate rebuild with a known OEP
DecompiledAnalyser.exe --reconstruct-pid 4242 --oep 0x1400

:: Generate a sandbox config
DecompiledAnalyser.exe --generate-wsb C:\target\sample.exe
```

## Configuration (`config.yaml`)

```yaml
engine:
  parallel_workers: 8
  chunk_strategy: "ast_function_boundary"
  max_function_lines: 2000
  strip_ida_comments: false
  # default_delay_seconds: 18
  # decompiler_path: "C:\\ghidra\\support\\analyzeHeadless.bat"

signatures:
  evasion: ["IsDebuggerPresent", "CheckRemoteDebuggerPresent"]
  injection: ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
  persistence: ["RegSetValueExA", "CreateServiceA"]
  cryptography: ["CryptEncrypt", "BCryptEncrypt"]

export:
  format: ["markdown", "json", "html"]
  include_full_callgraph: true
```

- Add new categories and API names under `signatures` to extend detection.
- When `decompiler_path` points to a Ghidra `analyzeHeadless` script, the tool attempts to generate the C output for a target binary itself.

## Windows Explorer context menu

Installed per user (`HKCU`), no administrator rights required:

```bat
install_context_menu.bat      :: .exe/.dll/.sys -> "Inspect PE", .c/.cpp -> "Analyze Decompiled C"
uninstall_context_menu.bat    :: removes the entries
```

The menu entries launch the app with `--pause-on-exit` so results stay readable after the window finishes. `install_context_menu.reg` / `register_context_menu.reg` are `.reg` alternatives (the latter also adds a sandbox analysis entry for `.exe`).

## Project layout

```text
src/
  main.cpp                 CLI entry point
  tui.cpp/.hpp             Interactive UI
  analysis_pipeline.*      Analysis flow and session history
  parser.* / analyzer.*    Decompiler output parsing and semantic analysis
  callgraph.*              Call graph
  anti_tamper_analyzer.*   Anti-tamper rules and risk score
  ai_summarizer.*          Summary / triage / x64dbg script generation
  reporter.*               Markdown, JSON, HTML output
  pe_analyzer.*            Static PE inspection
  pe_reconstructor.*       IAT/OEP detection and PE rebuild
  memory_dumper.*          Memory acquisition and minidump
  memory_map_builder.*     Memory map
  dump_validator.*         Dump validation
  process_manager.*        Process/module/thread/window enumeration
  sandbox_manager.*        Windows Sandbox .wsb generation
  decompile_manager.*      External decompiler (Ghidra headless) integration
  config.hpp, types.hpp, utils.*
```

## Known limitations

- Windows and the PE format only.
- Anti-tamper and packer detection is signature/string based and can miss new or custom protections.
- Whether a rebuilt PE runs depends on the target's protections; a runnable output is not guaranteed. Check the validation summary in `reconstruction_report.json`.
- Hashed API detection only covers APIs present in the built-in tables.
