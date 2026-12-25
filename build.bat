@echo off
setlocal
set "PATH=C:\msys64\ucrt64\bin;%PATH%"

set "SRCS=src\main.cpp src\utils.cpp src\parser.cpp src\analyzer.cpp src\callgraph.cpp src\anti_tamper_analyzer.cpp src\ai_summarizer.cpp src\reporter.cpp src\process_manager.cpp src\dump_validator.cpp src\memory_map_builder.cpp src\pe_analyzer.cpp src\pe_reconstructor.cpp src\memory_dumper.cpp src\sandbox_manager.cpp src\decompile_manager.cpp src\analysis_pipeline.cpp src\tui.cpp"
set "LIBS=-lpsapi -ldbghelp -luser32 -lbcrypt -ladvapi32 -lwintrust -lcrypt32"

where g++ >nul 2>&1
if not errorlevel 1 (
    echo [BUILD] Compiling DecompiledAnalyser.exe with MinGW g++ C++20...
    g++ -std=c++20 -O3 -Wall -Wextra -pthread -static %SRCS% -o DecompiledAnalyser.exe %LIBS%
    if errorlevel 1 (
        echo [BUILD] Compilation failed!
        exit /b 1
    )
    echo [BUILD] Success: DecompiledAnalyser.exe
    exit /b 0
)

where cl >nul 2>&1
if not errorlevel 1 (
    echo [BUILD] Compiling DecompiledAnalyser.exe with MSVC cl...
    cl /std:c++20 /O2 /W4 /EHsc /utf-8 %SRCS% /Fe:DecompiledAnalyser.exe psapi.lib dbghelp.lib user32.lib bcrypt.lib advapi32.lib wintrust.lib crypt32.lib
    if errorlevel 1 exit /b 1
    exit /b 0
)

echo [ERROR] Neither g++ nor MSVC cl found in PATH.
exit /b 1
