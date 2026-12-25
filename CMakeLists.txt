cmake_minimum_required(VERSION 3.16)
project(DecompiledAnalyser LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(SOURCES
    src/main.cpp
    src/utils.cpp
    src/parser.cpp
    src/analyzer.cpp
    src/callgraph.cpp
    src/anti_tamper_analyzer.cpp
    src/ai_summarizer.cpp
    src/reporter.cpp
    src/process_manager.cpp
    src/dump_validator.cpp
    src/memory_map_builder.cpp
    src/pe_analyzer.cpp
    src/pe_reconstructor.cpp
    src/memory_dumper.cpp
    src/sandbox_manager.cpp
    src/decompile_manager.cpp
    src/analysis_pipeline.cpp
    src/tui.cpp
)

add_executable(DecompiledAnalyser ${SOURCES})

if(MINGW)
    target_compile_options(DecompiledAnalyser PRIVATE -Wall -Wextra -O3)
    target_link_options(DecompiledAnalyser PRIVATE -static -pthread)
elseif(MSVC)
    target_compile_options(DecompiledAnalyser PRIVATE /W4 /O2 /EHsc /utf-8)
endif()

if(WIN32)
    target_link_libraries(DecompiledAnalyser PRIVATE
        psapi
        dbghelp
        user32
        bcrypt
        advapi32
        wintrust
        crypt32
    )
endif()
