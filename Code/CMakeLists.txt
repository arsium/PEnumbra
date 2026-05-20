cmake_minimum_required(VERSION 3.29)
project(penumbra C ASM)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS}  -Os -s -fno-ident -fno-asynchronous-unwind-tables -fno-builtin -ffreestanding -mconsole -mnop-fun-dllimport -O2 -std=gnu89 ")
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -s -Wl,--section-alignment=0x10000 -Wl,--file-alignment=0x200")

# Rotate hash table every build so two binaries from the same source produce
# completely different HASH_* constants and DjbHash parameters.  Set
# ROTATE_HASHES=OFF if you want a reproducible build (the existing
# hash_table.h is then reused as-is).
option(ROTATE_HASHES "Regenerate hash_table.h with fresh random parameters on every build" ON)
if(ROTATE_HASHES)
    add_custom_target(rotate_hashes ALL
        COMMAND ${CMAKE_COMMAND} -E echo "Rotating hash_table.h..."
        COMMAND python "${CMAKE_SOURCE_DIR}/tools/gen_hashes.py"
        BYPRODUCTS "${CMAKE_SOURCE_DIR}/hash_table.h"
        COMMENT "Generate per-build randomized hash table"
        VERBATIM)
endif()

add_executable(penumbra main.c HostileHeader.h POC.c POC.h
        Example.h hash_table.h)
if(ROTATE_HASHES)
    add_dependencies(penumbra rotate_hashes)
endif()

# Combine all compiler flags into a single add_compile_options
add_compile_options(
        -ffreestanding                      # Avoid assumptions about standard library
        -fno-builtin                        # Disable GCC built-in functions
        -fno-ident                          # Remove identifying metadata
        -fno-asynchronous-unwind-tables     # Disable unwind tables for exceptions
        -Os                                 # Optimize for size
        -O2
        -std=gnu89
        -mconsole                          # Indicate Windows application -mwindows (use -mconsole for console apps)
)

# Linker options to exclude default libraries and specify custom entry point
target_link_options(penumbra PRIVATE
        -T${CMAKE_SOURCE_DIR}/no_idata.ld   # Use custom linker script
        -nostdlib                           # Do not link against standard libraries
        -nodefaultlibs                      # Avoid default libraries
        -Wl,-e,mainCRTStartup               # Define custom entry point
        -Wl,--gc-sections                   # Remove unused sections
        -Wl,--no-undefined                  # Ensure no undefined references
        -Wl,--no-insert-timestamp           # Prevent adding timestamp
        -Wl,--strip-all                     # Strip all symbols
        -Wl,-s                              # Remove all symbol table and relocation information
        -Wl,-x                              # Discard all local symbols
        -Wl,--disable-auto-import           # Do not create `.idata`
        -mnop-fun-dllimport
        -O2
        -std=gnu89
)

# Stack handling flags
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} \
    -fno-stack-protector \
    -mno-stack-arg-probe \
    -fno-stack-check"
)

set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} -ffreestanding -fno-builtin -O2")
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -s")