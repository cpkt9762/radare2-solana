# sBPF Function Signature Database: SDB vs IDA FLIRT

This document compares radare2's SDB-based zignature system with IDA's FLIRT signature format, specifically for Solana sBPF program analysis.

## Overview

Function signature databases enable automatic identification of known functions in stripped binaries. Both radare2 and IDA Pro provide signature-based function recognition, but with fundamentally different approaches:

| Aspect | radare2 SDB | IDA FLIRT |
|--------|-------------|-----------|
| Format | Key-value database | Prefix tree (trie) |
| Storage | Text or binary CDB | Binary compressed |
| Matching | Byte pattern + mask | CRC16 + pattern |
| Namespace | Built-in signspace | Library name only |
| Extensibility | Append/merge | Requires recompilation |

## radare2 SDB Format

### Text Format

SDB uses a simple `key=value` text format for human-readable storage:

```
zign|namespace|function_name=b:deadbeef...,m:ffffffff...,o:0,n:original_name
```

### Binary Format (CDB)

The binary format uses a modified CDB (Constant Database) with a 1024-byte header. CDB provides O(1) lookup performance for read-heavy workloads.

### Key Structure

Zignature keys follow the pattern:
```
zign|{signspace}|{function_name}
```

Where:
- `zign` - Fixed prefix identifying signature entries
- `signspace` - Namespace for grouping signatures (e.g., `solana_program:1.18.0:sbpfv0:rustc1.75`)
- `function_name` - The identified function name

### Value Fields

Each signature value contains multiple fields separated by commas:

| Field | Prefix | Description |
|-------|--------|-------------|
| Bytes | `b:` | Hex-encoded byte pattern |
| Mask | `m:` | Hex-encoded mask (1=match, 0=wildcard) |
| Offset | `o:` | Function offset within the pattern |
| Name | `n:` | Original function name |
| Refs | `r:` | Cross-references (call targets) |
| BBHash | `h:` | Basic block hash for structural matching |
| Graph | `g:` | Control flow graph metrics |
| Types | `t:` | Type information |
| Vars | `v:` | Variable information |

Example:
```
zign|solana_program:1.18.0:sbpfv0:rustc1.75|invoke_signed=b:85100000000000007b1af8ff00000000...,m:ffffffffffffffffffffffffffffffff...,o:0,n:invoke_signed
```

### Namespace Character Validation

radare2's `r_name_check()` function validates namespace characters. The allowed character set is:

```c
// From libr/util/name.c
static const bool valid_name_char[256] = {
    ['.'] = true,
    ['0'-'9'] = true,
    [':'] = true,
    ['A'-'Z'] = true,
    ['_'] = true,
    ['a'-'z'] = true,
};
```

**Allowed characters**: `a-z`, `A-Z`, `0-9`, `_`, `.`, `:`

**NOT allowed**: `-`, `/`, `@`, `#`, `$`, etc.

This means namespace strings like `solana_program:1.18.0:sbpfv0:rustc1.75` are valid, but `solana-program` would fail validation.

## IDA FLIRT Format

### Structure

FLIRT (Fast Library Identification and Recognition Technology) uses a prefix tree (trie) structure for efficient pattern matching:

1. **Header** - Version-specific metadata
2. **Tree Nodes** - Prefix patterns with children
3. **Leaf Modules** - Function definitions with CRC16 validation

### Header Versions

IDA FLIRT has evolved through multiple versions:

```c
// From libr/anal/flirt.c
typedef struct idasig_v5_t {
    ut8 magic[6];        // "IDASGN"
    ut8 version;         // 5-10
    ut8 arch;
    ut32 file_types;
    ut16 os_types;
    ut16 app_types;
    ut16 features;
    ut16 old_n_functions;
    ut16 crc16;
    ut8 ctype[12];
    ut8 library_name_len;
    ut16 ctypes_crc16;
} idasig_v5_t;

// Version 6-7 adds:
typedef struct idasig_v6_v7_t {
    ut32 n_functions;
} idasig_v6_v7_t;

// Version 8-9 adds:
typedef struct idasig_v8_v9_t {
    ut16 pattern_size;
} idasig_v8_v9_t;

// Version 10 adds:
typedef struct idasig_v10_t {
    ut16 unknown;
} idasig_v10_t;
```

### Pattern Matching

FLIRT uses a two-stage matching process:

1. **Prefix Match** - First 32 bytes of function prologue
2. **CRC16 Validation** - Checksum of variable-length tail bytes

This approach handles:
- Relocatable addresses (wildcards in pattern)
- Multiple functions with same prologue (CRC disambiguation)
- Collision resolution via tail bytes

## Comparison

### Matching Precision

| Aspect | SDB | FLIRT |
|--------|-----|-------|
| Pattern length | Variable | 32 bytes + tail |
| Wildcard support | Per-byte mask | Per-nibble |
| Collision handling | Multiple matches | CRC16 + tail |
| False positives | Higher | Lower |

### Storage Efficiency

| Aspect | SDB | FLIRT |
|--------|-----|-------|
| Compression | None (text) / CDB (binary) | Prefix tree + compression |
| Deduplication | None | Shared prefixes |
| Typical size | Larger | Smaller |

### Extensibility

| Aspect | SDB | FLIRT |
|--------|-----|-------|
| Adding signatures | Append/merge | Recompile with FLAIR |
| Namespace support | Built-in signspace | Library name only |
| Runtime modification | Yes | No |

## rasign2 Usage

### Generating Signatures from rlib Archives

```bash
# Generate SDB from a single rlib with namespace
rasign2 -a -s "solana_program:1.18.0:sbpfv0:rustc1.75" -o output.sdb input.rlib

# Merge multiple rlibs into one SDB (accumulative)
rasign2 -a -s "ns1" -m -o merged.sdb file1.rlib
rasign2 -a -s "ns2" -m -o merged.sdb file2.rlib
```

### Command Options

| Flag | Description |
|------|-------------|
| `-a` | Process archive (rlib/ar) |
| `-s <name>` | Set signspace (namespace) |
| `-m` | Merge mode (append to existing SDB) |
| `-o <file>` | Output SDB file |
| `-S` | Input is SDB (for merging SDB files) |

### Loading and Matching in r2

```bash
# Load SDB signatures
r2 -a sbpf -c "zo signatures.sdb" program.so

# List available signspaces
r2 -c "zs" program.so

# Select all signspaces for matching
r2 -c "zs *" program.so

# Search for matches
r2 -c "z/" program.so

# Show matched functions
r2 -c "afl" program.so
```

## Namespace Design for sBPF

### Recommended Format

```
{crate}:{version}:{arch}:{tools}
```

Components:
- `crate` - Rust crate name (underscores, not hyphens)
- `version` - Semantic version (e.g., `1.18.0`)
- `arch` - Target architecture (`sbpfv0` or `sbpfv3`)
- `tools` - Toolchain identifier (e.g., `rustc1.75`, `v1_48`)

### Examples

```
solana_program:1.18.0:sbpfv0:rustc1.75
anchor_lang:0.29.0:sbpfv0:rustc1.75
pinocchio:0.5.0:sbpfv0:rustc1.84
```

### IDA FLIRT Conversion Namespace

When converting IDA FLIRT signatures to SDB:

```
ida:{sig_name}:{version}:ebpf
```

Example:
```
ida:solana_program_1_18_16:ebpf
ida:rust_core_1.75.0:ebpf
```

## FLIRT to SDB Conversion

### Limitation

The `zfz` command (FLIRT to zign conversion) is currently unimplemented in radare2:

```c
// From libr/core/cmd_zign.inc.c
case 'z': // "zfz"
    // TODO: convert flirt to zign
    break;
```

### Workaround

Use FLIRT matching to identify functions, then generate zigns for matched functions:

```bash
r2 -a sbpf -q -c "
    aaa;
    zfs /path/to/signature.sig;
    zs ida:signame:ebpf;
    afl~flirt. | while read addr name; do
        zaF \$addr;
    done;
    zos output.sdb
" program.so
```

## Best Practices

1. **Use consistent namespace format** - Follow `{crate}:{version}:{arch}:{tools}` convention
2. **Avoid invalid characters** - No hyphens or slashes in namespace strings
3. **Separate v0 and v3** - Maintain separate SDB files for sbpfv0 and sbpfv3
4. **Merge incrementally** - Use `-m` flag to accumulate signatures
5. **Document sources** - Track which rlibs/versions contributed to each SDB

## References

- [radare2 Book - Zignatures](https://book.rada.re/signatures/zignatures.html)
- [IDA FLIRT Documentation](https://hex-rays.com/products/ida/tech/flirt/)
- radare2 source: `libr/anal/sign.c`, `libr/anal/flirt.c`, `libr/util/name.c`
