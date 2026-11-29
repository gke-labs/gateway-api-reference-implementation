# Informer Storage Engine Benchmarks: DiskStore vs BBolt vs In-Memory

This document records comparative benchmark measurements between the in-memory Informer, BBolt (`experiments/bboltcache`), and DiskStore / kubecache (`experiments/diskstore`), gathered on a single machine using shared harnesses.

## Environment

- **Date:** 2026-11-10
- **Commit:** commit 17a3ca2 plus this change
- **Machine:** AMD EPYC 9B14 (60 vCPUs, 235 GiB RAM, Linux 6.12.110+ x86_64)
- **Go Version:** `go1.27.3 linux/amd64`

---

## 1. Watch Ingestion Comparison (`TestWatchMemoryComparison`)

### Methodology
Evaluates streaming watch event ingestion of 10 KB ConfigMaps across three engines run in isolated worker subprocesses:
- **Stock Informer:** `client-go` `tools/cache.NewInformerWithOptions` (in-memory).
- **bbolt WatchLoop:** `bboltcache.BBoltIndexer` backed by bbolt (`NoSync: true`, `NoFreelistSync: true`, hybrid codec) driven by `WatchLoop`.
- **kubecache WatchLoop:** `kubecache.Indexer` backed by `engine.Open` (zstd compression, 8 MiB pool, hybrid codec) driven by `WatchLoop`.

### Results

| Watch Pipeline | Objects | Peak Heap | Steady Heap | Steady RSS | Bytes/Obj | Ingestion Rate | Disk Size |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Stock Informer | 1,000 | 20.9 MB | 10.9 MB | 55.0 MB | 11,408 B | 7,723 op/s | - |
| bbolt WatchLoop | 1,000 | 6.0 MB | 0.1 MB | 51.2 MB | 90 B | 4,962 op/s | 16.0 MB |
| kubecache WatchLoop | 1,000 | 35.6 MB | 12.5 MB | 62.9 MB | 13,080 B | 6,875 op/s | 3.4 MB |
| Stock Informer | 10,000 | 186.6 MB | 108.5 MB | 221.8 MB | 11,380 B | 7,385 op/s | - |
| bbolt WatchLoop | 10,000 | 10.2 MB | 0.5 MB | 171.7 MB | 49 B | 5,578 op/s | 144.2 MB |
| kubecache WatchLoop | 10,000 | 45.4 MB | 15.5 MB | 78.2 MB | 1,625 B | 8,590 op/s | 33.9 MB |
| Stock Informer | 50,000 | 905.7 MB | 541.4 MB | 957.4 MB | 11,353 B | 8,272 op/s | - |
| bbolt WatchLoop | 50,000 | 12.9 MB | 1.4 MB | 180.2 MB | 30 B | 5,886 op/s | 641.1 MB |
| kubecache WatchLoop | 50,000 | 72.1 MB | 27.4 MB | 107.1 MB | 574 B | 8,301 op/s | 105.1 MB |

---

## 2. Storage & Recompute Measurement Suite (`TestDiskStore_Versus_BBolt_MeasurementSuite`)

### Methodology
Evaluates isolated worker subprocesses across four 10 KB object corpora:
1. **Config Text (JSON):** 2,500 objects (~24.4 MB raw)
2. **TLS Material (PEM):** 2,500 objects (~24.4 MB raw)
3. **Random Incompressible Bytes:** 2,500 objects (~24.4 MB raw)
4. **Mixed Realistic Corpus:** 10,000 objects (~97.7 MB raw)

Engines evaluated:
- **In-Memory Informer:** Standard `tools/cache.Indexer`.
- **BBolt (`mmap` + `NoSync`):** `bboltcache.BBoltIndexer` with ephemeral AES-GCM encryption.
- **DiskStore (None):** Uncompressed DiskStore with default 8 MiB block pool (2,048 blocks).
- **DiskStore (zstd):** Zstd-compressed DiskStore with default 8 MiB block pool (2,048 blocks).
- **DiskStore (None, 64 MB pool):** Uncompressed DiskStore with 64 MiB block pool (16,384 blocks) sized to retain the 1,000-object working set in memory.

### Storage, Memory & Write Performance

In this table, the "WAL Size" column reports the WAL size retained at the end of the run rather than cumulative WAL bytes written.

| Corpus | Storage Engine | Heap In-Use | Process RSS | Heap File | WAL Size | Total Disk | Write Throughput | Recovery |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Config Text (2.5k)** | In-Memory Informer | 28.64 MB | 80.77 MB | - | - | 0 MB (RAM) | 8,529 op/s | - |
| | BBolt (mmap + NoSync) | 0.24 MB | 72.47 MB | 48.07 MB | 0.00 MB | 48.07 MB | 4,083 op/s | 4.8 ms |
| | DiskStore (None) | 14.27 MB | 65.41 MB | 39.81 MB | 8.87 MB | 48.68 MB | 5,866 op/s | 170 ms |
| | DiskStore (zstd) | 14.24 MB | 67.64 MB | 4.89 MB | 3.61 MB | 8.50 MB | 6,851 op/s | 43 ms |
| | DiskStore (None, 64 MB pool) | 73.59 MB | 148.55 MB | 39.08 MB | 8.86 MB | 47.94 MB | 6,605 op/s | 166 ms |
| **TLS Material (2.5k)** | In-Memory Informer | 30.12 MB | 81.50 MB | - | - | 0 MB (RAM) | 5,715 op/s | - |
| | BBolt (mmap + NoSync) | 0.30 MB | 74.99 MB | 48.06 MB | 0.00 MB | 48.06 MB | 3,253 op/s | 3.4 ms |
| | DiskStore (None) | 14.25 MB | 67.65 MB | 39.81 MB | 8.93 MB | 48.75 MB | 4,511 op/s | 161 ms |
| | DiskStore (zstd) | 14.46 MB | 70.06 MB | 9.77 MB | 6.38 MB | 16.15 MB | 4,356 op/s | 58 ms |
| | DiskStore (None, 64 MB pool) | 72.98 MB | 150.97 MB | 39.08 MB | 8.92 MB | 48.00 MB | 4,524 op/s | 166 ms |
| **Random Bytes (2.5k)** | In-Memory Informer | 27.34 MB | 61.66 MB | - | - | 0 MB (RAM) | 42,162 op/s | - |
| | BBolt (mmap + NoSync) | 0.24 MB | 70.72 MB | 48.06 MB | 0.00 MB | 48.06 MB | 7,658 op/s | 3.2 ms |
| | DiskStore (None) | 13.38 MB | 66.28 MB | 39.81 MB | 8.89 MB | 48.70 MB | 13,767 op/s | 159 ms |
| | DiskStore (zstd) | 13.45 MB | 68.90 MB | 39.81 MB | 8.89 MB | 48.70 MB | 11,136 op/s | 155 ms |
| | DiskStore (None, 64 MB pool) | 69.76 MB | 149.74 MB | 39.08 MB | 8.88 MB | 47.95 MB | 14,196 op/s | 347 ms |
| **Mixed Corpus (10k)** | In-Memory Informer | 115.98 MB | 207.12 MB | - | - | 0 MB (RAM) | 9,199 op/s | - |
| | BBolt (mmap + NoSync) | 0.72 MB | 175.63 MB | 144.25 MB | 0.00 MB | 144.25 MB | 4,023 op/s | 14 ms |
| | DiskStore (None) | 17.82 MB | 75.84 MB | 157.81 MB | 3.55 MB | 161.36 MB | 5,603 op/s | 538 ms |
| | DiskStore (zstd) | 17.91 MB | 78.53 MB | 121.93 MB | 14.46 MB | 136.39 MB | 5,450 op/s | 379 ms |
| | DiskStore (None, 64 MB pool) | 76.28 MB | 182.09 MB | 159.08 MB | 3.53 MB | 162.61 MB | 4,699 op/s | 524 ms |

### Recompute Read Latency

| Corpus | Storage Engine | Cold (0 refs) | Warm (0 refs) | Cold (10 refs) | Warm (10 refs) | Cold (1000 refs) | Warm (1000 refs) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Config Text** | In-Memory Informer | 0 µs | 0 µs | 6 µs | 6 µs | 290 µs | 290 µs |
| | BBolt (mmap + NoSync) | 4 µs | 0 µs | 143 µs | 8 µs | 21 ms | 978 µs |
| | DiskStore (None) | 0 µs | 0 µs | 3.0 ms | 177 µs | 302 ms | 293 ms |
| | DiskStore (zstd) | 0 µs | 0 µs | 263 µs | 195 µs | 16 ms | 16 ms |
| | DiskStore (None, 64 MB pool) | 0 µs | 0 µs | 226 µs | 85 µs | 11 ms | 19 ms |
| **TLS Material** | In-Memory Informer | 0 µs | 0 µs | 8 µs | 8 µs | 256 µs | 256 µs |
| | BBolt (mmap + NoSync) | 3 µs | 0 µs | 122 µs | 6 µs | 18 ms | 555 µs |
| | DiskStore (None) | 0 µs | 0 µs | 3.4 ms | 111 µs | 286 ms | 281 ms |
| | DiskStore (zstd) | 0 µs | 0 µs | 2.0 ms | 211 µs | 162 ms | 21 ms |
| | DiskStore (None, 64 MB pool) | 0 µs | 0 µs | 159 µs | 128 µs | 12 ms | 15 ms |
| **Random Bytes** | In-Memory Informer | 0 µs | 0 µs | 9 µs | 9 µs | 254 µs | 254 µs |
| | BBolt (mmap + NoSync) | 3 µs | 0 µs | 146 µs | 7 µs | 20 ms | 530 µs |
| | DiskStore (None) | 0 µs | 0 µs | 2.9 ms | 104 µs | 285 ms | 282 ms |
| | DiskStore (zstd) | 0 µs | 0 µs | 2.9 ms | 81 µs | 272 ms | 274 ms |
| | DiskStore (None, 64 MB pool) | 0 µs | 0 µs | 200 µs | 116 µs | 11 ms | 13 ms |
| **Mixed Corpus** | In-Memory Informer | 0 µs | 0 µs | 13 µs | 13 µs | 359 µs | 359 µs |
| | BBolt (mmap + NoSync) | 3 µs | 0 µs | 167 µs | 11 µs | 20 ms | 598 µs |
| | DiskStore (None) | 0 µs | 0 µs | 2.6 ms | 104 µs | 373 ms | 380 ms |
| | DiskStore (zstd) | 0 µs | 0 µs | 2.6 ms | 149 µs | 348 ms | 21 ms |
| | DiskStore (None, 64 MB pool) | 0 µs | 0 µs | 5.3 ms | 94 µs | 423 ms | 26 ms |

---

## 3. Scope Differences and What the Harness Leaves Out

- **Block Pool Size and Warm Read Latencies:** The test suite configures DiskStore with a default 8 MiB block pool (2,048 blocks). When 1,000 uncompressed 10 KB objects (~10 MB working set) are read, they exceed this 8 MiB pool. During warm recomputes of 1,000 references, earlier pool blocks are evicted before reuse, forcing direct disk I/O on every lookup (~280–380 ms). When objects compress with zstd, the 1,000-object working set fits within the 8 MiB pool, reducing warm read latency to ~16–21 ms. Similarly, when DiskStore runs with a 64 MiB pool (16,384 blocks), the uncompressed working set remains in memory, reducing warm read latency from ~380 ms to ~19–26 ms.
- **Recovery Measurement:** Recovery values measure clean store reopen duration. For DiskStore, this measures `engine.Open`, which reads the checkpoint and scans physical blocks in the heap file to rebuild internal allocator and index tables (~40–538 ms). For BBolt, this measures `bbolt.Open`, which opens the file and creates its memory map without scanning or rebuilding index state (~3.2–14 ms).
- **Recompute Read Cost in Watch Harness:** `TestWatchMemoryComparison` measures watch event ingestion rate and idle memory usage; it does not measure recompute lookups against the ingested objects.
- **Encryption Settings:**
  - `TestWatchMemoryComparison` runs without payload encryption for both BBolt and kubecache (`NoopCipher` / no cipher).
  - `TestDiskStore_Versus_BBolt_MeasurementSuite` enables ephemeral AES-GCM encryption (`EphemeralAESGCMCipher`) for both BBolt and DiskStore.
  - Stock / In-Memory Informer stores plain Go structs in memory without encryption in both harnesses.
- **Caching Semantics under Recompute:** In the measurement suite, BBolt reads use `bboltcache.LazyResolver`, which memoizes deserialized Go object pointers across recomputes by `key@resourceVersion` and evicts unreferenced entries via `FinishRecompute()`. DiskStore reads in the suite call `GetByKey` directly on `kubecache.Indexer`, deserializing and decrypting from disk / block pool on each lookup unless cached by the caller.
- **Memory Classification & Accounting:** BBolt data pages reside in the operating system page cache via `mmap` (`file` memory in cgroup v2, reclaimable under kernel memory pressure), resulting in small Go heap usage but higher process RSS under load. DiskStore uses direct I/O with a bounded block pool arena, keeping RSS bounded while tracking secondary index keys in Go heap (`anon`).

---

## 4. Engine Write Volume and Amplification (`TestWriteMeasurement`)

### Methodology

Evaluates bytes handed to the filesystem, write operation counts, and sync operations in `experiments/diskstore/engine` using the seeded model-checked workload runner (`runTortureWorkload`) over 2,000 operations across 20 keys with clean closes:
- **Test Command:**
  ```bash
  DISKSTORE_MEASURE=1 go test -v -run ^TestWriteMeasurement$ ./experiments/diskstore/engine
  ```
- **Machine & Environment:** AMD EPYC 9B14 (60 vCPUs, 235 GiB RAM, Linux 6.12.110+ x86_64, `go1.27.4 linux/amd64`).
- **Filesystem Wrapper:** In-memory filesystem (`NewMemFS()`) wrapped by a test wrapper (`measureFS`), tracking write bytes, write calls, and fsync calls separated by file kind (`heap`, `wal`, `oversize`, `other`).
- **Engine Configuration:** Uncompressed store (`WithCompressionCodec(CodecNone)`), block pool of 4,096 blocks (16 MiB) sized large enough to hold all 20 keys without buffer eviction.
- **Workload & Durability Modes:** 2,000 operations (Puts and Deletes) using seed 42. Evaluated for value sizes of 256 bytes, 2 KiB, 16 KiB, and 256 KiB across three durability modes:
  1. *No Checkpoint:* No intermediate checkpoints or syncs; modifications are flushed and synced only on clean close.
  2. *Checkpoint / 1k ops:* Store checkpoints every 1,000 operations, flushing dirty pages to the heap file, syncing the heap, and syncing the WAL.
  3. *Sync after each op:* Store calls `Sync()` after every put and delete operation.
  Each case concludes with a clean close, reopens the store, and verifies durable contents against the in-memory model map.

### What the Numbers Leave Out

These measurements record bytes handed to the filesystem layer via `File.WriteAt` calls and explicit `File.Sync` operations. They count filesystem-level I/O, not what physical storage devices write:
- **Underlying File System Journaling & Metadata:** Ext4, XFS, and ZFS perform journaling, allocation bitmap updates, and inode metadata updates that add writes not tracked here.
- **Device Flash Translation Layer (FTL) & Block Geometry:** Solid-state drives write in flash-page units (typically 4–16 KiB) and erase in flash-block units (several megabytes). Internal FTL garbage collection and wear leveling cause physical device write amplification that depends on drive firmware, wear, and over-provisioning.
- **Operating System Page Cache:** In non-direct I/O environments, operating system page cache buffering may coalesce or defer flushes before physical syncs.

### Results

| Value Size | Durability Mode | Payload Put | WAL Bytes | Heap Bytes | Oversize Bytes | Write Ratio | Syncs / Op |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 256 B | No Checkpoint | 357,120 B | 454,656 B | 20,480 B | 0 B | 1.34 | 0.0075 |
| 256 B | Checkpoint / 1k ops | 357,120 B | 466,944 B | 32,768 B | 0 B | 1.41 | 0.0100 |
| 256 B | Sync after each op | 357,120 B | 7,409,664 B | 20,480 B | 0 B | 20.82 | 0.9105 |
| 2 KiB | No Checkpoint | 2,820,096 B | 2,920,448 B | 98,304 B | 0 B | 1.07 | 0.0075 |
| 2 KiB | Checkpoint / 1k ops | 2,820,096 B | 2,928,640 B | 167,936 B | 0 B | 1.10 | 0.0100 |
| 2 KiB | Sync after each op | 2,820,096 B | 7,430,144 B | 98,304 B | 0 B | 2.67 | 0.9130 |
| 16 KiB | No Checkpoint | 23,166,976 B | 23,269,376 B | 819,200 B | 0 B | 1.04 | 0.0080 |
| 16 KiB | Checkpoint / 1k ops | 23,166,976 B | 23,277,568 B | 1,245,184 B | 0 B | 1.06 | 0.0105 |
| 16 KiB | Sync after each op | 23,166,976 B | 30,613,504 B | 819,200 B | 0 B | 1.36 | 0.9155 |
| 256 KiB | No Checkpoint | 370,671,616 B | 370,814,976 B | 13,107,200 B | 0 B | 1.04 | 0.0250 |
| 256 KiB | Checkpoint / 1k ops | 370,671,616 B | 370,827,264 B | 19,922,944 B | 0 B | 1.05 | 0.0210 |
| 256 KiB | Sync after each op | 370,671,616 B | 378,179,584 B | 13,107,200 B | 0 B | 1.06 | 0.9400 |

### Analysis & Comparison to Minimum Write Volume

The smallest possible write volume for durable storage in a write-ahead logged engine is one WAL record for each modification and one page flush for each changed page.

What the comparison shows and what it doesn't: the WAL carries each payload once plus framing, and heap writes depend on how often pages are flushed, which this workload makes rare.

- **WAL Framing Overhead:** Each WAL record includes a 24-byte record header (`RecordHeaderSize`), table name, key string, and CRC32 checksum. For 256 B values in buffered modes, this fixed framing overhead accounts for the 1.34–1.41 write ratio. As value size increases to 2 KiB, 16 KiB, and 256 KiB, payload bytes dominate the WAL records, keeping WAL write volume within 1% to 4% of payload bytes put.
- **Durability Modes and Heap Flushes:** The workload without sync calls `Sync` only at checkpoints or close, so it makes nothing durable until a checkpoint or close. In that setting, with no checkpoint, 1,395 puts of 256 bytes wrote 20,480 bytes to the heap, because the resident pages were flushed once at close. Checkpointing every 1,000 operations flushes dirty pages at each checkpoint boundary, increasing heap write volume from 20,480 B to 32,768 B for 256 B values, and from 13,107,200 B to 19,922,944 B for 256 KiB values.
- **Per-Operation Sync and WAL Block Padding:** In the "Sync after each op" mode, `Sync()` is called after each operation to make every modification immediately durable. Because WAL syncs pad unaligned trailing blocks with zeros up to the 4,096-byte boundary (`WALBlockSize`) before fsyncing, small 256 B puts write a full 4 KiB block per operation. This produces 7,409,664 bytes written to the WAL for 357,120 bytes of payload (a write ratio of 20.82 and 0.9105 syncs per operation). At 2 KiB values, block padding produces a 2.67 ratio. At 16 KiB and 256 KiB, values span multiple full blocks (4 and 64 blocks respectively), so trailing padding represents a much smaller fraction of total writes (ratios of 1.36 and 1.06).
- **WAL Segment Rollover:** The default WAL segment size is 16 MiB (`DefaultMaxSegmentSize`). For 256 KiB values, accumulating ~370 MB of writes causes segment rollover every 16 MiB, which explains the 0.0210–0.0250 syncs per operation observed even without explicit per-operation syncs.

---

## 5. Block-Level Encryption Measurement (`TestDiskStore_Versus_BBolt_MeasurementSuite`)

Measures DiskStore with block-level AES-256-XTS encryption enabled (across heap blocks, WAL segments, and oversize files) versus encryption disabled, alongside In-Memory Informer and BBolt.

### Environment & Commands

- **Date:** 2026-11-27
- **Machine:** AMD EPYC 9B14 (60 vCPUs, 235 GiB RAM, Linux 6.12.110+ x86_64)
- **Go Version:** `go1.27.4 linux/amd64`
- **Runs:** 3 runs per mode; tables below report the median across the 3 runs.
- **Commands:**
  ```bash
  # Encryption ON (DiskStore: AES-256-XTS block encryption; BBolt: AES-256-GCM)
  go test -v -count=1 -run=^TestDiskStore_Versus_BBolt_MeasurementSuite$ ./experiments/diskstore/kubecache

  # Encryption OFF (DiskStore: unencrypted; BBolt: NoopCipher)
  BENCHMARK_ENCRYPTION=off go test -v -count=1 -run=^TestDiskStore_Versus_BBolt_MeasurementSuite$ ./experiments/diskstore/kubecache
  ```

### Results: Encryption ON (AES-256-XTS Block Encryption, Median of 3 Runs)

In the Section 5 storage tables below, the "WAL Size" column reports the WAL size retained at the end of the run rather than cumulative WAL bytes written.

#### Storage, Memory & Write Performance

| Corpus | Storage Engine | Heap In-Use | Process RSS | Heap File | WAL Size | Total Disk | Write Time | Write Throughput | Recovery |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Configuration Text (JSON)** (2,500 objs) | In-Memory Informer | 28.70 MB | 81.05 MB | - | - | 0 MB (RAM) | 0.30 s | 8,295 op/s | - |
| | BBolt (mmap + NoSync) | 0.30 MB | 71.77 MB | 48.07 MB | 0.00 MB | 48.07 MB | 0.60 s | 4,149 op/s | 3.4 ms |
| | DiskStore (None) | 15.61 MB | 68.52 MB | 39.81 MB | 8.77 MB | 48.58 MB | 0.51 s | 4,882 op/s | 443 ms |
| | DiskStore (zstd) | 15.30 MB | 67.51 MB | 4.89 MB | 3.51 MB | 8.40 MB | 0.38 s | 6,542 op/s | 80 ms |
| | DiskStore (None, 64 MB pool) | 75.19 MB | 151.25 MB | 39.08 MB | 8.77 MB | 47.85 MB | 0.49 s | 5,150 op/s | 440 ms |
| **TLS Material (x509 PEM)** (2,500 objs) | In-Memory Informer | 30.08 MB | 82.17 MB | - | - | 0 MB (RAM) | 0.43 s | 5,763 op/s | - |
| | BBolt (mmap + NoSync) | 0.30 MB | 72.38 MB | 48.07 MB | 0.00 MB | 48.07 MB | 0.74 s | 3,371 op/s | 3.4 ms |
| | DiskStore (None) | 15.50 MB | 69.61 MB | 39.81 MB | 8.84 MB | 48.66 MB | 0.66 s | 3,803 op/s | 442 ms |
| | DiskStore (zstd) | 15.70 MB | 71.30 MB | 9.77 MB | 6.30 MB | 16.07 MB | 0.58 s | 4,325 op/s | 153 ms |
| | DiskStore (None, 64 MB pool) | 74.48 MB | 151.92 MB | 39.08 MB | 8.83 MB | 47.91 MB | 0.64 s | 3,931 op/s | 479 ms |
| **Random Incompressible Bytes** (2,500 objs) | In-Memory Informer | 27.35 MB | 62.23 MB | - | - | 0 MB (RAM) | 0.06 s | 43,026 op/s | - |
| | BBolt (mmap + NoSync) | 0.23 MB | 71.65 MB | 48.08 MB | 0.00 MB | 48.08 MB | 0.30 s | 8,464 op/s | 3.5 ms |
| | DiskStore (None) | 14.52 MB | 68.01 MB | 39.81 MB | 8.79 MB | 48.60 MB | 0.29 s | 8,488 op/s | 466 ms |
| | DiskStore (zstd) | 14.55 MB | 70.20 MB | 39.81 MB | 8.79 MB | 48.60 MB | 0.32 s | 7,845 op/s | 452 ms |
| | DiskStore (None, 64 MB pool) | 70.86 MB | 149.66 MB | 39.08 MB | 8.77 MB | 47.85 MB | 0.28 s | 8,943 op/s | 462 ms |
| **Mixed Realistic Corpus** (10,000 objs) | In-Memory Informer | 115.94 MB | 208.11 MB | - | - | 0 MB (RAM) | 1.06 s | 9,454 op/s | - |
| | BBolt (mmap + NoSync) | 0.64 MB | 173.57 MB | 144.25 MB | 0.00 MB | 144.25 MB | 2.36 s | 4,241 op/s | 14 ms |
| | DiskStore (None) | 19.69 MB | 78.16 MB | 157.81 MB | 3.20 MB | 161.01 MB | 2.16 s | 4,636 op/s | 1,487 ms |
| | DiskStore (zstd) | 19.69 MB | 80.88 MB | 121.94 MB | 14.05 MB | 136.01 MB | 2.03 s | 4,925 op/s | 971 ms |
| | DiskStore (None, 64 MB pool) | 78.40 MB | 186.53 MB | 159.08 MB | 3.15 MB | 162.23 MB | 2.52 s | 3,969 op/s | 1,490 ms |

#### Recompute Read Latency (Encryption ON, Median of 3 Runs)

| Corpus | Storage Engine | 0 refs (Cold / Warm) | 10 refs (Cold / Warm) | 1,000 refs (Cold / Warm) |
| :--- | :--- | :---: | :---: | :---: |
| **Configuration Text (JSON)** | In-Memory Informer | 0 µs | 12 µs | 353 µs |
| | BBolt (mmap + NoSync) | 3 µs / 0 µs | 166 µs / 7 µs | 18 ms / 564 µs |
| | DiskStore (None) | 0 µs / 0 µs | 2.5 ms / 73 µs | 299 ms / 301 ms |
| | DiskStore (zstd) | 0 µs / 0 µs | 227 µs / 124 µs | 14 ms / 13 ms |
| | DiskStore (None, 64 MB pool) | 0 µs / 0 µs | 210 µs / 81 µs | 6.6 ms / 9.0 ms |
| **TLS Material (x509 PEM)** | In-Memory Informer | 0 µs | 11 µs | 305 µs |
| | BBolt (mmap + NoSync) | 3 µs / 0 µs | 162 µs / 7 µs | 19 ms / 580 µs |
| | DiskStore (None) | 0 µs / 0 µs | 3.0 ms / 84 µs | 319 ms / 317 ms |
| | DiskStore (zstd) | 0 µs / 0 µs | 1.9 ms / 182 µs | 156 ms / 19 ms |
| | DiskStore (None, 64 MB pool) | 0 µs / 0 µs | 144 µs / 77 µs | 6.7 ms / 7.9 ms |
| **Random Incompressible Bytes** | In-Memory Informer | 0 µs | 15 µs | 307 µs |
| | BBolt (mmap + NoSync) | 4 µs / 1 µs | 173 µs / 7 µs | 19 ms / 558 µs |
| | DiskStore (None) | 0 µs / 0 µs | 3.2 ms / 66 µs | 321 ms / 326 ms |
| | DiskStore (zstd) | 0 µs / 0 µs | 3.0 ms / 50 µs | 329 ms / 325 ms |
| | DiskStore (None, 64 MB pool) | 0 µs / 0 µs | 133 µs / 67 µs | 6.0 ms / 6.0 ms |
| **Mixed Realistic Corpus** | In-Memory Informer | 0 µs | 14 µs | 360 µs |
| | BBolt (mmap + NoSync) | 4 µs / 0 µs | 145 µs / 11 µs | 20 ms / 635 µs |
| | DiskStore (None) | 0 µs / 0 µs | 3.0 ms / 66 µs | 406 ms / 411 ms |
| | DiskStore (zstd) | 0 µs / 0 µs | 2.7 ms / 143 µs | 354 ms / 14 ms |
| | DiskStore (None, 64 MB pool) | 0 µs / 0 µs | 5.1 ms / 73 µs | 461 ms / 7.4 ms |

### Results: Encryption OFF (Median of 3 Runs)

#### Storage, Memory & Write Performance

| Corpus | Storage Engine | Heap In-Use | Process RSS | Heap File | WAL Size | Total Disk | Write Time | Write Throughput | Recovery |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Configuration Text (JSON)** (2,500 objs) | In-Memory Informer | 28.58 MB | 79.87 MB | - | - | 0 MB (RAM) | 0.28 s | 8,775 op/s | - |
| | BBolt (mmap + NoSync) | 0.32 MB | 71.00 MB | 48.08 MB | 0.00 MB | 48.08 MB | 0.59 s | 4,252 op/s | 3.5 ms |
| | DiskStore (None) | 14.55 MB | 66.30 MB | 39.81 MB | 8.77 MB | 48.58 MB | 0.39 s | 6,469 op/s | 151 ms |
| | DiskStore (zstd) | 14.24 MB | 64.36 MB | 4.89 MB | 3.51 MB | 8.40 MB | 0.36 s | 6,860 op/s | 28 ms |
| | DiskStore (None, 64 MB pool) | 74.10 MB | 148.00 MB | 39.08 MB | 8.77 MB | 47.85 MB | 0.36 s | 6,881 op/s | 159 ms |
| **TLS Material (x509 PEM)** (2,500 objs) | In-Memory Informer | 30.09 MB | 80.25 MB | - | - | 0 MB (RAM) | 0.44 s | 5,714 op/s | - |
| | BBolt (mmap + NoSync) | 0.30 MB | 73.12 MB | 48.09 MB | 0.00 MB | 48.09 MB | 0.73 s | 3,414 op/s | 3.7 ms |
| | DiskStore (None) | 14.43 MB | 67.46 MB | 39.81 MB | 8.84 MB | 48.66 MB | 0.54 s | 4,651 op/s | 153 ms |
| | DiskStore (zstd) | 14.60 MB | 69.77 MB | 9.77 MB | 6.30 MB | 16.07 MB | 0.54 s | 4,632 op/s | 52 ms |
| | DiskStore (None, 64 MB pool) | 73.34 MB | 150.86 MB | 39.08 MB | 8.83 MB | 47.91 MB | 0.52 s | 4,785 op/s | 156 ms |
| **Random Incompressible Bytes** (2,500 objs) | In-Memory Informer | 27.34 MB | 61.89 MB | - | - | 0 MB (RAM) | 0.06 s | 43,196 op/s | - |
| | BBolt (mmap + NoSync) | 0.23 MB | 71.54 MB | 48.09 MB | 0.00 MB | 48.09 MB | 0.27 s | 9,415 op/s | 3.4 ms |
| | DiskStore (None) | 13.46 MB | 65.66 MB | 39.81 MB | 8.79 MB | 48.60 MB | 0.17 s | 14,880 op/s | 153 ms |
| | DiskStore (zstd) | 13.52 MB | 68.93 MB | 39.81 MB | 8.79 MB | 48.60 MB | 0.19 s | 13,296 op/s | 152 ms |
| | DiskStore (None, 64 MB pool) | 69.84 MB | 147.19 MB | 39.08 MB | 8.77 MB | 47.85 MB | 0.16 s | 15,955 op/s | 155 ms |
| **Mixed Realistic Corpus** (10,000 objs) | In-Memory Informer | 115.82 MB | 205.02 MB | - | - | 0 MB (RAM) | 1.07 s | 9,376 op/s | - |
| | BBolt (mmap + NoSync) | 0.72 MB | 174.93 MB | 144.25 MB | 0.00 MB | 144.25 MB | 2.27 s | 4,413 op/s | 15 ms |
| | DiskStore (None) | 18.45 MB | 76.50 MB | 157.81 MB | 3.20 MB | 161.01 MB | 1.65 s | 6,069 op/s | 518 ms |
| | DiskStore (zstd) | 18.47 MB | 80.14 MB | 121.94 MB | 14.09 MB | 136.02 MB | 1.82 s | 5,483 op/s | 389 ms |
| | DiskStore (None, 64 MB pool) | 77.32 MB | 183.33 MB | 159.08 MB | 3.15 MB | 162.23 MB | 2.06 s | 4,845 op/s | 563 ms |

#### Recompute Read Latency (Encryption OFF, Median of 3 Runs)

| Corpus | Storage Engine | 0 refs (Cold / Warm) | 10 refs (Cold / Warm) | 1,000 refs (Cold / Warm) |
| :--- | :--- | :---: | :---: | :---: |
| **Configuration Text (JSON)** | In-Memory Informer | 0 µs | 13 µs | 331 µs |
| | BBolt (mmap + NoSync) | 3 µs / 0 µs | 116 µs / 11 µs | 14 ms / 639 µs |
| | DiskStore (None) | 0 µs / 0 µs | 2.1 ms / 72 µs | 252 ms / 242 ms |
| | DiskStore (zstd) | 0 µs / 0 µs | 217 µs / 145 µs | 14 ms / 14 ms |
| | DiskStore (None, 64 MB pool) | 0 µs / 0 µs | 149 µs / 77 µs | 5.9 ms / 9.8 ms |
| **TLS Material (x509 PEM)** | In-Memory Informer | 0 µs | 10 µs | 403 µs |
| | BBolt (mmap + NoSync) | 3 µs / 0 µs | 117 µs / 7 µs | 15 ms / 632 µs |
| | DiskStore (None) | 0 µs / 0 µs | 2.6 ms / 91 µs | 270 ms / 275 ms |
| | DiskStore (zstd) | 0 µs / 0 µs | 1.5 ms / 186 µs | 167 ms / 20 ms |
| | DiskStore (None, 64 MB pool) | 0 µs / 0 µs | 133 µs / 83 µs | 6.8 ms / 8.1 ms |
| **Random Incompressible Bytes** | In-Memory Informer | 0 µs | 13 µs | 278 µs |
| | BBolt (mmap + NoSync) | 4 µs / 0 µs | 108 µs / 7 µs | 13 ms / 579 µs |
| | DiskStore (None) | 0 µs / 0 µs | 2.6 ms / 65 µs | 268 ms / 275 ms |
| | DiskStore (zstd) | 0 µs / 0 µs | 2.6 ms / 69 µs | 277 ms / 276 ms |
| | DiskStore (None, 64 MB pool) | 0 µs / 0 µs | 114 µs / 94 µs | 6.5 ms / 6.4 ms |
| **Mixed Realistic Corpus** | In-Memory Informer | 0 µs | 9 µs | 335 µs |
| | BBolt (mmap + NoSync) | 3 µs / 0 µs | 93 µs / 7 µs | 13 ms / 674 µs |
| | DiskStore (None) | 0 µs / 0 µs | 2.7 ms / 59 µs | 360 ms / 367 ms |
| | DiskStore (zstd) | 0 µs / 0 µs | 2.3 ms / 145 µs | 335 ms / 15 ms |
| | DiskStore (None, 64 MB pool) | 0 µs / 0 µs | 4.5 ms / 78 µs | 426 ms / 21 ms |

### Spread and Heap-Size Notes

- **Run-to-run spread (3 runs per mode):** Across the 3 runs, DiskStore write throughput was stable within ~2–5% for most rows (for example, Mixed Realistic Corpus `DiskStore (None)`: 4,608–4,638 op/s encrypted vs 6,016–6,145 op/s unencrypted; Random Incompressible Bytes `DiskStore (None)`: 8,448–8,560 op/s encrypted vs 14,667–15,205 op/s unencrypted). Individual runs occasionally experienced shared-host I/O stalls (e.g., one encryption-off TLS `DiskStore (None)` run dipped to 1,734 op/s versus 4,651 and 4,685 op/s on the other two runs, and one encryption-on Mixed `DiskStore (zstd)` run dipped to 3,044 op/s versus 4,925 and 4,957 op/s). Recovery times stayed consistent across all 3 runs, scaling roughly 2.5–3x with AES-256-XTS enabled because startup scans and decrypts every 4 KiB heap block.
- **Mixed-corpus `DiskStore (zstd)` heap file size:** AES-256-XTS transforms 4 KiB blocks in place with zero ciphertext expansion, so block and record sizes do not differ between encrypted and unencrypted stores. Across the 6 runs (3 encrypted, 3 unencrypted), Mixed Realistic Corpus `DiskStore (zstd)` reached `121.94–121.96 MB` in 5 runs and `89.98 MB` in 1 encrypted run. The difference comes from non-deterministic out-of-place flush ordering (`BlockPool` scans its `pageTable` map in randomized order during eviction and runs a wall-clock background cleaner) interacting with `BuddyAllocator`'s power-of-two growth and deferred frees between checkpoints; because `heap.db` is never shrunk, differing fragmentation shifts its high-water mark independently of encryption.

---

## 6. Cumulative WAL Bytes Written and Steady-State Heap File Size (`TestDiskStore_Versus_BBolt_MeasurementSuite`)

This run measures cumulative WAL bytes written alongside the steady-state heap file size (`heap.db`). It replaces the earlier combined `Total Disk` column so the table does not add a sawtooth WAL size to a steady-state file size.

- **Date:** 2026-11-27
- **Machine:** AMD EPYC 9B14 (60 vCPUs, 235 GiB RAM, Linux 6.12.110+ x86_64)
- **Go Version:** `go1.27.4 linux/amd64`
- **Runs:** 1 run (each number in the table below comes from a single run).
- **Command:**
  ```bash
  GOTOOLCHAIN=auto go test -v -count=1 -run=^TestDiskStore_Versus_BBolt_MeasurementSuite$ ./experiments/diskstore/kubecache
  ```

### Storage, Memory & Write Performance

`Heap File` is the steady-state size of `heap.db` for DiskStore, or the database file for BBolt. `WAL Bytes Written` is the cumulative byte volume written to WAL segment files during the run. `Retained WAL (End of Run)` is the WAL size left on disk when the run ends. Because checkpoints delete only whole 16 MiB segments behind the checkpoint, the retained WAL size rises and falls in a sawtooth up to 16 MiB plus any uncheckpointed writes.

| Corpus | Storage Engine | Heap In-Use | Process RSS | Heap File | WAL Bytes Written | Retained WAL (End of Run) | Write Time | Write Throughput | Recovery |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Configuration Text (JSON)** (2,500 objs) | In-Memory Informer | 28.59 MB | 79.62 MB | - | - | - | 0.28 s | 8,966 op/s | - |
| | BBolt (mmap + NoSync) | 0.33 MB | 71.03 MB | 48.09 MB | - | - | 0.60 s | 4,134 op/s | 3.9 ms |
| | DiskStore (None) | 15.59 MB | 69.08 MB | 39.81 MB | 24.77 MB | 8.77 MB | 0.50 s | 5,006 op/s | 434 ms |
| | DiskStore (zstd) | 15.33 MB | 67.10 MB | 4.89 MB | 3.51 MB | 3.51 MB | 0.38 s | 6,568 op/s | 80 ms |
| | DiskStore (None, 64 MB pool) | 75.15 MB | 151.58 MB | 39.08 MB | 24.76 MB | 8.77 MB | 0.49 s | 5,135 op/s | 432 ms |
| **TLS Material (x509 PEM)** (2,500 objs) | In-Memory Informer | 30.45 MB | 81.78 MB | - | - | - | 0.43 s | 5,819 op/s | - |
| | BBolt (mmap + NoSync) | 0.30 MB | 72.88 MB | 48.07 MB | - | - | 0.74 s | 3,394 op/s | 3.4 ms |
| | DiskStore (None) | 15.53 MB | 69.04 MB | 39.81 MB | 24.84 MB | 8.84 MB | 0.70 s | 3,554 op/s | 433 ms |
| | DiskStore (zstd) | 15.70 MB | 71.00 MB | 9.77 MB | 6.27 MB | 6.27 MB | 0.57 s | 4,405 op/s | 148 ms |
| | DiskStore (None, 64 MB pool) | 74.43 MB | 151.68 MB | 39.08 MB | 24.83 MB | 8.83 MB | 0.63 s | 3,947 op/s | 434 ms |
| **Random Incompressible Bytes** (2,500 objs) | In-Memory Informer | 27.37 MB | 61.47 MB | - | - | - | 0.06 s | 44,131 op/s | - |
| | BBolt (mmap + NoSync) | 0.23 MB | 71.05 MB | 48.08 MB | - | - | 0.29 s | 8,577 op/s | 3.2 ms |
| | DiskStore (None) | 14.49 MB | 68.17 MB | 39.81 MB | 24.79 MB | 8.79 MB | 0.29 s | 8,668 op/s | 639 ms |
| | DiskStore (zstd) | 14.60 MB | 67.21 MB | 39.81 MB | 24.79 MB | 8.79 MB | 0.42 s | 5,934 op/s | 553 ms |
| | DiskStore (None, 64 MB pool) | 70.82 MB | 150.73 MB | 39.08 MB | 24.77 MB | 8.77 MB | 0.29 s | 8,589 op/s | 461 ms |
| **Mixed Realistic Corpus** (10,000 objs) | In-Memory Informer | 116.46 MB | 203.57 MB | - | - | - | 1.05 s | 9,545 op/s | - |
| | BBolt (mmap + NoSync) | 0.68 MB | 174.30 MB | 144.23 MB | - | - | 2.35 s | 4,260 op/s | 14 ms |
| | DiskStore (None) | 19.75 MB | 77.27 MB | 157.81 MB | 99.18 MB | 3.20 MB | 2.15 s | 4,659 op/s | 1,497 ms |
| | DiskStore (zstd) | 19.48 MB | 81.24 MB | 121.96 MB | 46.11 MB | 14.12 MB | 2.05 s | 4,868 op/s | 1,010 ms |
| | DiskStore (None, 64 MB pool) | 78.33 MB | 185.43 MB | 159.08 MB | 99.14 MB | 3.15 MB | 2.49 s | 4,018 op/s | 1,462 ms |

### Key Observations

- **Configuration Text (JSON):** `zstd` writes 3.51 MB to the WAL against 24.77 MB uncompressed, an 85.8% reduction in WAL volume. The heap file drops from 39.81 MB to 4.89 MB.
- **TLS Material (x509 PEM):** `zstd` writes 6.27 MB to the WAL against 24.84 MB uncompressed, a 74.8% reduction. The heap file drops from 39.81 MB to 9.77 MB.
- **Random Incompressible Bytes:** The 10% savings threshold stores incompressible values raw, so `zstd` and uncompressed match on both WAL bytes written (24.79 MB) and heap file size (39.81 MB).
- **Mixed Realistic Corpus:** `zstd` writes 46.11 MB to the WAL against 99.18 MB uncompressed, a 53.5% reduction. The uncompressed run truncates six completed 16 MiB segments and leaves 3.20 MB in the active segment, whereas `zstd` truncates two segments and leaves 14.12 MB in the active segment.

---

## 7. Single-Pass Heap Recovery (`TestDiskStore_Benchmark_Worker`)

Measures DiskStore `Open` recovery duration before (commit `56c1146`, where `Recover` reads and decrypts `heap.db` in both Step 1 and Step 3) and after changing `Recover` to extract key index metadata and empty-page status during Step 1 so `Open` reads each heap block once.

### Environment & Methodology

- **Date:** 2026-11-27
- **Machine:** AMD EPYC 9B14 (60 vCPUs, 235 GiB RAM, Linux 6.12.110+ x86_64)
- **Go Version:** `go1.27.4 linux/amd64`
- **Runs:** 3 runs per configuration; tables report the median recovery time across the 3 runs.
- **Worker Invocation:** Isolated `TestDiskStore_Benchmark_Worker` subprocesses for `config-text` (2,500 objects) and `mixed` (10,000 objects) with `BENCHMARK_ENCRYPTION=on` (AES-256-XTS) and `BENCHMARK_ENCRYPTION=off`, matching `TestDiskStore_Versus_BBolt_MeasurementSuite`:
  ```bash
  BENCHMARK_WORKER=1 BENCHMARK_ENCRYPTION=on|off \
    BENCHMARK_CORPUS=config-text|mixed BENCHMARK_OBJECT_COUNT=2500|10000 \
    BENCHMARK_ENGINE=disk-none|disk-zstd|disk-none-largepool \
    GOTOOLCHAIN=auto go test -v -count=1 -run=^TestDiskStore_Benchmark_Worker$ ./experiments/diskstore/kubecache
  ```

### Recovery Time: Encryption ON (AES-256-XTS, Median of 3 Runs)

| Corpus | Storage Engine | Heap File | Before (Median) | After (Median) | Delta |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Configuration Text (JSON)** (2,500 objs) | DiskStore (None) | 39.81 MB | 408 ms | 227 ms | -44% |
| | DiskStore (zstd) | 4.89 MB | 68 ms | 49 ms | -28% |
| | DiskStore (None, 64 MB pool) | 39.08 MB | 409 ms | 234 ms | -43% |
| **Mixed Realistic Corpus** (10,000 objs) | DiskStore (None) | 157.81 MB | 1,476 ms | 720 ms | -51% |
| | DiskStore (zstd) | 121.94 MB | 908 ms | 509 ms | -44% |
| | DiskStore (None, 64 MB pool) | 159.08 MB | 1,519 ms | 762 ms | -50% |

### Recovery Time: Encryption OFF (Median of 3 Runs)

| Corpus | Storage Engine | Heap File | Before (Median) | After (Median) | Delta |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Configuration Text (JSON)** (2,500 objs) | DiskStore (None) | 39.81 MB | 145 ms | 73 ms | -50% |
| | DiskStore (zstd) | 4.89 MB | 22 ms | 14 ms | -37% |
| | DiskStore (None, 64 MB pool) | 39.08 MB | 171 ms | 116 ms | -32% |
| **Mixed Realistic Corpus** (10,000 objs) | DiskStore (None) | 157.81 MB | 518 ms | 242 ms | -53% |
| | DiskStore (zstd) | 121.95 MB | 346 ms | 205 ms | -41% |
| | DiskStore (None, 64 MB pool) | 159.08 MB | 546 ms | 248 ms | -55% |

### Observations

- Eliminating the second heap pass cuts `Open` recovery time by 43%–55% on the uncompressed configurations, where heap scanning and decryption dominate recovery.
- On `DiskStore (zstd)` (especially the 4.89 MB JSON heap file) and the unencrypted 64 MB pool JSON run, WAL scanning and block-pool arena allocation represent a larger share of `Open`, so removing the second heap pass reduces total recovery time by 28%–44%.

---

## 8. 4 KiB Block Cipher Microbenchmarks (`BenchmarkBlockCipher4KiB`)

Measures 4 KiB AES-256 block cipher throughput for `experiments/diskstore/xts` (amd64 AES-NI assembly path and pure Go path), `golang.org/x/crypto/xts`, and Go's standard library AES-256-CTR.

### Environment & Commands

- **Date:** 2026-11-29
- **Machine:** AMD EPYC 9B14 (60 vCPUs, 235 GiB RAM, Linux 6.12.110+ x86_64)
- **Go Version:** `go1.27.4 linux/amd64`
- **Runs:** 5 runs per build (`-count=5`); tables report the median across the 5 runs.
- **Commands:**
  ```bash
  # Default build (amd64 AES-NI assembly for experiments/diskstore/xts and crypto/aes)
  go test -run=^$ -bench=^BenchmarkBlockCipher4KiB$ -benchmem -count=5 ./experiments/diskstore/engine

  # Pure Go build (disables assembly in experiments/diskstore/xts and stdlib crypto/aes)
  go test -tags purego -run=^$ -bench=^BenchmarkBlockCipher4KiB$ -benchmem -count=5 ./experiments/diskstore/engine
  ```

### Results (Median of 5 Runs, 4 KiB Blocks)

| Implementation | Build | Median Latency | Median Throughput | Allocations |
| :--- | :--- | :---: | :---: | :---: |
| `DiskstoreXTS_Encrypt` (amd64 AES-NI asm) | default | 699.9 ns/op | 5,852.03 MB/s | 0 B/op, 0 allocs/op |
| `DiskstoreXTS_Decrypt` (amd64 AES-NI asm) | default | 700.3 ns/op | 5,848.89 MB/s | 0 B/op, 0 allocs/op |
| `DiskstoreXTS_Encrypt` (Go path) | `-tags purego` | 22,085 ns/op | 185.47 MB/s | 0 B/op, 0 allocs/op |
| `DiskstoreXTS_Decrypt` (Go path) | `-tags purego` | 21,850 ns/op | 187.46 MB/s | 0 B/op, 0 allocs/op |
| `XTS_Encrypt` (`golang.org/x/crypto/xts`) | default | 11,415 ns/op | 358.83 MB/s | 0 B/op, 0 allocs/op |
| `XTS_Decrypt` (`golang.org/x/crypto/xts`) | default | 11,307 ns/op | 362.26 MB/s | 0 B/op, 0 allocs/op |
| `XTS_Encrypt` (`golang.org/x/crypto/xts`) | `-tags purego` | 28,342 ns/op | 144.52 MB/s | 0 B/op, 0 allocs/op |
| `XTS_Decrypt` (`golang.org/x/crypto/xts`) | `-tags purego` | 28,385 ns/op | 144.30 MB/s | 0 B/op, 0 allocs/op |
| `AES256_CTR` (`crypto/aes` + `cipher.NewCTR`) | default | 626.9 ns/op | 6,533.91 MB/s | 0 B/op, 0 allocs/op |
| `AES256_CTR` (`crypto/aes` + `cipher.NewCTR`) | `-tags purego` | 21,452 ns/op | 190.94 MB/s | 0 B/op, 0 allocs/op |

### Observations

- Pipelining 8 AES blocks per loop iteration in `xts_amd64.s` reaches 5,852 MB/s for encryption and 5,849 MB/s for decryption on 4 KiB blocks, about 16x the throughput of `golang.org/x/crypto/xts` (359–362 MB/s) and within 11% of Go's standard library 8-way AES-NI `AES256_CTR` (6,534 MB/s).
- Building with `-tags purego` disables assembly in both `experiments/diskstore/xts` and Go's standard library `crypto/aes`, so both run software AES (~185–187 MB/s for `DiskstoreXTS` and ~144 MB/s for `golang.org/x/crypto/xts`). On the same machine before adding `xts_amd64.s` (commit `f53b4bf`), the Go XTS loop calling standard library AES-NI single-block `crypto/aes` measured 7,229 ns/op (566.58 MB/s) for encrypt and 7,204 ns/op (568.57 MB/s) for decrypt.

---

## 9. Switching the Engine from `golang.org/x/crypto/xts` to `experiments/diskstore/xts` (`TestDiskStore_Versus_BBolt_MeasurementSuite`)

This section compares DiskStore write throughput and recovery time with block-level AES-256-XTS encryption enabled before and after switching `experiments/diskstore/engine` from `golang.org/x/crypto/xts` to `experiments/diskstore/xts` (with the amd64 AES-NI assembly path active).

### Environment & Methodology

- **Date:** 2026-11-29
- **Machine:** AMD EPYC 9B14 (60 vCPUs, 235 GiB RAM, Linux 6.12.110+ x86_64)
- **Go Version:** `go1.27.4 linux/amd64`
- **Runs:** 3 runs before the change and 3 runs after the change. The table reports the median across the 3 runs.
- **Command:**
  ```bash
  BENCHMARK_ENCRYPTION=on GOTOOLCHAIN=auto go test -v -count=1 -run=^TestDiskStore_Versus_BBolt_MeasurementSuite$ ./experiments/diskstore/kubecache
  ```

### Write Throughput and Recovery Time: Encryption ON (Median of 3 Runs)

| Corpus | Storage Engine | Write Throughput Before | Write Throughput After | Throughput Delta | Recovery Before | Recovery After | Recovery Delta |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Configuration Text (JSON)** (2,500 objs) | DiskStore (None) | 4,775 op/s | 6,376 op/s | +34% | 216 ms | 79 ms | -63% |
| | DiskStore (zstd) | 6,615 op/s | 6,828 op/s | +3% | 53 ms | 23 ms | -57% |
| | DiskStore (None, 64 MB pool) | 5,223 op/s | 6,506 op/s | +25% | 224 ms | 94 ms | -58% |
| **TLS Material (x509 PEM)** (2,500 objs) | DiskStore (None) | 3,757 op/s | 4,567 op/s | +22% | 225 ms | 83 ms | -63% |
| | DiskStore (zstd) | 4,471 op/s | 4,682 op/s | +5% | 78 ms | 32 ms | -59% |
| | DiskStore (None, 64 MB pool) | 3,941 op/s | 4,461 op/s | +13% | 228 ms | 138 ms | -39% |
| **Random Incompressible Bytes** (2,500 objs) | DiskStore (None) | 8,469 op/s | 14,074 op/s | +66% | 217 ms | 82 ms | -62% |
| | DiskStore (zstd) | 8,126 op/s | 12,700 op/s | +56% | 212 ms | 79 ms | -63% |
| | DiskStore (None, 64 MB pool) | 9,037 op/s | 14,902 op/s | +65% | 227 ms | 95 ms | -58% |
| **Mixed Realistic Corpus** (10,000 objs) | DiskStore (None) | 4,625 op/s | 5,956 op/s | +29% | 760 ms | 262 ms | -66% |
| | DiskStore (zstd) | 4,988 op/s | 5,533 op/s | +11% | 502 ms | 232 ms | -54% |
| | DiskStore (None, 64 MB pool) | 3,948 op/s | 4,710 op/s | +19% | 726 ms | 311 ms | -57% |

### Observations

- Switching to `experiments/diskstore/xts` with the amd64 AES-NI assembly path cuts encrypted `Open` recovery time by 39%–66% across all twelve configurations, bringing encrypted recovery close to unencrypted recovery times.
- Write throughput increases by 13%–66% on uncompressed and incompressible workloads, where XTS encryption previously accounted for a large share of write CPU time.
- On compressed JSON and PEM workloads, zstd shrinks the encrypted byte volume, so serialization and compression dominate write time and throughput improves by 3%–5%.

---

## 10. Block Pool Lock Held Across Flush (Measured & Rejected)

This experiment measures keeping `BlockPool.mu` held across the staging copy, WAL sync (`wal.SyncThrough`), and direct I/O write in `flushBlockRunMayUnlock` (then `flushBlockRunUnlocked`), compared against releasing and re-acquiring `bp.mu` around the flush (baseline commit `2a86ffa1`).

**Decision:** Rejected. Holding `bp.mu` across flush I/O caused a ~46× regression in concurrent reader p99 latency (`45.8 µs` -> `2.11 ms`), a ~19× drop in completed reads during active writes, and a 21% drop in write throughput. `BlockPool` continues to release `bp.mu` across WAL sync and direct I/O. Helpers that may release and re-acquire `bp.mu` now use the `...MayUnlock` suffix and document that callers must re-check pool state after they return.

### Environment & Commands

- **Date:** 2026-11-29
- **Baseline Commit:** `2a86ffa1` (PR #1653 head)
- **Machine:** AMD EPYC 9B14 (60 vCPUs, 235 GiB RAM, Linux 6.12.110+ x86_64)
- **Go Version:** `go1.27.4 linux/amd64`
- **Runs:** 3 runs each before and after; tables report the median and full min–max range across the 3 runs.
- **Commands:**
  ```bash
  # Measurement 1: storage & recompute suite (3 runs each)
  GOTOOLCHAIN=auto go test -v -count=1 -timeout=15m -run=^TestDiskStore_Versus_BBolt_MeasurementSuite$ ./experiments/diskstore/kubecache

  # Measurement 2: concurrent readers during writes with small block pool forcing flushes (3 runs each)
  GOTOOLCHAIN=auto go test -v -count=1 -run=^TestDiskStore_ConcurrentReadersDuringWrites$ ./experiments/diskstore/kubecache
  ```

### Measurement 1: `TestDiskStore_Versus_BBolt_MeasurementSuite` (3 Runs Each, Encryption ON)

#### Write Throughput (Median and Min–Max Spread)

| Corpus | Storage Engine | Before (Median, Range) | After (Median, Range) | Delta |
| :--- | :--- | :---: | :---: | :---: |
| **Configuration Text (JSON)** (2,500 objs) | DiskStore (None) | 4,915 op/s (4,902–4,915) | 4,872 op/s (4,797–4,886) | -0.9% |
| | DiskStore (zstd) | 6,648 op/s (6,477–6,665) | 6,625 op/s (6,568–6,644) | -0.3% |
| | DiskStore (None, 64 MB pool) | 5,118 op/s (5,111–5,156) | 5,074 op/s (5,072–5,134) | -0.9% |
| **TLS Material (x509 PEM)** (2,500 objs) | DiskStore (None) | 3,778 op/s (3,760–3,782) | 3,743 op/s (3,691–3,798) | -0.9% |
| | DiskStore (zstd) | 4,481 op/s (4,439–4,486) | 4,437 op/s (4,345–4,478) | -1.0% |
| | DiskStore (None, 64 MB pool) | 3,928 op/s (3,921–3,942) | 3,938 op/s (3,882–4,054) | +0.3% |
| **Random Incompressible Bytes** (2,500 objs) | DiskStore (None) | 8,394 op/s (8,285–8,485) | 8,578 op/s (8,222–8,627) | +2.2% |
| | DiskStore (zstd) | 7,834 op/s (7,773–7,961) | 7,862 op/s (7,405–7,919) | +0.4% |
| | DiskStore (None, 64 MB pool) | 8,832 op/s (8,731–8,876) | 8,920 op/s (8,808–8,962) | +1.0% |
| **Mixed Realistic Corpus** (10,000 objs) | DiskStore (None) | 4,661 op/s (4,604–4,751) | 4,649 op/s (4,620–4,702) | -0.3% |
| | DiskStore (zstd) | 4,913 op/s (4,912–4,946) | 4,933 op/s (4,916–4,941) | +0.4% |
| | DiskStore (None, 64 MB pool) | 3,948 op/s (3,935–3,949) | 3,944 op/s (3,917–3,944) | -0.1% |

#### Recovery & 1,000-Ref Recompute Latency (Median and Min–Max Spread)

| Corpus | Storage Engine | Recovery Before | Recovery After | 1,000-Ref Cold (Before / After) | 1,000-Ref Warm (Before / After) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Configuration Text (JSON)** | DiskStore (None) | 219 ms (218–233) | 213 ms (213–216) | 300 ms (299–330) / 288 ms (286–311) | 312 ms (296–361) / 289 ms (289–300) |
| | DiskStore (zstd) | 45 ms (44–48) | 45 ms (44–45) | 15 ms (14–18) / 15 ms (13–15) | 14 ms (13–14) / 13 ms (13–13) |
| | DiskStore (None, 64 MB pool) | 231 ms (231–249) | 232 ms (230–233) | 6.3 ms (6.2–6.6) / 6.4 ms (6.3–8.7) | 8.6 ms (8.0–11.0) / 9.4 ms (8.8–12.0) |
| **TLS Material (x509 PEM)** | DiskStore (None) | 218 ms (216–228) | 214 ms (213–217) | 308 ms (306–313) / 301 ms (289–310) | 314 ms (309–322) / 299 ms (292–316) |
| | DiskStore (zstd) | 77 ms (74–81) | 72 ms (71–74) | 160 ms (153–183) / 164 ms (154–177) | 19 ms (18–19) / 19 ms (19–19) |
| | DiskStore (None, 64 MB pool) | 230 ms (226–236) | 240 ms (233–278) | 6.8 ms (6.5–7.1) / 6.9 ms (6.4–7.0) | 7.5 ms (7.1–8.8) / 7.4 ms (7.4–8.3) |
| **Random Incompressible Bytes** | DiskStore (None) | 221 ms (220–225) | 217 ms (210–220) | 322 ms (311–329) / 322 ms (297–336) | 325 ms (309–329) / 322 ms (298–330) |
| | DiskStore (zstd) | 216 ms (212–218) | 217 ms (213–228) | 325 ms (325–328) / 325 ms (313–377) | 328 ms (322–336) / 325 ms (309–368) |
| | DiskStore (None, 64 MB pool) | 237 ms (230–238) | 232 ms (228–248) | 6.4 ms (6.4–6.5) / 6.1 ms (5.7–6.7) | 6.5 ms (5.8–6.8) / 6.0 ms (5.9–6.2) |
| **Mixed Realistic Corpus** | DiskStore (None) | 731 ms (711–732) | 722 ms (706–739) | 420 ms (402–439) / 415 ms (409–428) | 428 ms (406–432) / 417 ms (415–419) |
| | DiskStore (zstd) | 497 ms (491–506) | 494 ms (493–501) | 368 ms (352–380) / 361 ms (360–364) | 14 ms (14–14) / 14 ms (13–14) |
| | DiskStore (None, 64 MB pool) | 741 ms (737–765) | 725 ms (723–733) | 469 ms (468–476) / 471 ms (466–478) | 7.4 ms (6.7–7.5) / 21.0 ms (12.0–21.0) |

### Measurement 2: `TestDiskStore_ConcurrentReadersDuringWrites` (3 Runs Each, Encryption ON)

Runs 1 writer performing 10,000 × 8 KiB `Put`s across 500 keys (`CodecNone`, AES-256-XTS encryption enabled) against a 256-block (1 MiB) block pool so writes continuously force eviction flushes (~191 MB `heap.db`), while 4 concurrent readers loop calling `Get` on 16 resident 1 KiB hot keys.

| Variant | Run | Write Throughput | Reads Completed | Read Latency p50 | Read Latency p99 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Before** (unlock `bp.mu` during flush) | 1 | 7,933 op/s | 1,645,604 | 860 ns | 47.2 µs |
| | 2 | 7,530 op/s | 1,949,876 | 790 ns | 45.8 µs |
| | 3 | 7,431 op/s | 1,963,669 | 790 ns | 45.5 µs |
| **Before (Median, Spread)** | - | **7,530 op/s** (7,431–7,933) | **1,949,876** (1.65M–1.96M) | **790 ns** (790–860 ns) | **45.8 µs** (45.5–47.2 µs) |
| **After** (hold `bp.mu` across flush) | 1 | 6,912 op/s | 95,824 | 510 ns | 2.11 ms |
| | 2 | 5,915 op/s | 103,095 | 490 ns | 2.26 ms |
| | 3 | 5,670 op/s | 121,487 | 450 ns | 1.93 ms |
| **After (Median, Spread)** | - | **5,915 op/s** (5,670–6,912) | **103,095** (95.8K–121.5K) | **490 ns** (450–510 ns) | **2.11 ms** (1.93–2.26 ms) |

### Observations & Outcome

- **Single-threaded / sequential suite (`TestDiskStore_Versus_BBolt_MeasurementSuite`):** Holding `bp.mu` across flushes had negligible effect on write throughput (all 12 rows within `-1.0%` to `+2.2%`, inside run-to-run variance) and recovery time, because writes and recompute reads run in separate phases with no concurrent readers during flushes.
- **Concurrent readers during forced flushes (`TestDiskStore_ConcurrentReadersDuringWrites`):** Holding `bp.mu` across WAL sync and direct I/O writes severely degraded concurrent read tail latency and throughput when writes forced flushes:
  - **Read p99 latency** rose from **45.8 µs** (45.5–47.2 µs) to **2.11 ms** (1.93–2.26 ms, ~46× higher), because readers pinning resident hot pages stalled on `bp.mu` for the full duration of each flush's WAL fsync and direct I/O write.
  - **Concurrent reads completed** during the write phase dropped ~19× (from ~1.95M to ~103K).
  - **Write throughput** dropped **-21%** (from 7,530 op/s to 5,915 op/s), as parked readers contended on `bp.mu` (triggering mutex starvation handoffs) with the writer's subsequent `AllocateNewPage`/`MarkDirty` calls.
  - **Read p50 latency** decreased from 790 ns to 490 ns between flushes because the slower writer acquired `bp.mu` less frequently during non-flush intervals, while the 99th percentile captured the multi-millisecond flush stalls.
- **Outcome:** We rejected holding `bp.mu` across flushes because of the ~46× reader p99 regression and ~19× drop in completed reads. `BlockPool` keeps releasing `bp.mu` during flush I/O. Helpers that may temporarily release `bp.mu` now use the `...MayUnlock` suffix and document that callers must re-check pool state after they return.

