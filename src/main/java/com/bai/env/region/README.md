# Memory Regions (`com.bai.env.region`)

## Overview
This package models the abstract memory regions used by BinAbsInspector's Value-Set Analysis (VSA) to partition addresses into distinct memory spaces: global memory (`Global`), CPU registers (`Reg`), Ghidra temporary unique space (`Unique`), per-function stack frames (`Local`), and allocation-site/context-sensitive heap chunks (`Heap`). All concrete region classes extend `RegionBase` and either use lazy holder singletons (`Global`, `Reg`, `Unique`) or static instance pools (`Local`, `Heap`).

## Interface
- `[RegionBase.java:RegionBase]` — Abstract base class for memory regions with protected constructor `RegionBase(int type, long size)` and protected `kind`, `size`, and `base` fields.
- `[RegionBase.java:isGlobal]` / `[RegionBase.java:isReg]` / `[RegionBase.java:isLocal]` / `[RegionBase.java:isHeap]` / `[RegionBase.java:isUnique]` — Predicates checking region `kind` against `TYPE_GLOBAL` (`0`), `TYPE_REG` (`1`), `TYPE_LOCAL` (`2`), `TYPE_HEAP` (`3`), and `TYPE_UNIQUE` (`4`).
- `[RegionBase.java:getKind]` / `[RegionBase.java:getBase]` / `[RegionBase.java:getSize]` / `[RegionBase.java:setSize]` — Accessors for region kind, synthetic base address (`getBase()`), protected static base allocator `getBase(long increment)`, and byte size.
- `[RegionBase.java:equals]` / `[RegionBase.java:hashCode]` / `[RegionBase.java:toString]` — Equality contract (abstract) and canonical string formatting (`"GLOBAL"`, `"<func>@Local"`, `"<allocAddr>@Heap:<hexSize>h"`, `"REG"`, `"UNIQUE"`, or `null`).
- `[Global.java:Global]` / `[Global.java:getInstance]` / `[Global.java:equals]` / `[Global.java:hashCode]` — Singleton `RegionBase` representing global memory and constants.
- `[Reg.java:Reg]` / `[Reg.java:getInstance]` / `[Reg.java:equals]` / `[Reg.java:hashCode]` / `[Reg.java:getALoc]` — Singleton `RegionBase` for CPU registers (`getALoc` is `@deprecated` and constructs an `ALoc` for a register name using `GlobalState.currentProgram` and `GlobalState.arch`).
- `[Unique.java:Unique]` / `[Unique.java:getInstance]` / `[Unique.java:equals]` / `[Unique.java:hashCode]` — Singleton `RegionBase` for Ghidra unique (temporary) variables.
- `[Local.java:Local]` / `[Local.java:DEFAULT_SIZE]` / `[Local.java:getLocal]` / `[Local.java:getFunction]` / `[Local.java:resetPool]` / `[Local.java:equals]` / `[Local.java:hashCode]` — Pooled `RegionBase` for per-function stack frames (`DEFAULT_SIZE = 0x2800`).
- `[Heap.java:Heap]` / `[Heap.java:DEFAULT_SIZE]` / `[Heap.java:getHeap]` / `[Heap.java:getContext]` / `[Heap.java:getAllocAddress]` / `[Heap.java:getFreeSite]` / `[Heap.java:isValid]` / `[Heap.java:toInvalid]` / `[Heap.java:resetPool]` / `[Heap.java:equals]` / `[Heap.java:hashCode]` — Pooled `RegionBase` for allocation-site- and context-sensitive heap chunks (`DEFAULT_SIZE = 0x6400000`) with valid/freed lifecycle states.

## Invariants
- `[RegionBase.java:RegionBase]` — Constructor enforces that `kind` is one of `TYPE_GLOBAL`, `TYPE_REG`, `TYPE_UNIQUE`, `TYPE_LOCAL`, or `TYPE_HEAP` (`assert false : "Unreachable!"`), setting `base = 0` for `GLOBAL`/`REG`/`UNIQUE`, `base = getBase(size) + size` for `LOCAL`, and `base = getBase(size)` for `HEAP`.
- `[RegionBase.java:getBase]` — `getBase(long increment)` returns the prior `accumulator` and masks the incremented `accumulator` to `GlobalState.arch.getWordBits()` bits (`-1L` for 64-bit, `(1L << bits) - 1` otherwise); for `TYPE_LOCAL`, the constructor computes `this.base = getBase(size) + size` without masking the resulting sum to `wordBits` bits.
- `[RegionBase.java:toString]` — Assumes `kind == TYPE_LOCAL` implies `this instanceof Local` and `kind == TYPE_HEAP` implies `this instanceof Heap` via unchecked casts.
- `[Global.java:Global]` / `[Reg.java:Reg]` / `[Unique.java:Unique]` — Singletons are enforced via private constructors and lazy static holder classes (`GlobalInternal`, `RegisterInternal`, `UniqueInternal`), each initialized with `size = -1L`.
- `[Heap.java:getHeap]` — Four-argument `getHeap(allocSite, context, size, valid)` clamps `size` to at most `DEFAULT_SIZE` (`0x6400000`).
- `[Heap.java:getFreeSite]` / `[Heap.java:setFreeSite]` — Assert `!valid` (and `addr != null` in `setFreeSite`) when accessing or mutating `freeSite`.
- `[Heap.java:toInvalid]` — Only creates/returns an invalid heap region when `valid == true`; calling `toInvalid` on an already-invalid `Heap` returns `this` without modifying `freeSite`.
- `[Heap.java:equals]` / `[Heap.java:hashCode]` — Identity depends only on `(allocAddress, context, valid)` using reference equality (`==`) for `context`, ignoring `size` and `freeSite`.
- `[Local.java:Local]` / `[Local.java:equals]` — Always initializes `size` to `DEFAULT_SIZE` (`0x2800`) and determines equality by Ghidra `Function` reference equality (`==`).

## Side Effects
- `[RegionBase.java:getBase]` — Increments and bit-masks the thread-unsafe private static `accumulator` (initial value `0x10000`) whenever a new `Local` or `Heap` instance is constructed; reads `GlobalState.arch`.
- `[RegionBase.java:setSize]` — Mutates `this.size` in place on any `RegionBase` instance, including shared singletons and pooled `Local`/`Heap` objects.
- `[Global.java:GlobalInternal]` / `[Reg.java:RegisterInternal]` / `[Unique.java:UniqueInternal]` — Lazily allocate static singleton instances on first `getInstance()` access.
- `[Reg.java:getALoc]` — Reads `GlobalState.currentProgram` and `GlobalState.arch` and populates `ALoc` pool via `ALoc.getALoc(...)`.
- `[Heap.java:getHeap]` — Inserts into static `HashMap` `pool` keyed by `ImmutableTriple<Address, Context, Boolean>`; the 4-argument overload mutates `size` in place via `setSize` on an already-pooled `Heap`.
- `[Heap.java:toInvalid]` — Inserts into or mutates the pooled invalid `Heap` entry for `(allocAddress, context, false)`, setting `size` to `0` and overwriting `freeSite`.
- `[Local.java:getLocal]` — Inserts into static `HashMap` `pool` keyed by `Function`.
- `[Heap.java:resetPool]` / `[Local.java:resetPool]` — Clear the static `pool` maps (without resetting `RegionBase.accumulator`).

## Verification
- Run: `./gradlew test` (requires `GHIDRA_INSTALL_DIR` set per `build.gradle`; run `./gradlew integrationTest` for integration tests)
