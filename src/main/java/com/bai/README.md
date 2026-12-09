# com.bai

## Overview
Root Java package for BinAbsInspector (`com.bai`), grouping static vulnerability checkers, abstract interpretation domains and function models, the P-code interprocedural solver engine, and shared configuration, logging, and Ghidra integration utilities.

## Subdirectories & Boundaries
- **checkers**: [./checkers/README.md](./checkers/README.md) - Offline post-analysis CWE checkers (`CheckerBase`, `CheckerManager`, `CWE78`, `CWE134`, `CWE190`, `CWE367`, `CWE426`, `CWE467`, `CWE676`, `CWE732`) and online transfer-time detectors (`IntegerOverflowUnderflow`, `MemoryCorruption`).
- **env**: [./env/README.md](./env/README.md) - Core abstract interpretation domains (`ALoc`, `AbsEnv`, `AbsVal`, `KSet`, `Interval`), taint tracking (`TaintMap`), call-string-sensitive interprocedural context engine (`Context`, `ContextTransitionTable`), memory regions (`region`), and external/C++ STL function models (`funcs`).
- **solver**: [./solver/README.md](./solver/README.md) - Directed graph primitives (`GraphBase`), WTO-ordered `CFG` and `CallGraph`, priority `Worklist`, interprocedural driver (`InterSolver`), Ghidra P-code transfer visitor (`PcodeVisitor`), and optional Z3-backed branch constraint solver (`ConstraintSolver`).
- **util**: [./util/README.md](./util/README.md) - Shared static analysis state (`GlobalState`), target processor metadata (`Architecture`), headless/GUI configuration (`Config`), `CWEReport`, logging/deduplication (`Logging`), abstract string helpers (`StringUtils`), and Ghidra/taint/Z3 utilities (`Utils`).
