package com.bai.env.region;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * External symbol region representing PE IAT slots and imported external function targets.
 */
public class External extends RegionBase {

    private final String symbolName;

    private static final Map<String, External> pool = new HashMap<>();

    private External(String symbolName) {
        super(TYPE_EXTERNAL, -1L);
        this.symbolName = symbolName;
    }

    /**
     * Returns the interned {@link External} region for the given canonical symbol name.
     */
    public static synchronized External getExternal(String symbolName) {
        if (symbolName == null || symbolName.isBlank()) {
            throw new IllegalArgumentException("External symbolName must be non-blank");
        }
        External existing = pool.get(symbolName);
        if (existing != null) {
            return existing;
        }
        External created = new External(symbolName);
        pool.put(symbolName, created);
        return created;
    }

    /**
     * Clears the interning pool between analysis runs.
     */
    public static synchronized void resetPool() {
        pool.clear();
    }

    /**
     * Returns the canonical external symbol name.
     */
    public String getSymbolName() {
        return symbolName;
    }

    @Override
    public void setSize(long size) {
        throw new UnsupportedOperationException("Cannot resize External region: " + symbolName);
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof External other)) {
            return false;
        }
        return Objects.equals(this.symbolName, other.symbolName);
    }

    @Override
    public int hashCode() {
        return Objects.hash(TYPE_EXTERNAL, symbolName);
    }
}
