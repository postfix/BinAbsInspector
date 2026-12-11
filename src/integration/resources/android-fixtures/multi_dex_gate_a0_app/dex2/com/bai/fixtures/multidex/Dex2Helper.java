package com.bai.fixtures.multidex;

public final class Dex2Helper {
    private Dex2Helper() {
    }

    public static String formatValue(String input) {
        if (input == null) {
            return "empty";
        }
        return "val:" + input.trim();
    }
}
