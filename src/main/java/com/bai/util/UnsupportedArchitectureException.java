package com.bai.util;

/**
 * Unchecked exception thrown when a target binary uses an unsupported processor or pointer width.
 */
public class UnsupportedArchitectureException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /**
     * Constructs an {@code UnsupportedArchitectureException} with the given detail message.
     *
     * @param message detail message describing the unsupported architecture
     */
    public UnsupportedArchitectureException(String message) {
        super(message);
    }

    /**
     * Constructs an {@code UnsupportedArchitectureException} with the given detail message and cause.
     *
     * @param message detail message describing the unsupported architecture
     * @param cause underlying cause
     */
    public UnsupportedArchitectureException(String message, Throwable cause) {
        super(message, cause);
    }
}
