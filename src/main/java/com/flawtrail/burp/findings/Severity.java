package com.flawtrail.burp.findings;

import java.util.Locale;

/** Flawtrail's severities, the worst first. */
public enum Severity {
    CRITICAL("Critical"),
    HIGH("High"),
    MEDIUM("Medium"),
    LOW("Low"),
    INFO("Informational");

    private final String label;

    Severity(String label) {
        this.label = label;
    }

    /** As the API writes it. */
    public String key() {
        return name().toLowerCase(Locale.ROOT);
    }

    public static Severity of(String key) {
        for (Severity s : values()) if (s.key().equals(key)) return s;
        return MEDIUM;
    }

    public boolean worseThan(Severity other) {
        return compareTo(other) < 0;
    }

    @Override
    public String toString() {
        return label;
    }
}
