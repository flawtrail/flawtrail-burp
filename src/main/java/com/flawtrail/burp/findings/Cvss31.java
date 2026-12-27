package com.flawtrail.burp.findings;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/** The base score of a CVSS 3.1 vector, as FIRST's specification counts it. */
public record Cvss31(double score) {
    private static final Map<String, Map<String, Double>> WEIGHTS = Map.of(
        "AV", Map.of("N", 0.85, "A", 0.62, "L", 0.55, "P", 0.2),
        "AC", Map.of("L", 0.77, "H", 0.44),
        "PR", Map.of("N", 0.85, "L", 0.62, "H", 0.27),
        "UI", Map.of("N", 0.85, "R", 0.62),
        "S", Map.of("U", 0.0, "C", 1.0),
        "C", Map.of("H", 0.56, "L", 0.22, "N", 0.0),
        "I", Map.of("H", 0.56, "L", 0.22, "N", 0.0),
        "A", Map.of("H", 0.56, "L", 0.22, "N", 0.0));

    /** Empty: it isn't a whole 3.1 base vector. */
    public static Optional<Cvss31> of(String vector) {
        String text = vector.strip().toUpperCase(Locale.ROOT);
        if (!text.startsWith("CVSS:3.1/")) return Optional.empty();
        Map<String, Double> m = new HashMap<>();
        for (String part : text.substring(9).split("/", -1)) {
            String[] is = part.split(":", -1);
            if (is.length != 2 || !WEIGHTS.containsKey(is[0]) || !WEIGHTS.get(is[0]).containsKey(is[1]) || m.put(is[0], WEIGHTS.get(is[0]).get(is[1])) != null) return Optional.empty();
        }
        if (m.size() != WEIGHTS.size()) return Optional.empty();
        boolean changed = m.get("S") == 1.0;
        // Rights count for more when it reaches other components.
        double rights = !changed || m.get("PR") == 0.85 ? m.get("PR") : m.get("PR") == 0.62 ? 0.68 : 0.5;
        double iss = 1 - (1 - m.get("C")) * (1 - m.get("I")) * (1 - m.get("A"));
        double impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
        double exploit = 8.22 * m.get("AV") * m.get("AC") * rights * m.get("UI");
        if (impact <= 0) return Optional.of(new Cvss31(0));
        return Optional.of(new Cvss31(roundUp(Math.min(changed ? 1.08 * (impact + exploit) : impact + exploit, 10))));
    }

    /** To one decimal, without what a computer adds behind it. */
    private static double roundUp(double n) {
        long whole = Math.round(n * 100_000);
        return whole % 10_000 == 0 ? whole / 100_000.0 : (Math.floorDiv(whole, 10_000) + 1) / 10.0;
    }

    public Severity severity() {
        if (score >= 9) return Severity.CRITICAL;
        if (score >= 7) return Severity.HIGH;
        if (score >= 4) return Severity.MEDIUM;
        return score > 0 ? Severity.LOW : Severity.INFO;
    }

    @Override
    public String toString() {
        return String.format(Locale.ROOT, "%.1f %s", score, severity());
    }
}
