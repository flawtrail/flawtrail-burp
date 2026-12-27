package com.flawtrail.burp.api;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What a finding is made of. `cvss` decides the severity when there is one. `system` is a key,
 * or empty when the engagement covers only one.
 */
public record NewFinding(String title, String severity, String cvss, String system, List<String> targets, String description, String fix, String fingerprint) {
    /** As the server keeps them. */
    public List<String> targetsAsSent() {
        return targets(targets);
    }

    Map<String, Object> json(List<Proof> proof) {
        Map<String, Object> all = new LinkedHashMap<>();
        all.put("title", Proof.cut(title.strip(), 300));
        if (cvss.isBlank()) all.put("severity", severity);
        else all.put("cvssVector", cvss.strip());
        if (!system.isEmpty()) all.put("system", system);
        all.put("affected", targetsAsSent());
        if (!description.isBlank()) all.put("description", Proof.cut(description, Proof.LONGEST));
        if (!fix.isBlank()) all.put("recommendation", Proof.cut(fix, Proof.LONGEST));
        if (!fingerprint.isEmpty()) all.put("fingerprint", fingerprint);
        all.put("evidence", Proof.json(proof));
        return all;
    }

    static List<String> targets(List<String> all) {
        return all.stream().map(String::strip).filter(t -> !t.isEmpty()).map(t -> Proof.cut(t, 500)).distinct().limit(500).toList();
    }
}
