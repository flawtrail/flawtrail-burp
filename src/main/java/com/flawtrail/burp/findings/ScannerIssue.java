package com.flawtrail.burp.findings;

import com.flawtrail.burp.proof.Exchange;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What Burp's scanner reported, as one finding: the same issue on the same host, with every
 * place it is at. The texts are plain already.
 */
public record ScannerIssue(String fingerprint, String title, Severity severity, String confidence, String host, List<String> targets, String description, String fix, List<Seen> seen) {
    /** Where it was seen, with what says so. `detail` is what Burp wrote about this place. */
    public record Seen(String url, String detail, List<Exchange> proof) {}

    /** One issue as Burp has it. `falsePositive`: somebody said so in Burp. */
    public record Raw(int type, String name, Severity severity, boolean falsePositive, String confidence, String url, String background, String detail, String fixBackground, String fixDetail, List<Exchange> proof) {}

    /** Those marked as a false positive are left out. */
    public static List<ScannerIssue> group(List<Raw> all) {
        Map<String, List<Raw>> groups = new LinkedHashMap<>();
        for (Raw r : all) {
            if (r.falsePositive) continue;
            groups.computeIfAbsent(Fingerprint.ofIssue(r.type, r.name, Fingerprint.hostOf(r.url)), k -> new ArrayList<>()).add(r);
        }
        return groups.entrySet().stream().map(e -> one(e.getKey(), e.getValue())).toList();
    }

    private static ScannerIssue one(String fingerprint, List<Raw> same) {
        Raw first = same.getFirst();
        Severity worst = first.severity;
        Set<String> targets = new LinkedHashSet<>();
        List<Seen> seen = new ArrayList<>();
        for (Raw r : same) {
            if (r.severity.worseThan(worst)) worst = r.severity;
            String at = Exchange.withoutQuery(r.url);
            targets.add(at);
            seen.add(new Seen(at, HtmlText.of(r.detail), r.proof));
        }
        // With several places, what Burp says of each goes with its proof.
        boolean single = same.size() == 1;
        return new ScannerIssue(fingerprint, first.name, worst, first.confidence, Fingerprint.hostOf(first.url), List.copyOf(targets), join(first.background, single ? first.detail : ""), join(first.fixBackground, single ? first.fixDetail : ""), seen);
    }

    private static String join(String a, String b) {
        return (HtmlText.of(a) + "\n\n" + HtmlText.of(b)).strip();
    }
}
