package com.flawtrail.burp.findings;

import com.flawtrail.burp.api.Engagement;
import com.flawtrail.burp.api.NewFinding;
import com.flawtrail.burp.api.Proof;
import com.flawtrail.burp.proof.Exchange;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * What of a scanner issue is new to an engagement, and how that is sent. `known` is the finding
 * that is there already.
 */
public record IssueProof(ScannerIssue issue, Optional<Engagement.Known> known, List<ScannerIssue.Seen> fresh) {
    /** `targets`: what the finding that is there has already. */
    public static IssueProof of(ScannerIssue issue, Optional<Engagement.Known> known, List<String> targets) {
        Set<String> there = new HashSet<>(targets);
        return new IssueProof(issue, known, known.isEmpty() ? issue.seen() : issue.seen().stream().filter(s -> !there.contains(s.url())).toList());
    }

    public boolean hasNews() {
        return !fresh.isEmpty();
    }

    private List<String> targets() {
        return fresh.stream().map(ScannerIssue.Seen::url).distinct().toList();
    }

    /** What to say of it in a list. */
    public String status() {
        if (known.isEmpty()) return "New";
        int more = targets().size();
        return more == 0 ? "There already: " + known.get().called() : "Adds " + more + (more == 1 ? " address to " : " addresses to ") + known.get().called();
    }

    /** `system` is a key, or empty. */
    public NewFinding finding(String system) {
        return new NewFinding(issue.title(), issue.severity().key(), "", system, targets(), issue.description(), issue.fix(), issue.fingerprint());
    }

    /** Without cookies and keys, and with long bodies cut. */
    public List<Proof> proof() {
        List<Proof> all = new ArrayList<>();
        // One place: what Burp says of it is in the description already.
        boolean several = issue.seen().size() > 1;
        for (ScannerIssue.Seen s : fresh) {
            String note = several ? s.detail() : "";
            if (s.proof().isEmpty() && !note.isEmpty()) all.add(new Proof(s.url(), "", "", note));
            for (Exchange e : s.proof()) {
                all.add(new Proof(e.caption(), e.request(true, false).text(), e.response(true, false).text(), note));
                note = "";
            }
        }
        return all;
    }

    /** All that is sent, to read before. */
    public String preview() {
        StringBuilder out = new StringBuilder();
        out.append(issue.title()).append("\n").append(issue.severity()).append("\n");
        part(out, "Affected", String.join("\n", targets()));
        if (known.isEmpty()) {
            part(out, "Description", issue.description());
            part(out, "How to fix", issue.fix());
        }
        for (Proof p : proof()) part(out, "Proof: " + p.caption(), String.join("\n\n", List.of(p.note(), p.request(), p.response()).stream().filter(s -> !s.isBlank()).toList()));
        return out.toString().strip();
    }

    private static void part(StringBuilder out, String title, String text) {
        if (!text.isBlank()) out.append("\n").append(title).append("\n\n").append(text.strip()).append("\n");
    }
}
