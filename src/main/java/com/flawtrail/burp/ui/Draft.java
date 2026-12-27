package com.flawtrail.burp.ui;

import com.flawtrail.burp.findings.IssueProof;
import com.flawtrail.burp.findings.ScannerIssue;
import com.flawtrail.burp.findings.Severity;
import com.flawtrail.burp.proof.Exchange;
import java.util.ArrayList;
import java.util.List;

/** What the dialog starts with. `urls` are the addresses to compare with the scope. */
public record Draft(String title, Severity severity, List<String> targets, List<String> urls, String description, String fix, String fingerprint, List<Piece> proof) {
    /** `note` is what is said about it. */
    public record Piece(Exchange exchange, String note) {}

    /** From requests that somebody chose. */
    public static Draft of(List<Exchange> all) {
        return new Draft("", Severity.MEDIUM, all.stream().map(Exchange::target).filter(t -> !t.isEmpty()).distinct().toList(), all.stream().map(Exchange::url).distinct().toList(), "", "", "", all.stream().map(e -> new Piece(e, "")).toList());
    }

    /** From what the scanner reported, when it is new. */
    public static Draft of(IssueProof p) {
        ScannerIssue i = p.issue();
        boolean several = i.seen().size() > 1;
        List<Piece> proof = new ArrayList<>();
        for (ScannerIssue.Seen s : i.seen()) {
            for (Exchange e : s.proof()) proof.add(new Piece(e, several && e == s.proof().getFirst() ? s.detail() : ""));
        }
        return new Draft(i.title(), i.severity(), i.targets(), i.targets(), i.description(), i.fix(), i.fingerprint(), proof);
    }
}
