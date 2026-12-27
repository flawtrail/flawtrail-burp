package com.flawtrail.burp.ui;

import com.flawtrail.burp.api.Engagement;
import com.flawtrail.burp.api.Flawtrail;
import com.flawtrail.burp.api.Problem;
import com.flawtrail.burp.core.App;
import com.flawtrail.burp.findings.IssueProof;
import com.flawtrail.burp.findings.ScannerIssue;
import com.flawtrail.burp.proof.Exchange;
import java.awt.Dimension;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;
import javax.swing.SwingUtilities;

/** What happens when somebody presses Send to Flawtrail, up to the dialog that asks the rest. */
public final class Dialogs {
    /** So many issues are asked about one by one, whether all of their addresses are there. */
    private static final int ASKED = 100;

    private final App app;
    private final Host host;

    public Dialogs(App app, Host host) {
        this.app = app;
        this.host = host;
    }

    /** `read` takes the requests out of Burp. It runs in the background, because they can be large. */
    public void requests(Supplier<List<Exchange>> read) {
        if (!isReady()) return;
        app.refresh(() -> {
            List<Exchange> all = read.get();
            onScreen(() -> {
                if (all.isEmpty()) host.tell("There is no request here to send.");
                else show(Draft.of(all));
            });
        });
    }

    /** `leftOut` are the ones marked as a false positive. */
    public void issues(Supplier<List<ScannerIssue.Raw>> read) {
        if (!isReady()) return;
        app.refresh(() -> {
            List<ScannerIssue.Raw> raw = read.get();
            int leftOut = (int) raw.stream().filter(ScannerIssue.Raw::falsePositive).count();
            List<IssueProof> all = compared(ScannerIssue.group(raw));
            onScreen(() -> {
                if (all.isEmpty()) host.tell(leftOut > 0 ? "All of them are marked as a false positive in Burp, so there is nothing to send." : "There is no issue here to send.");
                else if (all.size() == 1 && all.getFirst().known().isEmpty()) show(Draft.of(all.getFirst()));
                else show(all, leftOut);
            });
        });
    }

    private List<IssueProof> compared(List<ScannerIssue> issues) {
        Engagement e = app.state().engagement();
        Flawtrail f = app.flawtrail();
        List<IssueProof> all = new ArrayList<>();
        int asked = 0;
        for (ScannerIssue i : issues) {
            Optional<Engagement.Known> known = e == null ? Optional.empty() : e.finding(i.fingerprint());
            List<String> targets = List.of();
            if (known.isPresent() && f != null && asked++ < ASKED) {
                try {
                    targets = f.has(known.get().id()).targets();
                } catch (Problem p) {
                    // Then it says that it adds them all, and Flawtrail leaves out what it has.
                }
            }
            all.add(IssueProof.of(i, known, targets));
        }
        return all;
    }

    /** Says what is missing. */
    private boolean isReady() {
        App.State s = app.state();
        if (s.canSend()) return true;
        String why = switch (s.phase()) {
            case OUT -> "Connect Burp to Flawtrail first, in the tab Flawtrail.";
            case CONNECTING -> "Burp waits for you to press Allow in the browser.";
            case LOOKING -> "Burp is still asking Flawtrail who you are. Try again in a moment.";
            case IN -> s.me() == null ? "Flawtrail doesn't answer. Burp tries again every half minute. " + s.problem()
                : !s.me().canWrite() ? "This connection may only read. Disconnect in the tab Flawtrail, connect again and choose “Read and submit”."
                : s.engagement() == null ? "Choose the engagement you work in first, in the tab Flawtrail."
                : s.engagement().name() + " takes no new findings any more. Choose another engagement in the tab Flawtrail.";
        };
        host.tell(why);
        return false;
    }

    private static void onScreen(Runnable show) {
        SwingUtilities.invokeLater(show);
    }

    private void show(Draft draft) {
        if (!app.state().canSend()) return;
        host.dialog("Send to Flawtrail", new Dimension(780, 800), close -> {
            SendPanel p = new SendPanel(app, host, draft, close);
            return new Host.Content(p, p.main(), p.first(), p::close);
        });
    }

    private void show(List<IssueProof> issues, int leftOut) {
        if (!app.state().canSend()) return;
        host.dialog("Send scanner issues to Flawtrail", new Dimension(960, 720), close -> {
            IssuesPanel p = new IssuesPanel(app, host, issues, leftOut, close);
            return new Host.Content(p, p.main(), p.table(), close);
        });
    }
}
