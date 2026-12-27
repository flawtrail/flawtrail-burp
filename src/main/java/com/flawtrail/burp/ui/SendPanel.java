package com.flawtrail.burp.ui;

import static com.flawtrail.burp.ui.Kit.GAP;

import com.flawtrail.burp.api.Engagement;
import com.flawtrail.burp.api.NewFinding;
import com.flawtrail.burp.api.Proof;
import com.flawtrail.burp.core.App;
import com.flawtrail.burp.core.Job;
import com.flawtrail.burp.findings.Cvss31;
import com.flawtrail.burp.findings.Severity;
import java.awt.BorderLayout;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import javax.swing.BorderFactory;
import javax.swing.ButtonGroup;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;

/** Sending requests to Flawtrail: as a new finding, or as proof for one that is there. */
final class SendPanel extends JPanel {
    private final App app;
    private final Host host;
    private final Draft draft;
    private final Runnable close;
    private final Engagement engagement;

    private final Kit.Words becomes = Kit.words("");
    private final JRadioButton asNew = new JRadioButton("New finding", true);
    private final JRadioButton asProof = new JRadioButton("Proof for a finding that is there");

    private final JTextField title = new JTextField();
    private final JComboBox<Severity> severity = new JComboBox<>(Severity.values());
    private final JTextField cvss = new JTextField(28);
    private final JLabel score = Kit.label("");
    private final JComboBox<Engagement.Tested> system = new JComboBox<>();
    private final JTextArea targets;
    private final JTextArea description;
    private final JTextArea fix;
    private final JPanel fields;

    private final JTextField search = new JTextField();
    private final DefaultListModel<Engagement.Known> found = new DefaultListModel<>();
    private final JList<Engagement.Known> findings = new JList<>(found);
    private final JPanel existing;

    private final ProofPane proof;
    private final Kit.Notice outside = new Kit.Notice(Severity.HIGH);
    private final Kit.Notice problem = new Kit.Notice(Severity.HIGH);
    private final JButton send = new JButton("Send");
    private final JButton cancel = new JButton("Cancel");
    private final JPanel form = new JPanel(new BorderLayout(GAP, GAP + 4));
    private Job job;

    SendPanel(App app, Host host, Draft draft, Runnable close) {
        super(new BorderLayout(GAP, GAP));
        this.app = app;
        this.host = host;
        this.draft = draft;
        this.close = close;
        engagement = Objects.requireNonNull(app.state().engagement());

        ButtonGroup either = new ButtonGroup();
        either.add(asNew);
        either.add(asProof);
        asNew.addActionListener(e -> update());
        asProof.addActionListener(e -> update());
        for (JRadioButton b : List.of(asNew, asProof)) b.setOpaque(false);

        title.setText(draft.title());
        title.setCaretPosition(0);
        severity.setSelectedItem(draft.severity());
        severity.setRenderer(new Cells.Line<Severity>(Severity::toString, Kit.Dot::new));
        Kit.onChange(cvss, s -> update());
        engagement.systems().forEach(system::addItem);
        targets = Form.area(String.join("\n", draft.targets()));
        description = Form.area(draft.description());
        fix = Form.area(draft.fix());
        fields = Kit.column(4, all());

        findings.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        findings.setCellRenderer(new Cells.Line<Engagement.Known>(f -> (f.ref().isEmpty() ? "In triage" : f.ref()) + "   " + f.title(), f -> new Kit.Dot(Severity.of(f.severity()))));
        findings.setVisibleRowCount(6);
        findings.addListSelectionListener(e -> update());
        search.addKeyListener(Cells.movesIn(findings));
        Kit.onChange(search, s -> filter());
        existing = Kit.column(4, Kit.label("Find it by its title or number", search), search, new JScrollPane(findings));

        proof = new ProofPane(draft.proof(), host);

        send.addActionListener(e -> send());
        cancel.addActionListener(e -> close());
        JPanel buttons = Kit.row(0, problem, cancel, send);

        form.setOpaque(false);
        JPanel top = Kit.column(GAP, Kit.heading("Send to Flawtrail", 1.25f), becomes, Kit.row(-1, asNew, asProof), fields, existing);
        form.add(top, BorderLayout.NORTH);
        if (!draft.proof().isEmpty()) form.add(proof);
        form.add(Kit.column(GAP, outside, buttons), BorderLayout.SOUTH);
        add(form);
        setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        int menu = InputEvent.CTRL_DOWN_MASK;
        Kit.onKey(this, KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, menu), this::send);
        Kit.onKey(this, KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, InputEvent.META_DOWN_MASK), this::send);
        Kit.onKey(this, KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), this::close);
        filter();
        update();
    }

    private JComponent[] all() {
        List<JComponent> parts = new ArrayList<>();
        parts.add(Kit.label("Title", title));
        parts.add(title);
        parts.add(Kit.row(3, Kit.label("Severity", severity), severity, Kit.label("or a CVSS 3.1 vector", cvss), cvss, score));
        if (engagement.systems().size() > 1) {
            parts.add(Kit.row(1, Kit.label("System", system), system));
            // The one whose address it is, if one of them says so.
            engagement.systems().stream().filter(s -> !s.url().isEmpty() && draft.urls().stream().anyMatch(u -> u.startsWith(s.url().replaceFirst("/+$", "") + "/"))).findFirst().ifPresent(system::setSelectedItem);
        }
        parts.add(Kit.label("Affected, one on each line", targets));
        parts.add(Form.scroll(targets, Math.clamp(draft.targets().size(), 2, 4)));
        parts.add(Kit.label("Description", description));
        parts.add(Form.scroll(description, draft.description().isEmpty() ? 3 : 5));
        if (!draft.fix().isEmpty()) {
            parts.add(Kit.label("How to fix", fix));
            parts.add(Form.scroll(fix, 3));
        }
        return parts.toArray(JComponent[]::new);
    }

    /** The button that Enter presses. */
    JButton main() {
        return send;
    }

    JComponent first() {
        return title;
    }

    private Optional<Cvss31> scored() {
        return Cvss31.of(cvss.getText());
    }

    private void update() {
        boolean fresh = asNew.isSelected();
        boolean mine = app.state().me() != null && app.state().me().inMyName();
        fields.setVisible(fresh);
        existing.setVisible(!fresh);
        String where = engagement.name();
        becomes.say(!fresh
            ? "It is added to the finding you choose in " + where + (mine ? ", in your name." : ". Without Write in my name that works for findings in triage only.")
            : mine ? "It becomes your own draft in " + where + "." : "It waits in triage in " + where + " until a person accepts it.");
        severity.setEnabled(cvss.getText().isBlank());
        score.setVisible(!cvss.getText().isBlank());
        score.setText(cvss.getText().isBlank() ? "" : scored().map(Cvss31::toString).orElse("Not a whole vector yet"));
        List<String> warnings = draft.urls().stream().map(app::scopeWarning).flatMap(Optional::stream).distinct().toList();
        outside.say(warnings.isEmpty() ? "" : warnings.size() <= 3 ? String.join("\n", warnings) : String.join("\n", warnings.subList(0, 3)) + "\nAnd " + (warnings.size() - 3) + " more.");
        send.setText(warnings.isEmpty() ? "Send" : "Send anyway");
        revalidate();
        repaint();
    }

    private void filter() {
        String words = search.getText().strip().toLowerCase(Locale.ROOT);
        Engagement.Known before = findings.getSelectedValue();
        found.clear();
        engagement.findings().stream().filter(f -> (f.ref() + " " + f.title()).toLowerCase(Locale.ROOT).contains(words)).forEach(found::addElement);
        findings.setSelectedValue(before, true);
        if (findings.isSelectionEmpty() && !words.isEmpty() && !found.isEmpty()) findings.setSelectedIndex(0);
    }

    /** Whether something is lost when it closes. */
    private boolean isStarted() {
        return !title.getText().equals(draft.title()) || !description.getText().equals(draft.description()) || !fix.getText().equals(draft.fix()) || proof.isEdited();
    }

    void close() {
        if (job == null && isStarted() && !host.sure(this, "Close without sending? What you wrote is lost then.", "Close", "Keep writing")) return;
        close.run();
    }

    private void complain(String text, JComponent at) {
        problem.say(text);
        at.requestFocusInWindow();
        revalidate();
    }

    void send() {
        if (job != null) return;
        Job.Owner owner = app.owner();
        if (owner == null) {
            complain("Burp isn't connected to Flawtrail any more. Connect in the tab Flawtrail, then send again.", send);
            return;
        }
        boolean fresh = asNew.isSelected();
        List<Proof> pieces = proof.proof();
        List<String> affected = targets.getText().lines().map(String::strip).filter(t -> !t.isEmpty()).toList();
        Job next;
        if (fresh) {
            if (title.getText().isBlank()) {
                complain("Give it a title first.", title);
                return;
            }
            if (!cvss.getText().isBlank() && scored().isEmpty()) {
                complain("That isn't a whole CVSS 3.1 vector, such as CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N. Correct it, or leave it empty and choose a severity.", cvss);
                return;
            }
            String in = engagement.systems().size() > 1 ? ((Engagement.Tested) Objects.requireNonNull(system.getSelectedItem())).key() : "";
            next = Job.finding(owner, engagement.id(), engagement.code(), new NewFinding(title.getText().strip(), ((Severity) Objects.requireNonNull(severity.getSelectedItem())).key(), cvss.getText().strip(), in, affected, description.getText(), fix.getText(), draft.fingerprint()), pieces);
        } else {
            Engagement.Known to = findings.getSelectedValue();
            if (to == null) {
                complain("Choose the finding it is proof for.", search);
                return;
            }
            next = Job.proof(owner, engagement.id(), engagement.code(), to.id(), (to.ref() + " " + to.title()).strip(), pieces, draft.targets());
        }
        job = next;
        problem.say("");
        send.setEnabled(false);
        send.setText("Sending");
        cancel.setText("Close, it goes on");
        app.outbox().send(next, j -> SwingUtilities.invokeLater(() -> answered(j)));
    }

    private void answered(Job j) {
        if (job != j) return;
        if (j.state() == Job.State.REFUSED && !j.isPartlyThere()) {
            // They can correct it here, so it needn't stay in the list.
            app.outbox().remove(j);
            job = null;
            send.setEnabled(true);
            cancel.setText("Cancel");
            update();
            problem.say(j.said());
            return;
        }
        result(j);
    }

    private void result(Job j) {
        String said = switch (j.state()) {
            case SENT -> j.said();
            case REFUSED -> "Not all of the proof arrived. " + j.said();
            default -> j.said() + " What you sent stays in the tab Flawtrail, and goes out automatically when that works again. When you close Burp before that, it is lost.";
        };
        JButton ok = Kit.button("Close", close);
        JPanel buttons = Kit.row(-1);
        app.pageOf(j).ifPresent(page -> buttons.add(Kit.button("Open in Flawtrail", () -> {
            app.open(page);
            close.run();
        })));
        buttons.add(ok);
        remove(form);
        String head = j.state() == Job.State.SENT ? (j.wasThere() ? "It was there already" : "Sent") : j.state() == Job.State.REFUSED ? "Only a part was sent" : "Not sent yet";
        add(Kit.column(GAP * 2, Kit.heading(head, 1.25f), Kit.words(said), buttons), BorderLayout.NORTH);
        host.theme(this);
        if (getRootPane() != null) getRootPane().setDefaultButton(ok);
        ok.requestFocusInWindow();
        revalidate();
        repaint();
    }
}
