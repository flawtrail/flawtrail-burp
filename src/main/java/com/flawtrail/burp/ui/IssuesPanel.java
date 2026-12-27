package com.flawtrail.burp.ui;

import static com.flawtrail.burp.ui.Kit.GAP;

import com.flawtrail.burp.api.Engagement;
import com.flawtrail.burp.core.App;
import com.flawtrail.burp.core.Job;
import com.flawtrail.burp.findings.IssueProof;
import com.flawtrail.burp.findings.Severity;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;

/** Sending many issues of Burp's scanner at once. Says of each whether it is new, or there already. */
final class IssuesPanel extends JPanel {
    private static final class Line {
        final IssueProof issue;
        boolean send;
        Job job;

        Line(IssueProof issue) {
            this.issue = issue;
            send = issue.hasNews();
        }

        String status() {
            if (job == null) return issue.status();
            return switch (job.state()) {
                case SENDING -> "On its way";
                case WAITING -> "Waits in the tab Flawtrail";
                case REFUSED -> "Not sent. " + job.said();
                case SENT -> job.ref().isEmpty() ? (job.wasThere() ? "Added" : "Sent, waits in triage") : (job.wasThere() ? "Added to " : "Sent as ") + job.ref();
            };
        }
    }

    private final App app;
    private final Host host;
    private final Runnable close;
    private final Engagement engagement;
    private final List<Line> lines = new ArrayList<>();
    private final Model model = new Model();
    private final JTable table = Cells.table(model, 40, 260, 200, 110, 80, 240);
    private final JTextArea preview = Form.area("");
    private final JComboBox<Engagement.Tested> system = new JComboBox<>();
    private final Kit.Words becomes = Kit.words("");
    private final Kit.Notice outside = new Kit.Notice(Severity.HIGH);
    private final JButton send = Kit.button("Send", this::send);
    private final JButton cancel;

    IssuesPanel(App app, Host host, List<IssueProof> issues, int leftOut, Runnable close) {
        super(new BorderLayout(GAP, GAP + 4));
        this.app = app;
        this.host = host;
        this.close = close;
        engagement = Objects.requireNonNull(app.state().engagement());
        issues.forEach(i -> lines.add(new Line(i)));
        engagement.systems().forEach(system::addItem);

        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.getSelectionModel().addListSelectionListener(e -> preview());
        table.setDefaultRenderer(Severity.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object value, boolean selected, boolean focused, int row, int column) {
                super.getTableCellRendererComponent(t, value, selected, focused, row, column);
                setIcon(new Kit.Dot((Severity) value));
                return this;
            }
        });

        preview.setEditable(false);
        preview.setFont(host.code());
        preview.getAccessibleContext().setAccessibleName("What is sent of the chosen issue");
        JScrollPane text = new JScrollPane(preview);
        text.setPreferredSize(new Dimension(700, 220));
        JPanel below = new JPanel(new BorderLayout(GAP, 4));
        below.setOpaque(false);
        below.add(Kit.label("What is sent of the chosen issue. Cookies, keys and headers nobody needs are left out.", preview), BorderLayout.NORTH);
        below.add(text);
        JSplitPane both = new JSplitPane(JSplitPane.VERTICAL_SPLIT, Cells.scroll(table, 9), below);
        both.setResizeWeight(0.5);
        both.setBorder(BorderFactory.createEmptyBorder());
        both.setOpaque(false);

        boolean mine = app.state().me() != null && app.state().me().inMyName();
        becomes.say((mine ? "New ones become your own drafts in " : "New ones wait in triage in ") + engagement.name() + (mine ? "." : " until a person accepts them.")
            + (leftOut == 0 ? "" : " Left out: " + leftOut + (leftOut == 1 ? " issue that is" : " issues that are") + " marked as a false positive in Burp."));
        cancel = Kit.button("Cancel", this::close);
        JPanel top = Kit.column(GAP, Kit.heading("Send scanner issues to Flawtrail", 1.25f), becomes);
        if (engagement.systems().size() > 1) top.add(Kit.row(1, Kit.label("System", system), system));
        add(top, BorderLayout.NORTH);
        add(both);
        JPanel buttons = new JPanel(new BorderLayout());
        buttons.setOpaque(false);
        buttons.add(Kit.row(-1, cancel, send), BorderLayout.EAST);
        add(Kit.column(GAP, outside, buttons), BorderLayout.SOUTH);
        setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        Kit.onKey(table, KeyStroke.getKeyStroke(KeyEvent.VK_SPACE, 0), this::tick);
        // A table keeps Enter for itself.
        Kit.onKey(table, KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0), this::send);
        Kit.onKey(this, KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, InputEvent.CTRL_DOWN_MASK), this::send);
        Kit.onKey(this, KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), this::close);
        table.getInputMap(WHEN_FOCUSED).put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0).toString());
        table.getActionMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0).toString(), getActionMap().get(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0).toString()));
        // Starts at the first one that is sent.
        int first = Math.max(0, lines.indexOf(ticked().stream().findFirst().orElse(null)));
        table.setRowSelectionInterval(first, first);
        update();
    }

    JButton main() {
        return send;
    }

    JTable table() {
        return table;
    }

    private List<Line> ticked() {
        return lines.stream().filter(l -> l.send && l.job == null).toList();
    }

    private void update() {
        List<Line> now = ticked();
        List<String> warnings = now.stream().map(l -> app.scopeWarning(l.issue.issue().host() + "/")).flatMap(Optional::stream).distinct().toList();
        // A host can be in scope for one path only, so the whole addresses are asked too.
        if (!warnings.isEmpty()) warnings = now.stream().flatMap(l -> l.issue.issue().targets().stream()).map(app::scopeWarning).flatMap(Optional::stream).distinct().toList();
        outside.say(warnings.isEmpty() ? "" : warnings.size() <= 3 ? String.join("\n", warnings) : String.join("\n", warnings.subList(0, 3)) + "\nAnd " + (warnings.size() - 3) + " more.");
        boolean done = lines.stream().anyMatch(l -> l.job != null);
        send.setText(now.isEmpty() ? "Send" : "Send " + now.size() + (now.size() == 1 ? " issue" : " issues") + (warnings.isEmpty() ? "" : " anyway"));
        send.setEnabled(!now.isEmpty());
        cancel.setText(done ? "Close" : "Cancel");
        revalidate();
        repaint();
    }

    private void preview() {
        int row = table.getSelectedRow();
        IssueProof chosen = row < 0 ? null : lines.get(row).issue;
        preview.setText(chosen == null ? "" : chosen.hasNews() ? chosen.preview() : "Nothing. It is there already, with all the addresses that Burp has.");
        preview.setCaretPosition(0);
    }

    private void tick() {
        int row = table.getSelectedRow();
        if (row >= 0 && model.isCellEditable(row, 0)) model.setValueAt(!lines.get(row).send, row, 0);
    }

    private void close() {
        close.run();
    }

    private void send() {
        Job.Owner owner = app.owner();
        if (owner == null) {
            host.tell("Burp isn't connected to Flawtrail any more. Connect in the tab Flawtrail, then send again.");
            return;
        }
        String in = engagement.systems().size() > 1 ? ((Engagement.Tested) Objects.requireNonNull(system.getSelectedItem())).key() : "";
        for (Line l : ticked()) {
            l.job = Job.finding(owner, engagement.id(), engagement.code(), l.issue.finding(in), l.issue.proof());
            app.outbox().send(l.job, j -> SwingUtilities.invokeLater(this::changed));
        }
        changed();
    }

    private void changed() {
        int row = table.getSelectedRow();
        model.fireTableDataChanged();
        if (row >= 0) table.setRowSelectionInterval(row, row);
        update();
    }

    private final class Model extends AbstractTableModel {
        private static final List<String> HEADS = List.of("Send", "Issue", "Host", "Severity", "Confidence", "In Flawtrail");

        @Override
        public int getRowCount() {
            return lines.size();
        }

        @Override
        public int getColumnCount() {
            return HEADS.size();
        }

        @Override
        public String getColumnName(int column) {
            return HEADS.get(column);
        }

        @Override
        public Class<?> getColumnClass(int column) {
            return column == 0 ? Boolean.class : column == 3 ? Severity.class : Object.class;
        }

        @Override
        public boolean isCellEditable(int row, int column) {
            return column == 0 && lines.get(row).issue.hasNews() && lines.get(row).job == null;
        }

        @Override
        public Object getValueAt(int row, int column) {
            Line l = lines.get(row);
            return switch (column) {
                case 0 -> l.send;
                case 1 -> l.issue.issue().title() + (l.issue.issue().seen().size() > 1 ? " (" + l.issue.issue().seen().size() + " places)" : "");
                case 2 -> l.issue.issue().host();
                case 3 -> l.issue.issue().severity();
                case 4 -> l.issue.issue().confidence();
                default -> l.status();
            };
        }

        @Override
        public void setValueAt(Object value, int row, int column) {
            lines.get(row).send = Boolean.TRUE.equals(value);
            fireTableCellUpdated(row, 0);
            update();
        }
    }
}
