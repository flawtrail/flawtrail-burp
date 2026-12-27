package com.flawtrail.burp.ui;

import static com.flawtrail.burp.ui.Kit.GAP;

import com.flawtrail.burp.api.Engagement;
import com.flawtrail.burp.api.Me;
import com.flawtrail.burp.core.App;
import com.flawtrail.burp.core.Job;
import com.flawtrail.burp.findings.Severity;
import com.flawtrail.burp.log.LogEntry;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Rectangle;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.net.URI;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import java.util.function.Function;
import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.JViewport;
import javax.swing.ListSelectionModel;
import javax.swing.Scrollable;
import javax.swing.SwingUtilities;
import javax.swing.Timer;

/** The tab in Burp: the connection, the engagement, the activity log, and what was sent. */
public final class FlawtrailTab extends JPanel {
    private static final int WIDEST = 860;
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm", Locale.ROOT);

    private final App app;
    private final Host host;

    // Connection
    private final JTextField address = new JTextField(30);
    private final JButton connect = Kit.button("Connect", this::connect);
    private final JPanel out;
    private final JPanel waiting;
    private final Kit.Words waitingFor = Kit.words("");
    private final JPanel page;
    private final JPanel in;
    private final Kit.Words who = Kit.words("");
    private final Kit.Words writes = Kit.words("");
    private final Kit.Words kept = Kit.soft("");
    private final Kit.Notice problem = new Kit.Notice(Severity.HIGH);

    // Engagement
    private final JPanel engagement;
    private final Kit.Words worksIn = Kit.words("");
    private final Kit.Words scope = Kit.soft("");
    private final JTextField search = new JTextField();
    private final DefaultListModel<Engagement.Short> found = new DefaultListModel<>();
    private final JList<Engagement.Short> choices = new JList<>(found);
    private final JPanel chooser;
    private final JPanel change;
    /** They want another one than the one they have. */
    private boolean choosing;
    private final JButton choose = Kit.button("Work in this one", this::choose);
    private List<Engagement.Short> all = List.of();

    // Activity log
    private final JPanel log;
    private final JCheckBox logging = new JCheckBox("Keep the activity log of this engagement");
    private final Kit.Words logScope = Kit.soft("");
    private final JPanel logNext;
    private final Kit.Words logWhen = Kit.words("");
    private final Rows<LogEntry> lines;
    private final Kit.Notice logProblem = new Kit.Notice(Severity.HIGH);

    // Sent
    private final JPanel sent;
    private final Rows<Job> jobs;
    private final JButton open = Kit.button("Open in Flawtrail", this::open);
    private final JButton again = Kit.button("Try again", this::again);
    private final JButton remove = Kit.button("Remove from this list", this::remove);

    private final Timer clock = new Timer(5000, e -> showLog());

    public FlawtrailTab(App app, Host host) {
        super(new BorderLayout());
        this.app = app;
        this.host = host;

        address.setText(app.state().address());
        address.addActionListener(e -> connect());
        out = Kit.column(GAP,
            Kit.soft("Press Connect. Your browser opens Flawtrail, where you sign in, choose what Burp may reach, and press Allow. Burp never sees your password."),
            Kit.label("Address of your Flawtrail, such as https://pentest.example.com", address),
            Kit.row(0, address, connect));
        page = Kit.row(-1, Kit.link("Open the page again", () -> page(app::open)), Kit.link("Copy its address", () -> page(p -> Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(p.toString()), null))));
        waiting = Kit.column(GAP, waitingFor, page, Kit.row(-1, Kit.button("Stop", app::stopConnecting)));
        in = Kit.column(GAP, who, writes, kept, Kit.row(-1, Kit.button("Disconnect", app::disconnect)));

        choices.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        choices.setCellRenderer(new Cells.Line<Engagement.Short>(e -> e.code() + "   " + e.title(), e -> null));
        choices.setVisibleRowCount(6);
        choices.addListSelectionListener(e -> choose.setEnabled(choices.getSelectedValue() != null));
        choices.addMouseListener(Cells.twice(this::choose));
        search.addActionListener(e -> choose());
        search.addKeyListener(Cells.movesIn(choices));
        Kit.onChange(search, s -> filter());
        JScrollPane list = new JScrollPane(choices);
        chooser = Kit.column(GAP,
            Kit.label("Find an engagement by its name or number", search),
            search,
            list,
            Kit.row(-1, choose, Kit.link("Look for new ones", app::reloadChoices)),
            Kit.soft("Burp sees the engagements you chose in the browser. To add one, disconnect and connect again."));
        change = Kit.row(-1, Kit.button("Work in another one", () -> {
            choosing = true;
            app.reloadChoices();
            update();
            search.requestFocusInWindow();
        }));
        engagement = section("Engagement", worksIn, scope, change, chooser);

        logging.addActionListener(e -> app.setLogging(logging.isSelected()));
        lines = new Rows<>(List.of("When", "Tool", "Target", "What"), new int[] {90, 115, 215, 400}, 5, e -> List.of(when(e), e.tool(), e.target(), e.description().replace("\n", "   ")));
        logNext = Kit.column(GAP, logWhen, lines.scroll(), Kit.row(-1, Kit.button("Send now", app::sendLogNow), Kit.button("Leave out the chosen ones", () -> app.leaveOutOfLog(lines.chosen()))));
        log = section("Activity log",
            Kit.words("Sums up what the tools of Burp send to targets in scope: which tool, which host, from when to when, how many requests, and a few paths. Bodies, headers and what follows a question mark in an address are never sent."),
            logging,
            logScope,
            logProblem,
            logNext);

        jobs = new Rows<>(List.of("Finding", "Engagement", "How it stands"), new int[] {300, 100, 420}, 6, j -> List.of(j.title(), j.engagementCode(), standing(j)));
        jobs.table().getSelectionModel().addListSelectionListener(e -> buttons());
        sent = section("Sent since Burp was opened",
            Kit.soft("What couldn't be sent stays here until you close Burp, and is tried again automatically."),
            jobs.scroll(),
            Kit.row(-1, open, again, remove));

        JLabel name = Kit.heading("Flawtrail", 1.6f);
        name.setIcon(new Kit.Mark(1.9f));
        name.setIconTextGap(GAP);
        JPanel all = Kit.column(GAP * 3, name, section("Connection", problem, out, waiting, in), engagement, log, sent);
        all.setBorder(BorderFactory.createEmptyBorder(16, 20, 24, 20));
        JScrollPane scroll = new JScrollPane(new Page(all), JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.getVerticalScrollBar().setUnitIncrement(20);
        add(scroll);

        app.listen(() -> SwingUtilities.invokeLater(this::update));
        clock.start();
        update();
    }

    /** When Burp unloads the extension. */
    public void stop() {
        clock.stop();
    }

    private static JPanel section(String title, JComponent... parts) {
        JPanel p = Kit.column(GAP, Kit.heading(title, 1.15f));
        for (JComponent c : parts) p.add(c);
        return p;
    }

    private static String when(LogEntry e) {
        return time(e.first()).equals(time(e.last())) ? time(e.first()) : time(e.first()) + " to " + time(e.last());
    }

    private static String time(Instant at) {
        return TIME.format(at.atZone(ZoneId.systemDefault()));
    }

    // What it shows. Always on the thread of the window.

    private void update() {
        App.State s = app.state();
        boolean isIn = s.phase() == App.Phase.IN && s.me() != null;
        boolean wait = s.phase() == App.Phase.CONNECTING || s.phase() == App.Phase.LOOKING;
        if (!address.hasFocus() && !s.address().isEmpty() && !address.getText().equals(s.address())) address.setText(s.address());
        problem.say(s.problem());
        out.setVisible(s.phase() == App.Phase.OUT);
        waiting.setVisible(wait || (s.phase() == App.Phase.IN && s.me() == null));
        waiting.getComponent(2).setVisible(s.phase() == App.Phase.CONNECTING);
        page.setVisible(s.page() != null);
        waitingFor.say(s.page() != null ? "Your browser shows a page of " + s.address() + ". Sign in there, choose what Burp may reach, press Allow, and come back here."
            : s.phase() == App.Phase.IN ? "Burp tries again every half minute." : "Asking " + s.address() + ".");
        in.setVisible(isIn);
        engagement.setVisible(isIn);
        log.setVisible(isIn && s.engagement() != null && s.me().canWrite());
        if (isIn) showIn(s, s.me());
        showLog();
        jobs.show(app.outbox().jobs());
        sent.setVisible(!jobs.isEmpty());
        buttons();
        revalidate();
        repaint();
    }

    private void showIn(App.State s, Me me) {
        who.say("Connected to " + s.address() + " as " + me.name() + ".");
        writes.say(!me.canWrite() ? "" : me.inMyName()
            ? "Write in my name is on: findings you send are your own drafts."
            : "Write in my name is off: what you send waits in triage until a person accepts it. To change that, connect again and tick it on the page with Allow.");
        kept.say(s.kept());
        Engagement e = s.engagement();
        worksIn.say(e == null ? "Choose the engagement you work in. It is remembered for this Burp project." : "You work in " + e.name() + "." + (e.takesWork() ? "" : " It takes no new findings any more."));
        scope.say(e == null ? "" : !app.hasScope()
            ? "Its scope has no address that Burp can compare with, so Burp can't warn you of what is out of scope."
            : "In scope: " + count(e.in().size(), "target") + (e.out().isEmpty() ? "." : ". Out of scope: " + count(e.out().size(), "target") + ".") + " Burp warns you before you send something else.");
        chooser.setVisible(e == null || choosing);
        change.setVisible(!chooser.isVisible());
        if (!s.choices().equals(all)) {
            all = s.choices();
            filter();
        }
    }

    private static String count(int n, String what) {
        return n + " " + what + (n == 1 ? "" : "s");
    }

    private void showLog() {
        if (!log.isVisible()) return;
        boolean on = app.isLogging();
        logging.setSelected(on);
        logScope.say(app.hasScope() ? "In scope is what the engagement says." : "The engagement's scope has no address that Burp can compare with, so Burp's own target scope counts.");
        logProblem.say(app.logProblem());
        List<LogEntry> next = on ? app.logPreview() : List.of();
        logNext.setVisible(on);
        logWhen.say(next.isEmpty() ? "Nothing to send yet." : "This is sent at " + time(app.nextLog()) + ":");
        lines.show(next);
    }

    private static String standing(Job j) {
        return switch (j.state()) {
            case SENDING -> "On its way";
            case SENT -> j.said();
            case WAITING -> "Waits. " + j.said();
            case REFUSED -> "Not sent. " + j.said();
        };
    }

    private void buttons() {
        List<Job> chosen = jobs.chosen();
        open.setEnabled(chosen.size() == 1 && app.pageOf(chosen.getFirst()).isPresent());
        again.setEnabled(chosen.stream().anyMatch(j -> j.state() == Job.State.WAITING || j.state() == Job.State.REFUSED));
        remove.setEnabled(!chosen.isEmpty());
    }

    private void filter() {
        Engagement.Short before = choices.getSelectedValue();
        String words = search.getText().strip().toLowerCase(Locale.ROOT);
        found.clear();
        all.stream().filter(e -> (e.code() + " " + e.title()).toLowerCase(Locale.ROOT).contains(words)).forEach(found::addElement);
        choices.setSelectedValue(before, true);
        if (choices.isSelectionEmpty() && !words.isEmpty() && !found.isEmpty()) choices.setSelectedIndex(0);
        choose.setEnabled(!choices.isSelectionEmpty());
    }

    // What the buttons do

    private void connect() {
        app.connect(address.getText());
    }

    private void page(Consumer<URI> with) {
        if (app.state().page() != null) with.accept(app.state().page());
    }

    private void choose() {
        Engagement.Short e = choices.getSelectedValue();
        if (e == null) return;
        choosing = false;
        app.work(e);
        search.setText("");
    }

    private void open() {
        jobs.chosen().stream().findFirst().flatMap(app::pageOf).ifPresent(app::open);
    }

    private void again() {
        jobs.chosen().forEach(app.outbox()::again);
    }

    private void remove() {
        List<Job> chosen = jobs.chosen();
        long unsent = chosen.stream().filter(j -> j.state() != Job.State.SENT).count();
        if (unsent > 0 && !host.sure(null, (unsent == 1 ? "One of them wasn't" : unsent + " of them weren't") + " sent yet, and is lost then.", "Remove", "Keep")) return;
        chosen.forEach(app.outbox()::remove);
    }

    /** As wide as the tab, up to where lines get too long to read. */
    private static final class Page extends JPanel implements Scrollable {
        private final Component content;

        Page(Component content) {
            super(null);
            this.content = content;
            add(content);
        }

        private int width() {
            int most = Kit.scaled(WIDEST);
            return getParent() instanceof JViewport v && v.getWidth() > 0 ? Math.min(most, v.getWidth()) : most;
        }

        @Override
        public Dimension getPreferredSize() {
            return new Dimension(width(), Fits.heightAt(content, width()));
        }

        @Override
        public void doLayout() {
            content.setBounds(0, 0, width(), Fits.heightAt(content, width()));
        }

        @Override
        public Dimension getPreferredScrollableViewportSize() {
            return getPreferredSize();
        }

        @Override
        public int getScrollableUnitIncrement(Rectangle visible, int orientation, int direction) {
            return 20;
        }

        @Override
        public int getScrollableBlockIncrement(Rectangle visible, int orientation, int direction) {
            return visible.height - 40;
        }

        @Override
        public boolean getScrollableTracksViewportWidth() {
            return true;
        }

        @Override
        public boolean getScrollableTracksViewportHeight() {
            return false;
        }
    }

    /** A table of things. What is chosen stays chosen when it is shown anew. */
    static final class Rows<T> {
        private final Cells.Table<T> model;
        private final JTable table;
        private final JScrollPane scroll;

        Rows(List<String> heads, int[] wide, int high, Function<T, List<String>> cells) {
            model = new Cells.Table<>(heads, cells);
            table = Cells.table(model, wide);
            scroll = Cells.scroll(table, high);
        }

        JTable table() {
            return table;
        }

        JScrollPane scroll() {
            return scroll;
        }

        boolean isEmpty() {
            return model.getRowCount() == 0;
        }

        void show(List<T> rows) {
            List<T> chosen = chosen();
            model.show(rows);
            for (T t : chosen) {
                int i = rows.indexOf(t);
                if (i >= 0) table.addRowSelectionInterval(i, i);
            }
        }

        List<T> chosen() {
            return Arrays.stream(table.getSelectedRows()).mapToObj(model::at).toList();
        }
    }
}
