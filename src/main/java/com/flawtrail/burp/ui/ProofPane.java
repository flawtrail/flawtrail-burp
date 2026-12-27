package com.flawtrail.burp.ui;

import static com.flawtrail.burp.ui.Kit.GAP;

import com.flawtrail.burp.api.Proof;
import com.flawtrail.burp.findings.Severity;
import com.flawtrail.burp.proof.Exchange;
import com.flawtrail.burp.proof.Secrets;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;

/** The requests and responses as they will be sent. Everything in here can be changed first. */
final class ProofPane extends JPanel {
    /** One request with its response, and what they did to it. */
    private static final class Item {
        final Draft.Piece piece;
        String caption;
        final Half request;
        final Half response;

        Item(Draft.Piece piece) {
            this.piece = piece;
            caption = piece.exchange().caption();
            request = new Half(piece.exchange(), true);
            response = new Half(piece.exchange(), false);
        }

        Proof proof() {
            return new Proof(caption.isBlank() ? piece.exchange().caption() : caption, request.text(), response.text(), piece.note());
        }
    }

    private static final class Half {
        final Exchange exchange;
        final boolean request;
        boolean hide = true;
        boolean allOfIt;
        /** Null as long as they didn't change it by hand. */
        String edited;

        Half(Exchange exchange, boolean request) {
            this.exchange = exchange;
            this.request = request;
        }

        Exchange.Side side() {
            return request ? exchange.request(hide, allOfIt) : exchange.response(hide, allOfIt);
        }

        String text() {
            return edited != null ? edited : side().text();
        }
    }

    private final List<Item> items = new ArrayList<>();
    private final DefaultListModel<Item> names = new DefaultListModel<>();
    /** The caption beside it says the whole line, so here a long one is shortened. */
    private final JList<Item> list = new JList<>(names) {
        @Override
        public boolean getScrollableTracksViewportWidth() {
            return true;
        }
    };
    private final JTextField caption = new JTextField();
    private final Editor request;
    private final Editor response;
    private final JTabbedPane tabs = new JTabbedPane();
    private Item shown;
    private boolean showing;

    ProofPane(List<Draft.Piece> proof, Host host) {
        super(new BorderLayout(GAP, GAP));
        setOpaque(false);
        for (Draft.Piece p : proof) items.add(new Item(p));
        items.forEach(names::addElement);

        request = new Editor(host);
        response = new Editor(host);
        tabs.addTab("Request", request.pane);
        tabs.addTab("Response", response.pane);
        Kit.onChange(caption, s -> {
            if (showing || shown == null) return;
            shown.caption = s;
            list.repaint();
        });

        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.setCellRenderer(new Cells.Line<Item>(i -> i.caption, i -> null));
        list.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting() && list.getSelectedValue() != null) show(list.getSelectedValue());
        });
        if (items.size() > 1) {
            JScrollPane scroll = new JScrollPane(list);
            scroll.setPreferredSize(new Dimension(230, 100));
            JButton leaveOut = Kit.button("Leave this one out", this::leaveOut);
            JPanel left = new JPanel(new BorderLayout(GAP, GAP));
            left.setOpaque(false);
            left.add(scroll);
            left.add(leaveOut, BorderLayout.SOUTH);
            add(left, BorderLayout.WEST);
        }
        JPanel right = new JPanel(new BorderLayout(GAP, GAP));
        right.setOpaque(false);
        right.add(Kit.row(1, Kit.label("Caption", caption), caption), BorderLayout.NORTH);
        right.add(tabs);
        add(right);
        if (!items.isEmpty()) list.setSelectedIndex(0);
    }

    List<Proof> proof() {
        return items.stream().map(Item::proof).toList();
    }

    boolean isEdited() {
        return items.stream().anyMatch(i -> i.request.edited != null || i.response.edited != null);
    }

    private void leaveOut() {
        int at = list.getSelectedIndex();
        if (at < 0 || items.size() < 2) return;
        items.remove(at);
        names.remove(at);
        list.setSelectedIndex(Math.min(at, items.size() - 1));
    }

    private void show(Item item) {
        shown = item;
        showing = true;
        caption.setText(item.caption);
        caption.setCaretPosition(0);
        showing = false;
        request.show(item.request);
        response.show(item.response);
        tabs.setEnabledAt(1, !item.response.exchange.response().isEmpty());
        if (!tabs.isEnabledAt(1)) tabs.setSelectedIndex(0);
    }

    /** The text of one half, and what can be done about it. */
    private static final class Editor {
        final JPanel pane = new JPanel(new BorderLayout(GAP, GAP));
        private final JTextArea text = new JTextArea();
        private final Kit.Words hidden = Kit.soft("");
        private final JButton putBack = Kit.link("Put back", () -> change(h -> h.hide = false));
        private final JButton leaveOut = Kit.link("Leave out cookies, keys and headers nobody needs", () -> change(h -> h.hide = true));
        private final Kit.Words cut = Kit.soft("");
        private final JButton more = Kit.link("Send more of it", () -> change(h -> h.allOfIt = true));
        private final JButton undo = Kit.link("Undo what I changed", () -> change(h -> h.edited = null));
        private final Kit.Notice secret = new Kit.Notice(Severity.MEDIUM);
        private final JButton takeOut = Kit.link("Take that out", () -> change(h -> h.edited = Secrets.takeOut(h.text()).text()));
        private final JPanel first;
        private final JPanel second;
        private final JPanel third;
        private Half half;
        private boolean showing;

        Editor(Host host) {
            pane.setOpaque(false);
            pane.setBorder(BorderFactory.createEmptyBorder(GAP, 0, 0, 0));
            text.setFont(host.code());
            text.setTabSize(4);
            // As in Burp: lines wrap, so that nothing is hidden to the right.
            text.setLineWrap(true);
            Form.tabMovesOn(text);
            Kit.onChange(text, s -> {
                if (showing || half == null) return;
                half.edited = s;
                say();
            });
            JScrollPane scroll = new JScrollPane(text);
            scroll.setPreferredSize(new Dimension(560, 170));
            pane.add(scroll);
            first = Kit.row(0, hidden, putBack);
            second = Kit.row(0, cut, more);
            third = Kit.row(0, secret, takeOut);
            pane.add(Kit.column(2, first, leaveOut(), second, third), BorderLayout.SOUTH);
        }

        private JPanel leaveOut() {
            return Kit.row(-1, leaveOut, undo);
        }

        private void change(Consumer<Half> how) {
            if (half == null) return;
            how.accept(half);
            show(half);
        }

        void show(Half now) {
            half = now;
            showing = true;
            text.setText(now.text());
            text.setCaretPosition(0);
            showing = false;
            say();
        }

        private void say() {
            Exchange.Side side = half.side();
            boolean mine = half.edited != null;
            hidden.say(mine || side.hidden().isEmpty() ? "" : leftOut(side.hidden()));
            first.setVisible(!hidden.getText().isEmpty());
            leaveOut.setVisible(!mine && !half.hide);
            undo.setVisible(mine);
            leaveOut.getParent().setVisible(mine || !half.hide);
            cut.say(mine || !side.cut() ? "" : half.allOfIt ? "The body is longer than Flawtrail takes, so its end is left out." : String.format(Locale.ROOT, "The body is long, so about %,d characters of it are sent.", Exchange.BODY));
            more.setVisible(!half.allOfIt);
            second.setVisible(!cut.getText().isEmpty());
            List<String> found = Secrets.takeOut(text.getText()).what();
            secret.say(found.isEmpty() ? "" : "This looks like it has " + list(found) + " in it.");
            third.setVisible(!found.isEmpty());
            pane.revalidate();
            pane.repaint();
        }

        /** "Left out Cookie, Accept and 4 more." The value of a key is named before the rest: that is the one to think about. */
        private static String leftOut(List<String> names) {
            List<String> sorted = new ArrayList<>(names);
            sorted.sort(Comparator.comparing((String n) -> n.startsWith("the value") ? 0 : n.equalsIgnoreCase("cookie") ? 1 : 2));
            return "Left out " + (sorted.size() <= 4 ? list(sorted) : String.join(", ", sorted.subList(0, 3)) + " and " + (sorted.size() - 3) + " more") + ".";
        }

        private static String list(List<String> all) {
            return all.size() == 1 ? all.getFirst() : String.join(", ", all.subList(0, all.size() - 1)) + " and " + all.getLast();
        }
    }
}
