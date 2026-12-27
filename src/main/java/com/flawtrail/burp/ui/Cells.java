package com.flawtrail.burp.ui;

import java.awt.Component;
import java.awt.Dimension;
import java.awt.KeyboardFocusManager;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import javax.swing.DefaultListCellRenderer;
import javax.swing.Icon;
import javax.swing.JList;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;

/** Lists and tables. None of them takes a text for HTML. */
final class Cells {
    private Cells() {}

    /** One line in a list, with a sign before it when there is one. */
    static final class Line<T> extends DefaultListCellRenderer {
        private final Function<T, String> text;
        private final Function<T, Icon> icon;

        Line(Function<T, String> text, Function<T, Icon> icon) {
            this.text = text;
            this.icon = icon;
            putClientProperty("html.disable", Boolean.TRUE);
        }

        @Override
        @SuppressWarnings("unchecked")
        public Component getListCellRendererComponent(JList<?> list, Object value, int index, boolean selected, boolean focused) {
            super.getListCellRendererComponent(list, "", index, selected, focused);
            if (value != null) {
                setText(text.apply((T) value));
                setIcon(icon.apply((T) value));
            }
            return this;
        }
    }

    /** What can't be changed, one thing a row. */
    static class Table<T> extends AbstractTableModel {
        private final List<String> heads;
        private final Function<T, List<String>> cells;
        private List<T> rows = new ArrayList<>();
        private List<List<String>> shown = List.of();

        Table(List<String> heads, Function<T, List<String>> cells) {
            this.heads = heads;
            this.cells = cells;
        }

        void show(List<T> now) {
            // Selecting goes away with every change, so only when there is one.
            List<List<String>> fresh = now.stream().map(cells).toList();
            boolean same = rows.equals(now) && fresh.equals(shown);
            rows = new ArrayList<>(now);
            shown = fresh;
            if (!same) fireTableDataChanged();
        }

        T at(int row) {
            return rows.get(row);
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return heads.size();
        }

        @Override
        public String getColumnName(int column) {
            return heads.get(column);
        }

        @Override
        public Object getValueAt(int row, int column) {
            return shown.get(row).get(column);
        }
    }

    /** `wide` is how the columns share the room. */
    static JTable table(AbstractTableModel model, int... wide) {
        JTable t = new JTable(model) {
            @Override
            public void updateUI() {
                super.updateUI();
                setRowHeight(Math.round(Kit.font().getSize2D() * 1.8f));
            }

            /** A long cell in full. */
            @Override
            public String getToolTipText(MouseEvent e) {
                int row = rowAtPoint(e.getPoint());
                int column = columnAtPoint(e.getPoint());
                return row < 0 || column < 0 || getValueAt(row, column) instanceof Boolean ? null : tip(String.valueOf(getValueAt(row, column)));
            }
        };
        DefaultTableCellRenderer plain = new DefaultTableCellRenderer();
        plain.putClientProperty("html.disable", Boolean.TRUE);
        t.setDefaultRenderer(Object.class, plain);
        t.setFillsViewportHeight(true);
        t.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        for (int i = 0; i < wide.length; i++) t.getColumnModel().getColumn(i).setPreferredWidth(Kit.scaled(wide[i]));
        t.getTableHeader().setReorderingAllowed(false);
        // Tab goes on to the next field, and not from cell to cell.
        t.setFocusTraversalKeys(KeyboardFocusManager.FORWARD_TRAVERSAL_KEYS, null);
        t.setFocusTraversalKeys(KeyboardFocusManager.BACKWARD_TRAVERSAL_KEYS, null);
        return t;
    }

    /** A tooltip that starts with this tag would be shown as a page. */
    static String tip(String text) {
        return text.isBlank() ? null : text.replaceFirst("(?i)^\\s*<html", "< html");
    }

    static JScrollPane scroll(JTable table, int rows) {
        JScrollPane s = new JScrollPane(table) {
            @Override
            public Dimension getPreferredSize() {
                return new Dimension(400, table.getRowHeight() * rows + table.getTableHeader().getPreferredSize().height + 4);
            }
        };
        s.setColumnHeaderView(table.getTableHeader());
        return s;
    }

    static MouseAdapter twice(Runnable then) {
        return new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) then.run();
            }
        };
    }

    /** Up and down in a search field move in the list below it. */
    static KeyAdapter movesIn(JList<?> list) {
        return new KeyAdapter() {
            @Override
            public void keyPressed(KeyEvent e) {
                int step = e.getKeyCode() == KeyEvent.VK_DOWN ? 1 : e.getKeyCode() == KeyEvent.VK_UP ? -1 : 0;
                int many = list.getModel().getSize();
                if (step == 0 || many == 0) return;
                int to = Math.clamp(list.getSelectedIndex() + step, 0, many - 1);
                list.setSelectedIndex(to);
                list.ensureIndexIsVisible(to);
                e.consume();
            }
        };
    }
}
