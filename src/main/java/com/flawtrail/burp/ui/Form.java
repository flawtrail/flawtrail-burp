package com.flawtrail.burp.ui;

import java.awt.Dimension;
import java.awt.KeyboardFocusManager;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;

/** Fields of several lines. */
final class Form {
    private Form() {}

    /** Tab goes to the next field, as everywhere else in a form. */
    static void tabMovesOn(JTextArea area) {
        area.setFocusTraversalKeys(KeyboardFocusManager.FORWARD_TRAVERSAL_KEYS, null);
        area.setFocusTraversalKeys(KeyboardFocusManager.BACKWARD_TRAVERSAL_KEYS, null);
    }

    static JTextArea area(String text) {
        JTextArea a = new JTextArea(text);
        a.setLineWrap(true);
        a.setWrapStyleWord(true);
        a.setCaretPosition(0);
        tabMovesOn(a);
        return a;
    }

    /** `rows` high. It scrolls when there is more. */
    static JScrollPane scroll(JTextArea area, int rows) {
        return new JScrollPane(area) {
            @Override
            public Dimension getPreferredSize() {
                return new Dimension(300, area.getFontMetrics(area.getFont()).getHeight() * rows + 8);
            }
        };
    }
}
