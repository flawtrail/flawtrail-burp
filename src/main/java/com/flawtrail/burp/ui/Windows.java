package com.flawtrail.burp.ui;

import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Frame;
import java.awt.Rectangle;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import javax.swing.JDialog;
import javax.swing.JOptionPane;
import javax.swing.WindowConstants;

/** Dialogs and questions in front of Burp's window. Everything in here runs on the thread of the window. */
public final class Windows implements Host {
    private final Supplier<Frame> burp;
    private final Consumer<Component> theme;
    private final Supplier<Font> code;
    private final Set<JDialog> open = new HashSet<>();

    public Windows(Supplier<Frame> burp, Consumer<Component> theme, Supplier<Font> code) {
        this.burp = burp;
        this.theme = theme;
        this.code = code;
    }

    @Override
    public void theme(Component c) {
        theme.accept(c);
    }

    @Override
    public Font code() {
        return code.get();
    }

    @Override
    public void dialog(String title, Dimension size, Function<Runnable, Content> make) {
        Frame frame = burp.get();
        JDialog d = new JDialog(frame, title, false);
        d.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        Content c = make.apply(d::dispose);
        d.setContentPane(c.panel());
        d.getRootPane().setDefaultButton(c.main());
        theme.accept(d);
        // Not larger than the screen it is on.
        Rectangle screen = d.getGraphicsConfiguration().getBounds();
        d.setSize(Math.min(Kit.scaled(size.width), screen.width - 40), Math.min(Kit.scaled(size.height), screen.height - 80));
        d.setMinimumSize(new Dimension(520, 420));
        d.setLocationRelativeTo(frame);
        d.addWindowListener(new WindowAdapter() {
            @Override
            public void windowOpened(WindowEvent e) {
                c.first().requestFocusInWindow();
            }

            @Override
            public void windowClosing(WindowEvent e) {
                c.close().run();
            }

            @Override
            public void windowClosed(WindowEvent e) {
                open.remove(d);
            }
        });
        open.add(d);
        d.setVisible(true);
    }

    /** When Burp unloads the extension. */
    public void closeAll() {
        List.copyOf(open).forEach(JDialog::dispose);
    }

    @Override
    public void tell(String text) {
        JOptionPane.showMessageDialog(burp.get(), words(text), "Flawtrail", JOptionPane.INFORMATION_MESSAGE);
    }

    @Override
    public boolean sure(Component over, String question, String yes, String no) {
        Object[] answers = {yes, no};
        return JOptionPane.showOptionDialog(over == null ? burp.get() : over, words(question), "Flawtrail", JOptionPane.DEFAULT_OPTION, JOptionPane.QUESTION_MESSAGE, null, answers, no) == 0;
    }

    private static Component words(String text) {
        Kit.Words w = Kit.words(text);
        w.setSize(420, Short.MAX_VALUE);
        w.setPreferredSize(new Dimension(420, w.getPreferredSize().height));
        return w;
    }
}
