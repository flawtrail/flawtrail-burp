package com.flawtrail.burp.ui;

import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.util.function.Function;
import javax.swing.JButton;
import javax.swing.JComponent;

/** What the screens need of the window they are in. */
public interface Host {
    /** Gives a component Burp's colours and font. */
    void theme(Component c);

    /** What Burp shows requests in. */
    Font code();

    /** Opens a dialog, and Burp stays usable behind it. `make` gets what closes it. */
    void dialog(String title, Dimension size, Function<Runnable, Content> make);

    void tell(String text);

    /** `over`: null for Burp's own window. */
    boolean sure(Component over, String question, String yes, String no);

    /** `main` is the button that Enter presses, `first` is where they start, and `close` asks first when something would be lost. */
    record Content(JComponent panel, JButton main, JComponent first, Runnable close) {}
}
