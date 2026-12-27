package com.flawtrail.burp.ui;

import com.flawtrail.burp.findings.Severity;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.Graphics;
import java.awt.RenderingHints;
import java.awt.event.ActionEvent;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Line2D;
import java.awt.geom.Path2D;
import java.util.function.Consumer;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.text.JTextComponent;

/** The small parts the screens are made of. All take their colours and sizes from Burp. */
final class Kit {
    static final int GAP = 8;

    private Kit() {}

    static boolean dark() {
        Color c = UIManager.getColor("Panel.background");
        return c != null && c.getRed() * 299 + c.getGreen() * 587 + c.getBlue() * 114 < 128_000;
    }

    private static Color color(int light, int dark) {
        return new Color(dark() ? dark : light);
    }

    static Color accent() {
        return color(0x6046d8, 0xb6a7ff);
    }

    static Color of(Severity s) {
        return switch (s) {
            case CRITICAL -> color(0xbb377d, 0xc94995);
            case HIGH -> color(0xdb4439, 0xec6659);
            case MEDIUM -> color(0xefa930, 0xeab24e);
            case LOW -> color(0x4885df, 0x5998fa);
            case INFO -> color(0x7b868c, 0x8a959b);
        };
    }

    /** Text that says less than the rest. */
    static Color quiet() {
        Color text = UIManager.getColor("Label.foreground");
        Color back = UIManager.getColor("Panel.background");
        if (text == null || back == null) return Color.GRAY;
        return new Color(mix(text.getRed(), back.getRed()), mix(text.getGreen(), back.getGreen()), mix(text.getBlue(), back.getBlue()));
    }

    private static int mix(int a, int b) {
        return (a * 7 + b * 3) / 10;
    }

    static Font font() {
        Font f = UIManager.getFont("Label.font");
        return f == null ? new Font(Font.DIALOG, Font.PLAIN, 12) : f;
    }

    /** So many pixels at the usual size of a font, and more when somebody chose a larger one. */
    static int scaled(int pixels) {
        return Math.round(pixels * Math.max(1, font().getSize2D() / 13));
    }

    /**
     * A label that never takes its text for HTML. Titles and addresses come from elsewhere, and
     * a label of Swing would load pictures that one of them names.
     */
    static class Plain extends JLabel {
        Plain(String text) {
            putClientProperty("html.disable", Boolean.TRUE);
            setText(text);
        }
    }

    static JLabel label(String text) {
        return new Plain(text);
    }

    /** Belongs to a field, for people who hear the screen and for the mouse. */
    static JLabel label(String text, Component field) {
        JLabel l = new Plain(text);
        l.setLabelFor(field);
        return l;
    }

    static JLabel heading(String text, float size) {
        return new Plain(text) {
            @Override
            public void updateUI() {
                super.updateUI();
                setFont(font().deriveFont(Font.BOLD, font().getSize2D() * size));
            }
        };
    }

    /** Words over several lines, that can be selected and copied. */
    static final class Words extends JTextArea {
        private boolean soft;

        Words(String text, boolean soft) {
            super(text);
            this.soft = soft;
            setEditable(false);
            setLineWrap(true);
            setWrapStyleWord(true);
            setOpaque(false);
            setBorder(BorderFactory.createEmptyBorder());
            updateUI();
        }

        @Override
        public void updateUI() {
            super.updateUI();
            setFont(font());
            setForeground(soft ? quiet() : UIManager.getColor("Label.foreground"));
            setBackground(UIManager.getColor("Panel.background"));
        }

        /** Empty words take no room. */
        void say(String text) {
            setText(text);
            setVisible(!text.isEmpty());
        }
    }

    static Words words(String text) {
        return new Words(text, false);
    }

    static Words soft(String text) {
        return new Words(text, true);
    }

    /** What went wrong, or what to look out for: a sign and words, and not only a colour. */
    static final class Notice extends JPanel {
        private final Words words = words("");

        Notice(Severity as) {
            super(Fits.row(GAP, 1));
            setOpaque(false);
            JLabel sign = new JLabel(new Sign(as));
            sign.getAccessibleContext().setAccessibleName("Attention");
            add(sign);
            add(words);
            setVisible(false);
        }

        void say(String text) {
            if (!text.equals(words.getText())) words.setText(text);
            setVisible(!text.isEmpty());
        }

        String said() {
            return words.getText();
        }
    }

    private record Sign(Severity as) implements Icon {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = smooth(g);
            int s = getIconWidth();
            Path2D triangle = new Path2D.Double();
            triangle.moveTo(x + s / 2.0, y + 1);
            triangle.lineTo(x + s - 1, y + s - 1.5);
            triangle.lineTo(x + 1, y + s - 1.5);
            triangle.closePath();
            g2.setColor(of(as));
            g2.setStroke(new BasicStroke(s / 10f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g2.draw(triangle);
            g2.draw(new Line2D.Double(x + s / 2.0, y + s * 0.4, x + s / 2.0, y + s * 0.62));
            g2.fill(new Ellipse2D.Double(x + s / 2.0 - s / 16.0, y + s * 0.72, s / 8.0, s / 8.0));
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return Math.round(font().getSize2D() * 1.25f);
        }

        @Override
        public int getIconHeight() {
            return getIconWidth();
        }
    }

    /** The dot before the name of a severity. */
    record Dot(Severity severity) implements Icon {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = smooth(g);
            g2.setColor(of(severity));
            g2.fill(new Ellipse2D.Double(x, y, getIconWidth(), getIconHeight()));
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return Math.round(font().getSize2D() * 0.65f);
        }

        @Override
        public int getIconHeight() {
            return getIconWidth();
        }
    }

    /** Flawtrail's mark: a trail that ends in what was found. */
    record Mark(float size) implements Icon {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = smooth(g);
            g2.translate(x, y);
            g2.scale(getIconWidth() / 48.0, getIconWidth() / 48.0);
            g2.setColor(accent());
            g2.setStroke(new BasicStroke(6.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            // A quarter of a circle, as a curve.
            double k = 12 * 0.5522847498;
            Path2D trail = new Path2D.Double();
            trail.moveTo(11, 42);
            trail.lineTo(11, 20);
            trail.curveTo(11, 20 - k, 23 - k, 8, 23, 8);
            trail.lineTo(38, 8);
            trail.moveTo(11, 36);
            trail.curveTo(11, 36 - k, 23 - k, 24, 23, 24);
            trail.lineTo(24, 24);
            g2.draw(trail);
            g2.setColor(of(Severity.HIGH));
            g2.fill(new Ellipse2D.Double(30, 18.8, 10.4, 10.4));
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return Math.round(font().getSize2D() * size);
        }

        @Override
        public int getIconHeight() {
            return getIconWidth();
        }
    }

    private static Graphics2D smooth(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
        return g2;
    }

    static JButton button(String text, Runnable press) {
        JButton b = new JButton(text);
        b.addActionListener(e -> press.run());
        return b;
    }

    /** A button that looks like a link, inside or after a text. */
    static JButton link(String text, Runnable press) {
        JButton b = new JButton(text) {
            @Override
            public void updateUI() {
                super.updateUI();
                setForeground(accent());
                setFont(font());
                setBorder(BorderFactory.createEmptyBorder(1, 2, 1, 2));
            }

            @Override
            protected void paintComponent(Graphics g) {
                super.paintComponent(g);
                // Colour alone doesn't say that it can be pressed.
                int y = getBaseline(getWidth(), getHeight()) + 2;
                g.setColor(getForeground());
                g.drawLine(2, y, getWidth() - 3, y);
            }
        };
        b.setContentAreaFilled(false);
        b.setBorderPainted(true);
        b.setOpaque(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.addActionListener(e -> press.run());
        return b;
    }

    static JPanel column(int gap, Component... all) {
        return panel(Fits.column(gap), all);
    }

    static JPanel row(int grows, Component... all) {
        return panel(Fits.row(GAP, grows), all);
    }

    private static JPanel panel(Fits layout, Component... all) {
        JPanel p = new JPanel(layout);
        p.setOpaque(false);
        for (Component c : all) p.add(c);
        return p;
    }

    static void onChange(JTextComponent field, Consumer<String> then) {
        field.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                then.accept(field.getText());
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                then.accept(field.getText());
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                // Only the look of it.
            }
        });
    }

    /** Works anywhere inside `where`. */
    static void onKey(JComponent where, KeyStroke key, Runnable then) {
        where.getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).put(key, key.toString());
        where.getActionMap().put(key.toString(), new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                then.run();
            }
        });
    }
}
