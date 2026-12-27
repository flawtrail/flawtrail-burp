package com.flawtrail.burp.ui;

import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Insets;
import java.awt.LayoutManager;
import javax.swing.JTextArea;

/**
 * Rows and columns in which text wraps: how high something is depends on how wide it may be,
 * which the layouts of Swing don't ask.
 */
abstract class Fits implements LayoutManager {
    /** Wide enough to read, for something that has no width yet. */
    private static final int USUAL = 640;

    final int gap;

    private Fits(int gap) {
        this.gap = gap;
    }

    abstract int height(Container of, int width);

    /** One below the other, each as wide as there is room. */
    static Fits column(int gap) {
        return new Column(gap);
    }

    /** Side by side. The one with the number `grows` gets the room that is left, also while it can't be seen. -1: nobody does. */
    static Fits row(int gap, int grows) {
        return new Row(gap, grows);
    }

    static int heightAt(Component c, int width) {
        if (c instanceof Container k && k.getLayout() instanceof Fits f) return f.height(k, width);
        if (c instanceof JTextArea words && words.getLineWrap()) words.setSize(width, Short.MAX_VALUE);
        return c.getPreferredSize().height;
    }

    @Override
    public Dimension preferredLayoutSize(Container of) {
        int wide = of.getWidth() > 0 ? of.getWidth() : Math.max(USUAL, widest(of));
        return new Dimension(widest(of), height(of, wide));
    }

    abstract int widest(Container of);

    @Override
    public Dimension minimumLayoutSize(Container of) {
        return new Dimension(0, preferredLayoutSize(of).height);
    }

    @Override
    public void addLayoutComponent(String name, Component c) {}

    @Override
    public void removeLayoutComponent(Component c) {}

    private static final class Column extends Fits {
        Column(int gap) {
            super(gap);
        }

        @Override
        int height(Container of, int width) {
            Insets in = of.getInsets();
            int high = 0;
            for (Component c : of.getComponents()) if (c.isVisible()) high += (high == 0 ? 0 : gap) + heightAt(c, width - in.left - in.right);
            return high + in.top + in.bottom;
        }

        @Override
        int widest(Container of) {
            int wide = 0;
            for (Component c : of.getComponents()) if (c.isVisible() && !(c instanceof JTextArea)) wide = Math.max(wide, c.getPreferredSize().width);
            return wide + of.getInsets().left + of.getInsets().right;
        }

        @Override
        public void layoutContainer(Container of) {
            Insets in = of.getInsets();
            int width = of.getWidth() - in.left - in.right;
            int y = in.top;
            for (Component c : of.getComponents()) {
                if (!c.isVisible()) continue;
                int high = heightAt(c, width);
                c.setBounds(in.left, y, width, high);
                y += high + gap;
            }
        }
    }

    private static final class Row extends Fits {
        private final int grows;

        Row(int gap, int grows) {
            super(gap);
            this.grows = grows;
        }

        private int[] widths(Container of, int width) {
            Component[] all = of.getComponents();
            int[] wide = new int[all.length];
            int left = width - of.getInsets().left - of.getInsets().right;
            for (int i = 0; i < all.length; i++) {
                if (i != grows && !all[i].isVisible()) continue;
                if (i != grows) {
                    wide[i] = all[i].getPreferredSize().width;
                    left -= wide[i];
                }
                if (i > 0) left -= gap;
            }
            if (grows >= 0 && grows < all.length) wide[grows] = Math.max(40, left);
            return wide;
        }

        @Override
        int height(Container of, int width) {
            int[] wide = widths(of, width);
            int high = 0;
            for (int i = 0; i < wide.length; i++) if (of.getComponent(i).isVisible()) high = Math.max(high, heightAt(of.getComponent(i), wide[i]));
            return high + of.getInsets().top + of.getInsets().bottom;
        }

        @Override
        int widest(Container of) {
            int wide = of.getInsets().left + of.getInsets().right;
            for (Component c : of.getComponents()) if (c.isVisible()) wide += gap + (c instanceof JTextArea ? 40 : c.getPreferredSize().width);
            // One gap less than there are parts.
            return Math.max(0, wide - gap);
        }

        @Override
        public void layoutContainer(Container of) {
            int[] wide = widths(of, of.getWidth());
            Insets in = of.getInsets();
            int room = of.getHeight() - in.top - in.bottom;
            int x = in.left;
            for (int i = 0; i < wide.length; i++) {
                Component c = of.getComponent(i);
                if (!c.isVisible()) {
                    if (i == grows) x += wide[i] + gap;
                    continue;
                }
                int high = Math.min(room, heightAt(c, wide[i]));
                // Next to a text of several lines, a button stands at the first.
                c.setBounds(x, in.top + (room > high * 2 ? 0 : (room - high) / 2), wide[i], high);
                x += wide[i] + gap;
            }
        }
    }
}
