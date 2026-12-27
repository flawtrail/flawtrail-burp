package com.flawtrail.burp.fake;

import com.flawtrail.burp.ui.Host;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.EventQueue;
import java.awt.Font;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import javax.swing.AbstractButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JTable;
import javax.swing.UIManager;
import javax.swing.text.JTextComponent;

/** A window without a screen, and the hands and eyes of somebody in front of it. */
public final class Screen implements Host {
    private final List<JComponent> dialogs = new CopyOnWriteArrayList<>();
    private final List<String> told = new CopyOnWriteArrayList<>();

    @Override
    public void theme(Component c) {
        // Burp would give it its colours here.
    }

    @Override
    public Font code() {
        return new Font(Font.MONOSPACED, Font.PLAIN, UIManager.getFont("Label.font").getSize());
    }

    @Override
    public void dialog(String title, Dimension size, Function<Runnable, Content> make) {
        JComponent[] panel = new JComponent[1];
        panel[0] = make.apply(() -> dialogs.remove(panel[0])).panel();
        panel[0].setSize(size);
        dialogs.add(panel[0]);
    }

    @Override
    public void tell(String text) {
        told.add(text);
    }

    @Override
    public boolean sure(Component over, String question, String yes, String no) {
        return true;
    }

    public JComponent open() {
        return dialogs.isEmpty() ? null : dialogs.getLast();
    }

    public void closeAll() {
        dialogs.clear();
    }

    public String told() {
        return told.isEmpty() ? "" : told.getLast();
    }

    /** On the thread of the window, and waits for it. */
    public static <T> T look(Callable<T> what) {
        FutureTask<T> task = new FutureTask<>(what);
        if (EventQueue.isDispatchThread()) task.run();
        else EventQueue.invokeLater(task);
        try {
            return task.get();
        } catch (InterruptedException | ExecutionException e) {
            throw new AssertionError(e);
        }
    }

    public static void until(BooleanSupplier what) {
        long end = System.nanoTime() + 20_000_000_000L;
        while (!look(what::getAsBoolean)) {
            if (System.nanoTime() > end) throw new AssertionError("It never happened.");
            try {
                Thread.sleep(10);
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
        }
    }

    /** All that somebody can see, or could with some scrolling. */
    private static Stream<Component> seen(Component c) {
        if (!c.isVisible()) return Stream.empty();
        return Stream.concat(Stream.of(c), c instanceof Container k ? Stream.of(k.getComponents()).flatMap(Screen::seen) : Stream.empty());
    }

    private static String text(Component c) {
        if (c instanceof JTextComponent t) return t.getText();
        if (c instanceof JLabel l) return l.getText();
        if (c instanceof AbstractButton b) return b.getText();
        if (c instanceof JTable t) return String.join("\n", IntStream.range(0, t.getRowCount()).boxed().flatMap(r -> IntStream.range(0, t.getColumnCount()).mapToObj(i -> String.valueOf(t.getValueAt(r, i)))).toList());
        return "";
    }

    public static boolean says(Component where, String what) {
        return look(() -> where != null && seen(where).anyMatch(c -> text(c) != null && text(c).contains(what)));
    }

    public static <T extends Component> T find(Component where, Class<T> type, Predicate<T> which) {
        return look(() -> seen(where).filter(type::isInstance).map(type::cast).filter(which).findFirst().orElseThrow(() -> new AssertionError("No such " + type.getSimpleName())));
    }

    public static void type(JTextComponent field, String text) {
        look(() -> {
            field.setText(text);
            return true;
        });
    }

    public static void press(Component button) {
        look(() -> {
            if (!button.isEnabled()) throw new AssertionError("It can't be pressed: " + text(button));
            ((AbstractButton) button).doClick(0);
            return true;
        });
    }

    public static void press(Component where, String name) {
        press(find(where, AbstractButton.class, b -> name.equals(b.getText())));
    }

    /** Chooses something in the list there first. */
    public static void press(Component where, String name, Consumer<JList<?>> choose) {
        JList<?> list = find(where, JList.class, l -> true);
        look(() -> {
            choose.accept(list);
            return true;
        });
        press(where, name);
    }
}
