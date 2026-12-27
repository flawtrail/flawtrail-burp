package com.flawtrail.burp.core;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Phaser;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/** Everything that may take a while runs here, and never on the thread of the window or of Burp's requests. */
public final class Background implements AutoCloseable {
    private static final long LAST_SECONDS = 2;
    private static final AtomicInteger COUNT = new AtomicInteger();
    private final ThreadFactory threads = run -> {
        Thread t = new Thread(run, "Flawtrail " + COUNT.incrementAndGet());
        t.setDaemon(true);
        return t;
    };
    private final ExecutorService work = Executors.newCachedThreadPool(threads);
    private final ScheduledExecutorService clock = Executors.newSingleThreadScheduledExecutor(threads);
    private final Consumer<Throwable> tell;
    /** Counts what `close` waits for, and itself. */
    private final Phaser last = new Phaser(1);

    /** `tell` hears what nobody expected. Burp doesn't show errors of other threads. */
    public Background(Consumer<Throwable> tell) {
        this.tell = tell;
    }

    public void run(Runnable task) {
        try {
            work.execute(() -> {
                try {
                    task.run();
                } catch (Throwable e) {
                    tell.accept(e);
                }
            });
        } catch (RejectedExecutionException e) {
            // Burp unloads the extension.
        }
    }

    /** The same, but Burp waits a moment for it when it closes. */
    public void finish(Runnable task) {
        last.register();
        run(() -> {
            try {
                task.run();
            } finally {
                last.arriveAndDeregister();
            }
        });
    }

    public void every(long seconds, Runnable task) {
        clock.scheduleWithFixedDelay(() -> run(task), seconds, seconds, TimeUnit.SECONDS);
    }

    /** Waits up to two seconds for what has to end well. */
    @Override
    public void close() {
        clock.shutdownNow();
        try {
            last.awaitAdvanceInterruptibly(last.arrive(), LAST_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (TimeoutException e) {
            // Burp doesn't stay open for a server that doesn't answer.
        }
        work.shutdownNow();
    }
}
