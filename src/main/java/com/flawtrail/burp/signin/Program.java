package com.flawtrail.burp.signin;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Runs a program of the computer, and gives it a secret where no other program can read along: not on its command line. */
interface Program {
    record Done(int exit, String out, String err) {}

    /** Throws when it isn't there, or takes longer than a minute. */
    Done run(List<String> command, String input) throws IOException;

    Program REAL = (command, input) -> {
        // Not in the folder Burp was started from: somebody else may be able to write there.
        Process p = new ProcessBuilder(command).directory(Path.of(System.getProperty("user.home")).toFile()).start();
        try {
            // Both are read at once, or a program that says a lot waits for ever.
            Reader out = new Reader(p.getInputStream());
            Reader err = new Reader(p.getErrorStream());
            try (OutputStream in = p.getOutputStream()) {
                in.write(input.getBytes(StandardCharsets.UTF_8));
            } catch (IOException e) {
                // It ended before it read all. What it said is still worth reading.
            }
            if (!p.waitFor(60, TimeUnit.SECONDS)) throw new IOException("It took too long.");
            return new Done(p.exitValue(), out.text(), err.text());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("It was stopped.");
        } finally {
            p.destroyForcibly();
        }
    };

    final class Reader extends Thread {
        private static final int MOST = 64 * 1024;
        private final InputStream from;
        private final ByteArrayOutputStream read = new ByteArrayOutputStream();

        Reader(InputStream from) {
            super("Flawtrail: reads a program");
            this.from = from;
            setDaemon(true);
            start();
        }

        @Override
        public void run() {
            try (from) {
                byte[] some = new byte[4096];
                for (int n = from.read(some); n >= 0; n = from.read(some)) if (read.size() < MOST) read.write(some, 0, n);
            } catch (IOException e) {
                // The program is gone, and so is what it had to say.
            }
        }

        String text() throws InterruptedException {
            join(5000);
            return read.toString(StandardCharsets.UTF_8);
        }
    }
}
