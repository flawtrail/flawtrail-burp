package com.flawtrail.burp.signin;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * One Burp at a time renews the key. A key to renew with works once: two that use the same one
 * look like a thief, and then the server ends the connection.
 */
public final class KeyLock {
    private static final long WAIT_MS = 20_000;
    private final Path file;

    public KeyLock(Path folder) {
        file = folder.resolve("burp.lock");
    }

    /** Let go of it as soon as possible. Without a folder to write in there is no lock, and it goes on without. */
    public Held take() {
        FileChannel channel = null;
        try {
            Files.createDirectories(file.getParent());
            channel = FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            long until = System.nanoTime() + WAIT_MS * 1_000_000;
            while (System.nanoTime() < until) {
                FileLock lock = tryLock(channel);
                if (lock != null) return new Held(channel);
                Thread.sleep(50);
            }
        } catch (IOException e) {
            // The other Burp is rare, and a person who can't connect at all is worse.
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return new Held(channel);
    }

    private static FileLock tryLock(FileChannel channel) throws IOException {
        try {
            return channel.tryLock();
        } catch (OverlappingFileLockException e) {
            // This very Burp has it, for another copy of the extension.
            return null;
        }
    }

    public static final class Held implements AutoCloseable {
        private final FileChannel channel;

        private Held(FileChannel channel) {
            this.channel = channel;
        }

        @Override
        public void close() {
            try {
                if (channel != null) channel.close();
            } catch (IOException e) {
                // It is let go of when Burp closes.
            }
        }
    }
}
