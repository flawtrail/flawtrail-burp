package com.flawtrail.burp.signin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class PasswordStoresTest {
    private static final Keys KEYS = new Keys("client", "mca_a", "mcr_\"r'", Instant.parse("2026-12-27T10:00:00Z"));
    private static final Address HERE;

    static {
        try {
            HERE = Address.read("https://pentest.nordlys.example");
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    /** Remembers how it was started, and answers what the test says. */
    private static final class Fake implements Program {
        final List<List<String>> commands = new ArrayList<>();
        final List<String> inputs = new ArrayList<>();
        final List<Done> answers = new ArrayList<>();

        Fake says(int exit, String out, String err) {
            answers.add(new Done(exit, out, err));
            return this;
        }

        @Override
        public Done run(List<String> command, String input) throws IOException {
            commands.add(command);
            inputs.add(input);
            if (answers.isEmpty()) throw new IOException("Not there.");
            return answers.removeFirst();
        }
    }

    /** Anybody on the computer can read a command line. */
    private static void noSecretInCommands(Fake f) {
        for (List<String> c : f.commands) {
            for (String word : c) assertFalse(word.contains("mca_") || word.contains("mcr_") || word.contains(HexFormat.of().formatHex("mcr_".getBytes(StandardCharsets.UTF_8))), word);
        }
    }

    @Test
    void theKeychainGetsItAsALineItReads() throws Exception {
        Fake f = new Fake().says(0, "", "").says(0, KEYS.write() + "\n", "").says(44, "", "").says(0, "", "");
        KeyStore mac = new PasswordStores.Mac(f);
        mac.save(HERE, KEYS);
        assertEquals(List.of("/usr/bin/security", "-i"), f.commands.getFirst());
        assertTrue(f.inputs.getFirst().startsWith("add-generic-password -U -a \"https://pentest.nordlys.example\" -s \"Flawtrail for Burp\" -X 7b22"), f.inputs.getFirst());
        assertEquals(Optional.empty(), mac.read(HERE));
        mac.delete(HERE);
        noSecretInCommands(f);
    }

    @Test
    void theKeychainSaysWhenItDidNotKeepIt() {
        assertThrows(KeyStore.Unusable.class, () -> new PasswordStores.Mac(new Fake().says(0, "", "").says(44, "", "")).save(HERE, KEYS));
        assertThrows(KeyStore.Unusable.class, () -> new PasswordStores.Mac(new Fake().says(51, "", "locked")).read(HERE));
    }

    @Test
    void linuxGivesItToTheDesktop() throws Exception {
        Fake f = new Fake().says(0, "", "").says(0, KEYS.write(), "").says(1, "", "").says(0, "", "");
        KeyStore linux = new PasswordStores.Linux(f);
        linux.save(HERE, KEYS);
        assertEquals(List.of("/usr/bin/secret-tool", "store", "--label=Flawtrail for Burp", "application", "flawtrail-burp", "address", "https://pentest.nordlys.example"), f.commands.getFirst());
        assertEquals(KEYS.write(), f.inputs.getFirst());
        assertEquals(Optional.of(KEYS), linux.read(HERE));
        assertEquals(Optional.empty(), linux.read(HERE));
        linux.delete(HERE);
        noSecretInCommands(f);
    }

    @Test
    void saysWhyThereIsNone() {
        KeyStore.Unusable none = assertThrows(KeyStore.Unusable.class, () -> new PasswordStores.Linux(new Fake()).save(HERE, KEYS));
        assertTrue(none.getMessage().contains("secret-tool"));
        assertThrows(KeyStore.Unusable.class, () -> new PasswordStores.Linux(new Fake().says(1, "", "Cannot autolaunch D-Bus")).read(HERE));
    }

    private static void roundTrip(KeyStore store) throws Exception {
        store.save(HERE, KEYS);
        try {
            assertEquals(Optional.of(KEYS), store.read(HERE));
            assertEquals(Optional.empty(), store.read(Address.read("https://other.example")));
            store.save(HERE, new Keys("client", "mca_b", "mcr_b", KEYS.until()));
            assertEquals("mca_b", store.read(HERE).orElseThrow().access());
        } finally {
            store.delete(HERE);
        }
        assertEquals(Optional.empty(), store.read(HERE));
        store.delete(HERE);
    }

    /** With the real one. It leaves nothing behind. */
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void windowsEncryptsIt(@TempDir Path folder) throws Exception {
        KeyStore windows = new PasswordStores.Windows(Program.REAL, folder);
        roundTrip(windows);
        windows.save(HERE, KEYS);
        try (Stream<Path> files = Files.list(folder)) {
            List<Path> all = files.toList();
            assertEquals(1, all.size());
            assertFalse(new String(Files.readAllBytes(all.getFirst()), StandardCharsets.ISO_8859_1).contains("mc"));
            Files.write(all.getFirst(), new byte[] {1, 2, 3});
        }
        assertThrows(KeyStore.Unusable.class, () -> windows.read(HERE));
    }

    /** The real one of macOS or Linux, where somebody says that it may be used. */
    @Test
    @EnabledIfEnvironmentVariable(named = "FLAWTRAIL_REAL_STORE", matches = "1")
    void theRealOneKeepsIt() throws Exception {
        roundTrip(PasswordStores.ofThisComputer());
    }
}
