package com.flawtrail.burp.signin;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The password store of each system, through a program it brings along. That needs no native
 * library, which Burp would load for all extensions at once.
 */
public final class PasswordStores {
    private static final String NAME = "Flawtrail for Burp";

    private PasswordStores() {}

    /** The one of this computer. */
    public static KeyStore ofThisComputer() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) return new Windows(Program.REAL, ownFolder());
        if (os.contains("mac")) return new Mac(Program.REAL);
        return new Linux(Program.REAL);
    }

    /** A folder of the person's own, for the lock between two Burps and, on Windows, for what Windows encrypted. */
    public static Path ownFolder() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        Path home = Path.of(System.getProperty("user.home"));
        Map<String, String> env = System.getenv();
        if (os.contains("win")) return (env.containsKey("LOCALAPPDATA") ? Path.of(env.get("LOCALAPPDATA")) : home.resolve("AppData/Local")).resolve("Flawtrail");
        if (os.contains("mac")) return home.resolve("Library/Application Support/Flawtrail");
        String state = env.getOrDefault("XDG_STATE_HOME", "");
        return (state.startsWith("/") ? Path.of(state) : home.resolve(".local/state")).resolve("flawtrail");
    }

    /** Only until Burp closes. */
    public static final class Memory implements KeyStore {
        private final Map<Address, Keys> all = new ConcurrentHashMap<>();

        @Override
        public Optional<Keys> read(Address address) {
            return Optional.ofNullable(all.get(address));
        }

        @Override
        public void save(Address address, Keys keys) {
            all.put(address, keys);
        }

        @Override
        public void delete(Address address) {
            all.remove(address);
        }

        @Override
        public String place() {
            return "only until Burp closes";
        }
    }

    /**
     * Windows encrypts it with what belongs to the person's account (DPAPI), as it does for the
     * passwords of browsers. What comes out is of no use to another account or on another
     * computer, and lies in a file.
     */
    static final class Windows implements KeyStore {
        private static final String SCRIPT = "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.Security; "
            + "$in = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); "
            + "$out = [Security.Cryptography.ProtectedData]::%s($in, $null, 'CurrentUser'); [Console]::Out.Write([Convert]::ToBase64String($out))";

        private final Program program;
        private final Path folder;

        Windows(Program program, Path folder) {
            this.program = program;
            this.folder = folder;
        }

        private Path fileOf(Address address) {
            return folder.resolve("burp-" + Pkce.sha256(address.origin()).substring(0, 22) + ".key");
        }

        private byte[] dpapi(String what, byte[] data) throws Unusable {
            // Its full path: a program of the same name in another folder isn't the one we mean.
            String root = System.getenv().getOrDefault("SystemRoot", "C:\\Windows");
            List<String> command = List.of(root + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", SCRIPT.formatted(what));
            Program.Done done = start(program, command, Base64.getEncoder().encodeToString(data), "PowerShell");
            if (done.exit() != 0 || done.out().isBlank()) throw new Unusable("Windows didn't " + (what.equals("Protect") ? "encrypt" : "open") + " it. PowerShell may be restricted on this computer.");
            try {
                return Base64.getDecoder().decode(done.out().strip());
            } catch (IllegalArgumentException e) {
                throw new Unusable("PowerShell gave an answer that can't be read.");
            }
        }

        @Override
        public Optional<Keys> read(Address address) throws Unusable {
            byte[] locked;
            try {
                locked = Files.readAllBytes(fileOf(address));
            } catch (NoSuchFileException e) {
                return Optional.empty();
            } catch (IOException e) {
                throw new Unusable("The file in " + folder + " can't be read.");
            }
            return Optional.ofNullable(Keys.read(new String(dpapi("Unprotect", locked), StandardCharsets.UTF_8)));
        }

        @Override
        public void save(Address address, Keys keys) throws Unusable {
            byte[] locked = dpapi("Protect", keys.write().getBytes(StandardCharsets.UTF_8));
            Path file = fileOf(address);
            try {
                Files.createDirectories(folder);
                Path fresh = Files.createTempFile(folder, "burp-", ".new");
                try {
                    Files.write(fresh, locked);
                    Files.move(fresh, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } finally {
                    Files.deleteIfExists(fresh);
                }
            } catch (IOException e) {
                throw new Unusable("The folder " + folder + " can't be written in.");
            }
        }

        @Override
        public void delete(Address address) throws Unusable {
            try {
                Files.deleteIfExists(fileOf(address));
            } catch (IOException e) {
                throw new Unusable("The file in " + folder + " can't be deleted.");
            }
        }

        @Override
        public String place() {
            return "encrypted by Windows for your account";
        }
    }

    /** The login keychain. */
    static final class Mac implements KeyStore {
        private static final String SECURITY = "/usr/bin/security";
        private static final int NOT_THERE = 44;
        private final Program program;

        Mac(Program program) {
            this.program = program;
        }

        @Override
        public Optional<Keys> read(Address address) throws Unusable {
            Program.Done done = start(program, List.of(SECURITY, "find-generic-password", "-a", address.origin(), "-s", NAME, "-w"), "", "security");
            if (done.exit() == NOT_THERE) return Optional.empty();
            if (done.exit() != 0) throw new Unusable("The keychain didn't give it. It may be locked.");
            return Optional.ofNullable(Keys.read(done.out().strip()));
        }

        @Override
        public void save(Address address, Keys keys) throws Unusable {
            // As a line it reads, because other programs can see what is on a command line.
            String hex = HexFormat.of().formatHex(keys.write().getBytes(StandardCharsets.UTF_8));
            start(program, List.of(SECURITY, "-i"), "add-generic-password -U -a \"" + address.origin() + "\" -s \"" + NAME + "\" -X " + hex + "\n", "security");
            // Reading lines, it doesn't say whether one worked.
            if (!read(address).equals(Optional.of(keys))) throw new Unusable("The keychain didn't keep it. It may be locked.");
        }

        @Override
        public void delete(Address address) throws Unusable {
            Program.Done done = start(program, List.of(SECURITY, "delete-generic-password", "-a", address.origin(), "-s", NAME), "", "security");
            if (done.exit() != 0 && done.exit() != NOT_THERE) throw new Unusable("The keychain didn't delete it. Look for “" + NAME + "” in Keychain Access.");
        }

        @Override
        public String place() {
            return "in your keychain";
        }
    }

    /** What the desktop has: GNOME Keyring, KWallet or KeePassXC, all reached with secret-tool. */
    static final class Linux implements KeyStore {
        private final Program program;

        Linux(Program program) {
            this.program = program;
        }

        private Program.Done tool(String what, Address address, String input, String... more) throws Unusable {
            List<String> command = new ArrayList<>(List.of("/usr/bin/secret-tool", what));
            command.addAll(List.of(more));
            command.addAll(List.of("application", "flawtrail-burp", "address", address.origin()));
            Program.Done done = start(program, command, input, "secret-tool (in the package libsecret-tools or libsecret)");
            // 1 without a word is "there is none".
            if (done.exit() != 0 && !(done.exit() == 1 && done.err().isBlank())) throw new Unusable("No password store of your desktop answered.");
            return done;
        }

        @Override
        public Optional<Keys> read(Address address) throws Unusable {
            Program.Done done = tool("lookup", address, "");
            return done.exit() != 0 ? Optional.empty() : Optional.ofNullable(Keys.read(done.out().strip()));
        }

        @Override
        public void save(Address address, Keys keys) throws Unusable {
            if (tool("store", address, keys.write(), "--label=" + NAME).exit() != 0) throw new Unusable("The password store of your desktop didn't keep it.");
        }

        @Override
        public void delete(Address address) throws Unusable {
            tool("clear", address, "");
        }

        @Override
        public String place() {
            return "in the password store of your desktop";
        }
    }

    private static Program.Done start(Program program, List<String> command, String input, String name) throws KeyStore.Unusable {
        try {
            return program.run(command, input);
        } catch (IOException e) {
            throw new KeyStore.Unusable(name + " can't be started here, or didn't answer.");
        }
    }
}
