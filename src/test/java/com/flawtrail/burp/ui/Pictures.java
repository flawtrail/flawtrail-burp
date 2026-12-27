package com.flawtrail.burp.ui;

import burp.api.montoya.core.ToolType;
import com.flawtrail.burp.api.Http;
import com.flawtrail.burp.api.Problem;
import com.flawtrail.burp.core.App;
import com.flawtrail.burp.core.Settings;
import com.flawtrail.burp.fake.FakeFlawtrail;
import com.flawtrail.burp.fake.JavaHttp;
import com.flawtrail.burp.fake.Screen;
import com.flawtrail.burp.findings.ScannerIssue;
import com.flawtrail.burp.findings.Severity;
import com.flawtrail.burp.proof.Exchange;
import com.flawtrail.burp.proof.HttpText;
import com.flawtrail.burp.signin.Address;
import com.flawtrail.burp.signin.KeyLock;
import com.flawtrail.burp.signin.KeyStore;
import com.flawtrail.burp.signin.Keys;
import com.flawtrail.burp.signin.PasswordStores;
import com.formdev.flatlaf.FlatDarkLaf;
import com.formdev.flatlaf.FlatLightLaf;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import javax.imageio.ImageIO;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.plaf.FontUIResource;

/**
 * Draws the screens to files, without a window and without Burp, in the light and the dark look
 * that Burp's are made of: gradlew pictures. The data is invented.
 */
public final class Pictures {
    private static final String NAMED = "https://pentest.fjord.example";

    private final Path folder;
    private final String look;
    private final FakeFlawtrail server = new FakeFlawtrail();
    private final Screen screen = new Screen();
    private App app;
    private FlawtrailTab tab;

    private Pictures(Path folder, String look) throws IOException {
        this.folder = folder;
        this.look = look;
    }

    public static void main(String[] args) throws Exception {
        Path folder = Path.of(args[0]);
        Files.createDirectories(folder);
        for (String look : List.of("light", "dark")) {
            Screen.look(() -> {
                UIManager.put("defaultFont", new FontUIResource(new Font("Segoe UI", Font.PLAIN, 18)));
                UIManager.setLookAndFeel(look.equals("light") ? new FlatLightLaf() : new FlatDarkLaf());
                return true;
            });
            new Pictures(folder, look).all();
        }
        // Somebody who set a much larger font in Burp.
        Screen.look(() -> {
            UIManager.put("defaultFont", new FontUIResource(new Font("Segoe UI", Font.PLAIN, 28)));
            UIManager.setLookAndFeel(new FlatLightLaf());
            return true;
        });
        new Pictures(folder, "large").all();
        System.exit(0);
    }

    /** The invented address leads to the server that only pretends. */
    private Http renamed() {
        Http java = new JavaHttp();
        return call -> {
            Http.Answer a = java.send(new Http.Call(call.method(), URI.create(there(call.address().toString())), call.headers(), call.body() == null ? null : there(call.body())));
            return new Http.Answer(a.status(), a.headers(), a.body().replace(server.origin(), NAMED));
        };
    }

    private String there(String s) {
        return s.replace(NAMED, server.origin()).replace(NAMED.replace(":", "%3A").replace("/", "%2F"), server.origin().replace(":", "%3A").replace("/", "%2F"));
    }

    /** Says where the keys are, and keeps them here. */
    private static final class Kept implements KeyStore {
        private final KeyStore memory = new PasswordStores.Memory();

        @Override
        public Optional<Keys> read(Address a) throws Unusable {
            return memory.read(a);
        }

        @Override
        public void save(Address a, Keys k) throws Unusable {
            memory.save(a, k);
        }

        @Override
        public void delete(Address a) throws Unusable {
            memory.delete(a);
        }

        @Override
        public String place() {
            return "encrypted by Windows for your account";
        }
    }

    private static Settings settings() {
        Map<String, String> all = new ConcurrentHashMap<>();
        return new Settings() {
            @Override
            public String get(String name) {
                return all.getOrDefault(name, "");
            }

            @Override
            public void set(String name, String value) {
                all.put(name, value);
            }
        };
    }

    private void all() throws Exception {
        server.scopeIn = "[{\"kind\":\"domain\",\"value\":\"*.nordlys.example\"},{\"kind\":\"api\",\"value\":\"https://api.nordlys.example/v2 (OpenAPI attached)\"},{\"kind\":\"ip_range\",\"value\":\"10.0.4.0/24\"}]";
        server.there("f-1", "Orders of other customers can be read", "");
        server.there("f-2", "Password reset links never expire", "");
        server.there("f-3", "Missing rate limit when signing in", "");
        server.there("f-4", "Refunds can be asked for twice", "");
        server.called = NAMED;
        Consumer<URI> visits = page -> server.browser().accept(URI.create(there(page.toString())));
        app = new App(new App.Parts(renamed(), new Kept(), new KeyLock(Files.createTempDirectory("flawtrail")), settings(), settings(), visits, u -> false, Clock.systemUTC(), Throwable::printStackTrace));
        tab = Screen.look(() -> new FlawtrailTab(app, screen));
        draw("tab-1-connect", tab, 1000, 420);
        server.person = FakeFlawtrail.Person.NEVER_COMES;
        Screen.type(Screen.find(tab, JTextField.class, f -> true), NAMED);
        Screen.press(tab, "Connect");
        Screen.until(() -> Screen.says(tab, "press Allow, and come back here"));
        draw("tab-2-allow", tab, 1000, 420);
        Screen.press(tab, "Stop");
        Screen.until(() -> app.state().phase() == App.Phase.OUT);
        app.connect("http://pentest.fjord.example");
        Screen.until(() -> !app.state().problem().isEmpty());
        draw("tab-3-problem", tab, 1000, 420);
        server.person = FakeFlawtrail.Person.ALLOWS;
        app.connect(NAMED);
        Screen.until(() -> app.state().phase() == App.Phase.IN);
        draw("tab-4-choose", tab, 1000, 620);
        app.work(app.state().choices().getFirst());
        Screen.until(() -> app.state().engagement() != null);

        requests();
        issues();
        Screen.press(Screen.find(tab, JCheckBox.class, b -> true));
        for (int i = 0; i < 840; i++) app.saw("Burp " + ToolType.INTRUDER.toolName(), "GET", "https://portal.nordlys.example/api/orders/" + (4000 + i));
        for (String p : List.of("/login", "/api/orders/7", "/invoices")) app.saw("Burp " + ToolType.REPEATER.toolName(), "POST", "https://portal.nordlys.example" + p + "?token=x");
        app.saw("Burp " + ToolType.PROXY.toolName(), "GET", "https://api.nordlys.example/v2/me");
        app.setLogging(true);
        draw("tab-5-in", tab, 1000, 860);
        draw("tab-6-narrow", tab, 480, 960);
        app.close();
        Screen.look(() -> {
            tab.stop();
            return true;
        });
        server.close();
    }

    private static Exchange exchange(String method, String host, String path, int status, String extra, String body, String answer) {
        String request = method + " " + path + " HTTP/2\nHost: " + host + "\nCookie: session=8f1c2; theme=dark\nUser-Agent: Mozilla/5.0\nAccept: */*\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl" + extra;
        return new Exchange(method, "https://" + host + path, status, new HttpText(request, body, 0), new HttpText("HTTP/2 " + status + " OK\nContent-Type: application/json\nDate: Sun, 27 Dec 2026 09:00:00 GMT\nCache-Control: public, max-age=600\nX-Request-Id: 4f1", answer, 0), List.of(), List.of());
    }

    private JComponent open(List<Exchange> all) {
        new Dialogs(app, screen).requests(() -> all);
        Screen.until(() -> screen.open() != null);
        return screen.open();
    }

    private void requests() {
        Exchange order = exchange("GET", "portal.nordlys.example", "/api/orders/7?expand=customer", 200, "", "", "{\n  \"id\": 7,\n  \"customer\": \"Mossgate AS\",\n  \"total\": 48210\n}\n" + "x".repeat(40_000));
        JComponent d = open(List.of(order));
        Screen.type(Screen.find(d, JTextField.class, f -> f.getText().isEmpty()), "Invoices of other customers can be read");
        Screen.type(Screen.find(d, JTextField.class, f -> f.getColumns() == 28), "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N");
        draw("send-1-finding", d, 780, 800);
        Screen.press(d, "Put back");
        draw("send-2-put-back", d, 780, 800);
        Screen.type(Screen.find(d, JTextField.class, f -> f.getText().startsWith("Invoices")), "");
        Screen.press(d, "Send");
        draw("send-3-no-title", d, 780, 800);
        Screen.type(Screen.find(d, JTextField.class, f -> f.getText().isEmpty()), "Invoices of other customers can be read");
        Screen.press(d, "Send");
        Screen.until(() -> Screen.says(screen.open(), "Saved as your draft"));
        draw("send-4-sent", d, 780, 300);
        screen.closeAll();

        d = open(List.of(order, exchange("POST", "pay.nordlys.example", "/v3/refunds", 201, "\nContent-Type: application/json", "{\"order\":7,\"password\":\"Winter2026\"}", "{\"ok\":true}"), exchange("GET", "portal.nordlys.example", "/api/orders/8", 200, "", "", "{}")));
        Screen.press(d, "Proof for a finding that is there");
        Screen.type(Screen.find(d, JTextField.class, f -> String.valueOf(f.getAccessibleContext().getAccessibleName()).startsWith("Find it by")), "or");
        draw("send-5-proof", d, 780, 800);
        screen.closeAll();

        server.breaks = 503;
        List<Exchange> one = List.of(order);
        d = open(one);
        Screen.type(Screen.find(d, JTextField.class, f -> f.getText().isEmpty()), "Invoices can be changed");
        Screen.press(d, "Send");
        Screen.until(() -> Screen.says(screen.open(), "Not sent yet"));
        draw("send-6-waits", d, 780, 300);
        screen.closeAll();
        server.breaks = 0;
    }

    private static ScannerIssue.Raw issue(int type, String name, Severity s, String host, String path) {
        return new ScannerIssue.Raw(type, name, s, false, "Firm", "https://" + host + path, "<p>User input ends up in a query to the database without being checked.</p>", "<p>The parameter <b>id</b> looks vulnerable. A single quote gave an error, and two of them didn't.</p>", "<p>Use parameterised queries.</p>", "", List.of(exchange("GET", host, path, 500, "", "", "{\"error\":\"syntax error at or near\"}")));
    }

    private void issues() throws Problem {
        List<ScannerIssue.Raw> first = List.of(issue(1049088, "SQL injection", Severity.HIGH, "portal.nordlys.example", "/a"));
        new Dialogs(app, screen).issues(() -> first);
        Screen.until(() -> screen.open() != null);
        draw("issue-1-one", screen.open(), 780, 800);
        Screen.press(screen.open(), "Send");
        Screen.until(() -> Screen.says(screen.open(), "Saved as your draft"));
        screen.closeAll();
        List<ScannerIssue.Raw> many = List.of(
            first.getFirst(),
            issue(1049088, "SQL injection", Severity.HIGH, "api.nordlys.example", "/v2/orders?id=1"),
            issue(2097920, "Cross-site scripting (reflected)", Severity.HIGH, "portal.nordlys.example", "/search"),
            issue(2097920, "Cross-site scripting (reflected)", Severity.HIGH, "portal.nordlys.example", "/help"),
            issue(5245344, "Frameable response (potential clickjacking)", Severity.INFO, "pay.nordlys.example", "/"),
            issue(16777728, "Unencrypted communications", Severity.LOW, "old.nordlys.example", "/"),
            new ScannerIssue.Raw(1, "Wrong", Severity.HIGH, true, "firm", "https://portal.nordlys.example/", "", "", "", "", List.of()));
        new Dialogs(app, screen).issues(() -> many);
        Screen.until(() -> screen.open() != null);
        draw("issue-2-many", screen.open(), 960, 720);
        screen.closeAll();
    }

    private void draw(String name, JComponent what, int width, int height) {
        // What was asked to happen on the thread of the window has happened then.
        Screen.look(() -> true);
        Screen.look(() -> {
            SwingUtilities.updateComponentTreeUI(what);
            // The font is half as large again as usual, so that the pictures are sharp.
            what.setSize(new Dimension(width * 3 / 2, height * 3 / 2));
            for (int i = 0; i < 3; i++) layOut(what);
            BufferedImage image = new BufferedImage(width * 3 / 2, height * 3 / 2, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = image.createGraphics();
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setColor(UIManager.getColor("Panel.background"));
            g.fillRect(0, 0, image.getWidth(), image.getHeight());
            what.print(g);
            g.dispose();
            return ImageIO.write(image, "png", folder.resolve(name + "-" + look + ".png").toFile());
        });
    }

    /** Without a window nothing lays itself out. */
    private static void layOut(Component c) {
        if (c instanceof Container k) {
            k.doLayout();
            for (Component child : k.getComponents()) layOut(child);
        }
    }
}
