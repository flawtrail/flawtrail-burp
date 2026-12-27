package com.flawtrail.burp.suite;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.flawtrail.burp.fake.FakeBurp;
import com.flawtrail.burp.fake.FakeFlawtrail;
import com.flawtrail.burp.fake.Screen;
import com.flawtrail.burp.proof.Exchange;
import com.flawtrail.burp.signin.KeyLock;
import com.flawtrail.burp.signin.PasswordStores;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JTextField;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

/** Everything together: a person who clicks, a Burp and a Flawtrail that aren't real, and no window. */
@Timeout(60)
class ExtensionTest {
    @TempDir
    Path folder;

    private final FakeBurp burp = new FakeBurp();
    private final Screen screen = new Screen();
    private FakeFlawtrail server;

    @BeforeEach
    void start() throws Exception {
        server = new FakeFlawtrail();
        new Wiring(burp.api(), new Wiring.Outside(new PasswordStores.Memory(), new KeyLock(folder), server.browser(), screen, screen::closeAll));
        Screen.until(() -> burp.tab != null);
    }

    @AfterEach
    void stop() {
        if (burp.unload != null) burp.unload.extensionUnloaded();
        server.close();
        assertEquals(List.of(), burp.errors);
    }

    private void connect() {
        Screen.type(Screen.find(burp.tab, JTextField.class, f -> true), server.origin());
        Screen.press(burp.tab, "Connect");
        Screen.until(() -> Screen.says(burp.tab, "as Kari Nordmann."));
        Screen.press(burp.tab, "Work in this one", list -> list.setSelectedIndex(0));
        Screen.until(() -> Screen.says(burp.tab, "You work in PT-2026-014 Nordlys portal."));
    }

    private static final HttpRequestResponse ORDER = FakeBurp.both("https://portal.nordlys.example/api/orders/7?x=1", "{\"owner\":\"other\"}", "Cookie: session=8f1c2", "Authorization: Bearer abc", "Accept: */*");

    @Test
    void sendsARequestAsANewFinding() {
        connect();
        Screen.press(burp.rightClick(ORDER).getFirst());
        Screen.until(() -> screen.open() != null);
        assertTrue(Screen.says(screen.open(), "It becomes your own draft in PT-2026-014 Nordlys portal."));
        assertTrue(Screen.says(screen.open(), "Left out the value of Authorization, Cookie and Accept."));
        assertTrue(Screen.says(screen.open(), "GET https://portal.nordlys.example/api/orders/7"));
        assertFalse(Screen.says(screen.open(), "8f1c2"));

        // Without a title it isn't sent.
        Screen.press(screen.open(), "Send");
        assertTrue(Screen.says(screen.open(), "Give it a title first."));
        Screen.type(Screen.find(screen.open(), JTextField.class, f -> f.getText().isEmpty()), "Orders of others can be read");
        Screen.press(screen.open(), "Send");
        Screen.until(() -> Screen.says(screen.open(), "Saved as your draft F-0"));

        FakeFlawtrail.Finding f = server.findings.values().iterator().next();
        assertEquals("Orders of others can be read", f.title());
        assertEquals(List.of("GET https://portal.nordlys.example/api/orders/7"), f.targets());
        assertEquals("GET /api/orders/7?x=1 HTTP/1.1\nHost: portal.nordlys.example\nAuthorization: Bearer …", f.proof().getFirst().get("request"));
        assertEquals("HTTP/1.1 200 OK\nContent-Type: application/json\nSet-Cookie: session=…; HttpOnly\n\n{\"owner\":\"other\"}", f.proof().getFirst().get("response"));
        assertTrue(Screen.says(burp.tab, "Saved as your draft"));
    }

    @Test
    void whatIsHiddenCanBePutBack() {
        connect();
        Screen.press(burp.rightClick(ORDER).getFirst());
        Screen.until(() -> screen.open() != null);
        Screen.press(screen.open(), "Put back");
        assertTrue(Screen.says(screen.open(), "Cookie: session=8f1c2"));
        assertTrue(Screen.says(screen.open(), "This looks like it has an Authorization header and a cookie in it."));
        Screen.press(screen.open(), "Take that out");
        assertTrue(Screen.says(screen.open(), "Cookie: session=…"));
        Screen.press(screen.open(), "Undo what I changed");
        assertTrue(Screen.says(screen.open(), "Cookie: session=8f1c2"));
    }

    @Test
    void warnsAndSaysWhereItGoesWithoutMyName() {
        server.inMyName = false;
        connect();
        Screen.press(burp.rightClick(FakeBurp.both("https://pay.nordlys.example/x", "{}")).getFirst());
        Screen.until(() -> screen.open() != null);
        assertTrue(Screen.says(screen.open(), "It waits in triage in PT-2026-014 Nordlys portal until a person accepts it."));
        assertTrue(Screen.says(screen.open(), "pay.nordlys.example is out of scope in PT-2026-014"));
        assertNotNull(Screen.find(screen.open(), JButton.class, b -> b.getText().equals("Send anyway")));
    }

    @Test
    void addsSeveralRequestsAsProof() {
        server.there("f-7", "Broken access control", "");
        connect();
        Screen.press(burp.rightClick(ORDER, FakeBurp.both("https://portal.nordlys.example/api/orders/8", "{}")).getFirst());
        Screen.until(() -> screen.open() != null);
        Screen.press(screen.open(), "Proof for a finding that is there");
        Screen.press(screen.open(), "Send");
        assertTrue(Screen.says(screen.open(), "Choose the finding it is proof for."));
        Screen.type(Screen.find(screen.open(), JTextField.class, f -> f.isShowing() || f.getAccessibleContext().getAccessibleName() != null && f.getAccessibleContext().getAccessibleName().startsWith("Find it by")), "access");
        Screen.press(screen.open(), "Send");
        Screen.until(() -> Screen.says(screen.open(), "Proof added: 2."));
        assertEquals(2, server.findings.get("f-7").proof().size());
    }

    private static AuditIssue sql(String path) {
        String url = "https://portal.nordlys.example" + path;
        return FakeBurp.issue(1049088, "SQL injection", AuditIssueSeverity.HIGH, url, "The <b>id</b> parameter.", FakeBurp.both(url, "{}"));
    }

    @Test
    void aScannerIssueIsThereTheSecondTime() {
        connect();
        Screen.press(burp.rightClickOnIssues(sql("/a?id=1")).getFirst());
        Screen.until(() -> screen.open() != null);
        assertTrue(Screen.says(screen.open(), "The id parameter."));
        Screen.press(screen.open(), "Send");
        Screen.until(() -> Screen.says(screen.open(), "Saved as your draft"));
        assertEquals("f67e4fb80c19ecce", server.findings.values().iterator().next().fingerprint());
        screen.closeAll();

        Screen.press(burp.rightClickOnIssues(sql("/a?id=2")).getFirst());
        Screen.until(() -> screen.open() != null);
        assertTrue(Screen.says(screen.open(), "There already: F-0"));
        assertFalse(Screen.find(screen.open(), JButton.class, b -> b.getText().startsWith("Send")).isEnabled());
        screen.closeAll();

        // One new place, one new issue, and one that somebody said is wrong.
        Screen.press(burp.rightClickOnIssues(sql("/a"), sql("/b"), FakeBurp.issue(2097920, "Cross-site scripting (reflected)", AuditIssueSeverity.MEDIUM, "https://portal.nordlys.example/c", "", FakeBurp.both("https://portal.nordlys.example/c", "{}")), FakeBurp.issue(5, "Wrong", AuditIssueSeverity.FALSE_POSITIVE, "https://portal.nordlys.example/", "")).getFirst());
        Screen.until(() -> screen.open() != null);
        assertTrue(Screen.says(screen.open(), "Adds 1 address to F-0"));
        assertTrue(Screen.says(screen.open(), "Left out: 1 issue that is marked as a false positive in Burp."));
        Screen.press(screen.open(), "Send 2 issues");
        Screen.until(() -> Screen.says(screen.open(), "Added to F-0") && Screen.says(screen.open(), "Sent as F-0"));
        assertEquals(2, server.findings.size());
        assertEquals(List.of(1, 2), server.findings.values().stream().map(f -> f.proof().size()).sorted().toList());
    }

    @Test
    void theLogListensOnlyWhileItIsOn() {
        connect();
        assertNull(burp.handler);
        Screen.press(Screen.find(burp.tab, JCheckBox.class, b -> true));
        assertNotNull(burp.handler);
        burp.sends(ToolType.REPEATER, "https://portal.nordlys.example/api/orders/7?token=secret");
        burp.sends(ToolType.EXTENSIONS, server.origin() + "/api/v1/me");
        // The table shows it within a few seconds. Here somebody turns it to look at once.
        Screen.press(burp.tab, "Send now");
        Screen.until(() -> server.log.size() == 1);
        assertEquals("Burp Repeater", server.log.getFirst().get("tool").text());
        assertEquals("1 request:\nGET /api/orders/7", server.log.getFirst().get("description").text());
        Screen.press(Screen.find(burp.tab, JCheckBox.class, b -> true));
        assertNull(burp.handler);
    }

    @Test
    void saysWhatIsMissing() {
        Screen.press(burp.rightClick(ORDER).getFirst());
        assertEquals("Connect Burp to Flawtrail first, in the tab Flawtrail.", screen.told());
    }

    @Test
    void unloadingLeavesNothingBehind() {
        connect();
        Screen.press(Screen.find(burp.tab, JCheckBox.class, b -> true));
        burp.sends(ToolType.PROXY, "https://portal.nordlys.example/");
        Screen.press(burp.rightClick(ORDER).getFirst());
        Screen.until(() -> screen.open() != null);
        burp.unload.extensionUnloaded();
        burp.unload = null;
        Screen.until(() -> screen.open() == null);
        assertNull(burp.handler);
        assertNull(burp.menu);
        assertEquals(1, server.log.size());
        Screen.until(() -> Thread.getAllStackTraces().keySet().stream().noneMatch(t -> t.getName().startsWith("Flawtrail") && t.isAlive()));
    }

    @Test
    void readsWhatIsStrange() {
        // No answer, no address, and what isn't HTTP at all.
        Exchange none = Reading.exchange(FakeBurp.both(FakeBurp.request("https://portal.nordlys.example/slow"), null, List.of()), null, null).orElseThrow();
        assertEquals("GET /slow", none.caption());
        assertTrue(none.response().isEmpty());
        Exchange lost = Reading.exchange(FakeBurp.both(FakeBurp.request(null, "nonsense".getBytes(StandardCharsets.UTF_8)), null, List.of()), null, null).orElseThrow();
        assertEquals("", lost.url());
        assertTrue(Reading.exchange(FakeBurp.both(null, null, List.of()), null, null).isEmpty());
    }

    @Test
    void keepsWhatIsMarkedInALongAnswer() {
        String head = "HTTP/1.1 200 OK\r\n\r\n";
        String body = "å".repeat(30_000) + "THE PROOF" + "b".repeat(60_000);
        int at = head.length() + 60_000;
        HttpRequestResponse both = FakeBurp.both(FakeBurp.request("https://portal.nordlys.example/"), FakeBurp.response((head + body).getBytes(StandardCharsets.UTF_8)), List.of(FakeBurp.range(at, at + 9)));
        String text = Reading.exchange(both, null, null).orElseThrow().response(true, false).text();
        assertTrue(text.contains("THE PROOF"));
        assertTrue(text.length() < 17_000);
    }

    @Test
    void theSettingsHoldNoKey() {
        connect();
        assertEquals(Map.of("flawtrail.address", server.origin()), burp.preferences);
        assertEquals(Map.of("engagement", server.origin() + " e-1"), burp.project);
    }
}
