package com.flawtrail.burp.findings;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.flawtrail.burp.api.Engagement;
import com.flawtrail.burp.api.Proof;
import com.flawtrail.burp.proof.Exchange;
import com.flawtrail.burp.proof.HttpText;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class FindingsTest {
    /** The numbers come from Flawtrail's own code. */
    @Test
    void anIssueHasTheMarkThatAnImportGivesIt() {
        assertEquals("f67e4fb80c19ecce", Fingerprint.ofIssue(1049088, "SQL injection", "https://portal.nordlys.example"));
        assertEquals("eb7a6a25b9ca69bb", Fingerprint.ofIssue(2097920, "Cross-site scripting (reflected)", "http://shop.example:8080"));
        assertEquals("6a02bd6926aabdf7", Fingerprint.of("Ünïcode ", " X"));
        // All that extensions report has one number in Burp.
        assertNotEquals(Fingerprint.ofIssue(0x08000000, "One", "https://a.example"), Fingerprint.ofIssue(0x08000000, "Other", "https://a.example"));
    }

    @ParameterizedTest
    @CsvSource({
        "https://Portal.Nordlys.Example:443/a?b, https://portal.nordlys.example",
        "http://a.example:80, http://a.example",
        "http://a.example:443/x, http://a.example:443",
        "https://[::1]:8443/, https://[::1]:8443",
        "https://a.example/{bad}|path, https://a.example",
        "nothing, ''",
    })
    void hostsAreWrittenOneWay(String url, String host) {
        assertEquals(host, Fingerprint.hostOf(url));
    }

    /** All 2,592 base vectors, against the scores of the library that Flawtrail uses. */
    @Test
    void scoresEveryVectorAsFlawtrailDoes() throws Exception {
        List<String> all = List.of("CVSS:3.1");
        for (String m : List.of("AV:NALP", "AC:LH", "PR:NLH", "UI:NR", "S:UC", "C:HLN", "I:HLN", "A:HLN")) {
            List<String> next = new ArrayList<>();
            String name = m.substring(0, m.indexOf(':') + 1);
            for (String v : all) for (char c : m.substring(name.length()).toCharArray()) next.add(v + "/" + name + c);
            all = next;
        }
        String lines = String.join("\n", all.stream().map(v -> v + " " + String.format(Locale.ROOT, "%.1f", Cvss31.of(v).orElseThrow().score())).toList());
        assertEquals(2592, all.size());
        assertEquals("9cbb2dccaae2b6ff46456283cfb6edf4d48ce08a5c64bee3ce15099c9e18edaa", HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(lines.getBytes(StandardCharsets.UTF_8))));
        assertEquals("9.8 Critical", Cvss31.of(" cvss:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h ").orElseThrow().toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "CVSS:3.1/AV:N", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "nonsense"})
    void takesOnlyAWholeVector(String text) {
        assertTrue(Cvss31.of(text).isEmpty());
    }

    @Test
    void burpsHtmlBecomesPlainText() {
        assertEquals("The parameter id is vulnerable.\n\nTwo requests:\n\n- one <script>\n- two\n\nThen & more…", HtmlText.of("<p>The parameter\n <b>id</b> is vulnerable.</p><p>Two requests:</p><ul><li>one &lt;script&gt;</li><li>two</li></ul><p>Then &amp; more&#8230;</p>"));
        assertEquals("a\nb", HtmlText.of("a<br>b"));
        assertEquals("1 < 2 &unknown; x", HtmlText.of("1 < 2 &unknown; x<!-- no\n-->"));
        assertEquals("", HtmlText.of(null));
        // What comes out isn't read as HTML again.
        assertEquals("<img src=x>", HtmlText.of("&lt;img src=x&gt;"));
    }

    private static Exchange exchange(String path) {
        return new Exchange("GET", "https://portal.nordlys.example" + path, 200, new HttpText("GET " + path + " HTTP/1.1\nCookie: a=b", "", 0), HttpText.NONE, List.of(), List.of());
    }

    private static ScannerIssue.Raw raw(int type, String name, Severity s, String path, String detail) {
        return new ScannerIssue.Raw(type, name, s, false, "firm", "https://portal.nordlys.example" + path, "<p>Background.</p>", detail, "Fix it.", null, List.of(exchange(path)));
    }

    @Test
    void theSameIssueOnOneHostIsOneFinding() {
        List<ScannerIssue> all = ScannerIssue.group(List.of(
            raw(1, "SQL injection", Severity.MEDIUM, "/a?id=1", "In id."),
            raw(1, "SQL injection", Severity.HIGH, "/b", "In name."),
            raw(2, "Other", Severity.LOW, "/a", "Detail."),
            new ScannerIssue.Raw(3, "Wrong", Severity.HIGH, true, "firm", "https://portal.nordlys.example/", "", "", "", "", List.of())));
        assertEquals(2, all.size());
        ScannerIssue sql = all.getFirst();
        assertEquals(Severity.HIGH, sql.severity());
        assertEquals(List.of("https://portal.nordlys.example/a", "https://portal.nordlys.example/b"), sql.targets());
        assertEquals("Background.", sql.description());
        assertEquals("Fix it.", sql.fix());
        assertEquals("Background.\n\nDetail.", all.get(1).description());

        List<Proof> proof = IssueProof.of(sql, Optional.empty(), List.of()).proof();
        assertEquals(List.of("GET /a, answered 200", "GET /b, answered 200"), proof.stream().map(Proof::caption).toList());
        assertEquals("In name.", proof.get(1).note());
        assertFalse(proof.getFirst().request().contains("Cookie"));
    }

    @Test
    void aSecondTimeOnlyWhatIsNewGoes() {
        ScannerIssue sql = ScannerIssue.group(List.of(raw(1, "SQL injection", Severity.HIGH, "/a", ""), raw(1, "SQL injection", Severity.HIGH, "/b", ""))).getFirst();
        Optional<Engagement.Known> known = Optional.of(new Engagement.Known("f-7", "F-07", "SQL injection", "high", "draft", sql.fingerprint()));
        IssueProof all = IssueProof.of(sql, known, sql.targets());
        assertFalse(all.hasNews());
        assertEquals("There already: F-07", all.status());
        IssueProof one = IssueProof.of(sql, known, List.of("https://portal.nordlys.example/a"));
        assertEquals("Adds 1 address to F-07", one.status());
        assertEquals(List.of("https://portal.nordlys.example/b"), one.finding("").targets());
        assertEquals(1, one.proof().size());
        assertEquals("New", IssueProof.of(sql, Optional.empty(), List.of()).status());
        assertTrue(one.preview().contains("Affected\n\nhttps://portal.nordlys.example/b"));
    }
}
