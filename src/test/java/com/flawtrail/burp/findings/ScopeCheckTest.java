package com.flawtrail.burp.findings;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.flawtrail.burp.api.Engagement;
import com.flawtrail.burp.api.Engagement.Target;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ScopeCheckTest {
    private static List<Target> targets(String... all) {
        return Stream.of(all).map(t -> new Target(t.split(" ", 2)[0], t.split(" ", 2)[1], "")).toList();
    }

    private static ScopeCheck scope(List<Target> in, List<Target> out) {
        return new ScopeCheck(new Engagement("e", "PT-1", "Test", true, in, out, List.of(), List.of()));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "url https://portal.nordlys.example | https://portal.nordlys.example/a?b=1 | yes",
        "url https://portal.nordlys.example | http://portal.nordlys.example/ | yes",
        "url https://portal.nordlys.example | https://portal.nordlys.example:8443/ | no",
        "url https://portal.nordlys.example | https://xportal.nordlys.example/ | no",
        "url https://portal.nordlys.example/app/ | https://portal.nordlys.example/app | yes",
        "url https://portal.nordlys.example/app/* | https://portal.nordlys.example/app/x | yes",
        "url https://portal.nordlys.example/app | https://portal.nordlys.example/apple | no",
        "api https://api.nordlys.example/v2 (OpenAPI attached) | https://api.nordlys.example/v2/orders | yes",
        "domain *.nordlys.example | https://a.b.nordlys.example/ | yes",
        "domain *.nordlys.example | https://nordlys.example/ | yes",
        "domain *.nordlys.example | https://nordlys.example.evil.example/ | no",
        "domain *.nordlys.example | https://evilnordlys.example/ | no",
        "domain nordlys.example | https://a.nordlys.example/ | no",
        "domain Nordlys.Example. | https://NORDLYS.example:8080/ | yes",
        "host web01.corp:8080 | http://web01.corp:8080/ | yes",
        "host web01.corp:8080 | http://web01.corp/ | no",
        "ip_range 10.0.4.0/24 | http://10.0.4.255/ | yes",
        "ip_range 10.0.4.0/24 | http://10.0.5.1/ | no",
        "ip_range 10.0.4.10-20 | http://10.0.4.20:8000/ | yes",
        "ip_range 10.0.4.10-20 | http://10.0.4.21/ | no",
        "ip_range 10.0.4.10-10.0.4.20 | http://10.0.4.15/ | yes",
        "ip_range 2001:db8::/32 | http://[2001:db8::7]/ | yes",
        "ip_range 2001:db8::/32 | http://[2001:db9::7]/ | no",
        "ip_range ::/0 | http://10.0.0.1/ | no",
        "host 10.0.4.7 | http://10.0.4.7/ | yes",
        "url https://[2001:db8::7]:8443/ | https://[2001:db8:0::7]:8443/x | yes",
    })
    void readsWhatPeopleWrite(String line, String url, String covered) {
        assertEquals(covered.equals("yes"), scope(targets(line), List.of()).covers(url));
    }

    @Test
    void warnsOfWhatIsOutAndOfWhatIsNotNamed() {
        ScopeCheck s = scope(targets("domain *.nordlys.example"), List.of(new Target("domain", "pay.nordlys.example", "Belongs to Kelpie Pay")));
        assertEquals("pay.nordlys.example is out of scope in PT-1. Belongs to Kelpie Pay", s.warning("https://pay.nordlys.example/x").orElseThrow());
        assertEquals("other.example/x isn't in the scope of PT-1.", s.warning("https://other.example/x?q=1").orElseThrow());
        assertTrue(s.warning("https://portal.nordlys.example/").isEmpty());
        assertEquals("a.old.example is out of scope in PT-1: *.old.example.", scope(targets("domain *.example"), targets("domain *.old.example")).warning("https://a.old.example").orElseThrow());
    }

    @Test
    void theNarrowerLineCounts() {
        ScopeCheck s = scope(targets("domain *.nordlys.example", "url https://portal.nordlys.example/admin/help"), targets("url https://portal.nordlys.example/admin", "domain *.old.nordlys.example"));
        assertTrue(s.covers("https://portal.nordlys.example/"));
        assertFalse(s.covers("https://portal.nordlys.example/admin/users"));
        assertTrue(s.covers("https://portal.nordlys.example/admin/help/1"));
        assertFalse(s.covers("https://x.old.nordlys.example/"));
        // The same line in both: rather a warning too many.
        assertFalse(scope(targets("domain a.example"), targets("domain a.example")).covers("https://a.example/"));
    }

    @Test
    void saysNothingAboutWhatItCannotRead() {
        ScopeCheck s = scope(targets("mobile_app Nordlys for iOS", "other The office in Bergen", "host the server in the basement", "repository https://git.example/x"), List.of());
        // "the" could be the name of a host, and then it is compared.
        assertTrue(s.warning("not an address").isEmpty());
        ScopeCheck none = scope(targets("mobile_app Nordlys for iOS", "repository https://git.example/x"), targets("other Denial of service"));
        assertFalse(none.saysSomething());
        assertTrue(none.warning("https://anything.example/").isEmpty());
        assertFalse(none.covers("https://anything.example/"));
    }
}
