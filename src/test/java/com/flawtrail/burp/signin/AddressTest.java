package com.flawtrail.burp.signin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.flawtrail.burp.api.Problem;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class AddressTest {
    @ParameterizedTest
    @CsvSource({
        "https://Pentest.Nordlys.Example/engagements/1?x=1#y, https://pentest.nordlys.example",
        "pentest.nordlys.example, https://pentest.nordlys.example",
        "pentest.nordlys.example:8443/, https://pentest.nordlys.example:8443",
        "https://pentest.nordlys.example:443, https://pentest.nordlys.example",
        "localhost:3000, http://localhost:3000",
        "http://127.0.0.1:3000/login, http://127.0.0.1:3000",
        "http://[::1]:3000, http://[::1]:3000",
        "'  https://a.example/{x}  ', https://a.example",
    })
    void readsWhatPeopleTypeOrPaste(String typed, String origin) throws Exception {
        assertEquals(origin, Address.read(typed).origin());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "http://pentest.nordlys.example", "http://localhost.nordlys.example", "http://127.0.0.1.nordlys.example", "https://me:secret@a.example", "ftp://a.example", "file:///etc/passwd", "https://", "javascript:alert(1)", "https://a b.example"})
    void refusesWhatIsNoneOrNotSafe(String typed) {
        assertThrows(Problem.class, () -> Address.read(typed));
    }

    @Test
    void knowsWhatIsAtIt() throws Exception {
        Address a = Address.read("https://a.example");
        assertTrue(a.covers("https://a.example/api"));
        assertFalse(a.covers("https://a.example.evil.example/api"));
        assertFalse(a.covers("https://a.example:8443/api"));
        assertEquals("https://a.example/api/v1", a.resource());
    }
}
