package com.flawtrail.burp.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class JsonTest {
    @Test
    void readsWhatAServerSends() throws Exception {
        Json j = Json.parse(" {\"a\": [1, \"två \\u00e5\\n\\\"\", true, null, {\"b\": -2.5e1}], \"n\": null, \"n2\": 7} ");
        assertEquals(5, j.get("a").list().size());
        assertEquals("två å\n\"", j.get("a").list().get(1).text());
        assertTrue(j.get("a").list().get(2).isTrue());
        assertEquals(-25, j.get("a").list().get(4).get("b").number(0));
        assertEquals(7, j.get("n2").number(0));
        assertFalse(j.has("n"));
    }

    @Test
    void whatIsNotThereIsEmpty() throws Exception {
        Json j = Json.parse("{\"a\":\"x\"}");
        assertEquals("", j.get("no").get("deeper").text());
        assertEquals(3, j.get("a").number(3));
        assertTrue(j.get("a").list().isEmpty());
        assertTrue(j.get("a").texts().isEmpty());
    }

    @Test
    void writesAndReadsTheSame() throws Exception {
        String odd = "\"\\/\b\f\n\r\t\u0001</script> 😀 \u2028";
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("s", odd);
        m.put("list", List.of(1, 2L, true));
        m.put("none", null);
        String text = Json.write(m);
        assertEquals(odd, Json.parse(text).get("s").text());
        assertTrue(text.endsWith("\"list\":[1,2,true],\"none\":null}"), text);
        // Half a character can't be sent as UTF-8.
        assertEquals("\"\\ud83d\"", Json.write("\ud83d"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "{", "{\"a\"}", "[1,]", "01", "1.", "+1", "\"a", "\"\n\"", "nul", "{} x", "<html>", "\"\\x\"", "\"\\u12\"", "NaN"})
    void refusesWhatIsNotJson(String text) {
        assertThrows(Json.BadJson.class, () -> Json.parse(text));
    }

    @Test
    void refusesWhatGoesTooDeep() {
        assertThrows(Json.BadJson.class, () -> Json.parse("[".repeat(100_000)));
    }

    @Test
    void neverSaysWhatWasInIt() {
        Json.BadJson e = assertThrows(Json.BadJson.class, () -> Json.parse("{\"access_token\":\"mca_secret\""));
        assertFalse(e.getMessage().contains("mca"));
    }
}
