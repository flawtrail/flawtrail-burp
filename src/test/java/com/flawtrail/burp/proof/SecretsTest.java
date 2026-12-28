package com.flawtrail.burp.proof;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.flawtrail.burp.proof.Secrets.Found;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The cases of Flawtrail's own test (packages/core/test/activity-log.test.ts there). */
class SecretsTest {
    private static Arguments of(String raw, String text, String... found) {
        return Arguments.of(raw, text, List.of(found));
    }

    static Stream<Arguments> secrets() {
        return Stream.of(
            of("curl -H 'Authorization: Bearer abc.def' https://shop.example", "curl -H 'Authorization: Bearer …' https://shop.example", "an Authorization header"),
            of("curl -u admin:Hunter2 https://shop.example", "curl -u admin:… https://shop.example", "a password"),
            of("curl https://admin:Hunter2@shop.example/x", "curl https://admin:…@shop.example/x", "a password"),
            of("curl -b 'sid=9f8e7d; theme=dark' https://shop.example", "curl -b 'sid=…' https://shop.example", "a cookie"),
            of("nxc smb 10.0.4.0/24 -u svc -p 'Winter2026!' --shares", "nxc smb 10.0.4.0/24 -u svc -p '…' --shares", "a password"),
            of("nxc smb 10.0.4.5 -u svc -H 31d6cfe0d16ae931b73c59d7e0c089c0", "nxc smb 10.0.4.5 -u svc -H …", "a password hash"),
            of("mysql -h db.example -u root -pS3cret shop", "mysql -h db.example -u root -p… shop", "a password"),
            of("secretsdump.py corp/svc:Winter2026@10.0.4.5", "secretsdump.py corp/svc:…@10.0.4.5", "a password"),
            of("psexec.py -hashes aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 corp/svc@10.0.4.5", "psexec.py -hashes … corp/svc@10.0.4.5", "a password hash"),
            of("sqlmap -u https://shop.example/?id=1 --password=abc123 --api-key k-123", "sqlmap -u https://shop.example/?id=1 --password=… --api-key …", "a password", "a key"),
            of("xfreerdp /u:svc /p:Winter2026 /v:10.0.4.5", "xfreerdp /u:svc /p:… /v:10.0.4.5", "a password"),
            of("{\"username\":\"svc\",\"password\":\"Winter2026\",\"token\":\"t-12345\"}", "{\"username\":\"svc\",\"password\":\"…\",\"token\":\"…\"}", "a password", "a token"),
            of("curl -d \"{\\\"user\\\":\\\"svc\\\",\\\"password\\\": \\\"Winter2026\\\"}\" https://shop.example", "curl -d \"{\\\"user\\\":\\\"svc\\\",\\\"password\\\": \\\"…\\\"}\" https://shop.example", "a password"),
            of("export DB_PASSWORD=Winter2026", "export DB_PASSWORD=…", "a password"),
            of("PGPASSWORD=Winter2026 psql -h db.example shop", "PGPASSWORD=… psql -h db.example shop", "a password"),
            of("SSHPASS=Winter2026 sshpass -e ssh svc@10.0.4.5", "SSHPASS=… sshpass -e ssh svc@10.0.4.5", "a password"),
            of("nxc smb 10.0.4.5 --password \"a cold winter\" --shares", "nxc smb 10.0.4.5 --password \"…\" --shares", "a password"),
            of("GET /reset?token=8d7f6a&next=/ HTTP/1.1", "GET /reset?token=…&next=/ HTTP/1.1", "a token"),
            of("id eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl ok", "id … ok", "a token"),
            of("aws AKIAIOSFODNN7EXAMPLE", "aws …", "a key"),
            of("Set-Cookie: sid=9f8e7d; Path=/; HttpOnly", "Set-Cookie: sid=…; Path=/; HttpOnly", "a cookie"),
            of("Cookie: sid=9f8e7d; theme=dark", "Cookie: sid=…", "a cookie"));
    }

    @ParameterizedTest
    @MethodSource("secrets")
    void areFound(String raw, String text, List<String> found) {
        assertEquals(new Found(text, found), Secrets.takeOut(raw));
        // Once taken out, there is nothing left to say.
        assertEquals(new Found(text, List.of()), Secrets.takeOut(text));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "nmap -p 80,443 -sV 10.0.4.0/24",
        "nmap -p- 10.0.4.5",
        "nxc smb 10.0.4.5 -p 445",
        "ffuf -w passwords.txt -u https://shop.example/FUZZ",
        "hydra -L users.txt -P passwords.txt ssh://10.0.4.5",
        "curl -H \"Authorization: Bearer $TOKEN\" https://shop.example",
        "curl -H \"Authorization: Bearer [removed]\" https://shop.example",
        "curl -u admin:$PASSWORD https://shop.example",
        "The password policy asks for 8 characters. Password: required",
        "Password:\nWelcome to the server",
        "ssh svc@10.0.4.5",
        "git clone https://git.example/token.git",
        "",
    })
    void areNotSeenWhereThereAreNone(String raw) {
        assertEquals(new Found(raw, List.of()), Secrets.takeOut(raw));
    }

    @Test
    void areFoundInALongTextWithoutWaiting() {
        for (String piece : List.of("a", " ", "password", "authorization: ", "a:", "-p ", "eyJ", "x/y:", "://a:", "\"token\"")) {
            String text = piece.repeat(64 * 1024 / piece.length());
            long before = System.nanoTime();
            Secrets.takeOut(text);
            long ms = (System.nanoTime() - before) / 1_000_000;
            assertTrue(ms < 3000, piece + " took " + ms + " ms");
        }
    }
}
