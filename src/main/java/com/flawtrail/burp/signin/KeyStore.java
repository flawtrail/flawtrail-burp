package com.flawtrail.burp.signin;

import java.util.Optional;

/** Where the keys of a connection stay between two starts of Burp: the password store of the computer. */
public interface KeyStore {
    /** Empty: there are none for that address. */
    Optional<Keys> read(Address address) throws Unusable;

    void save(Address address, Keys keys) throws Unusable;

    void delete(Address address) throws Unusable;

    /** Where that is, in the words of the person: "Windows, for your account only". */
    String place();

    /** The store can't be used. The message says why, and nothing of what was in it. */
    final class Unusable extends Exception {
        public Unusable(String message) {
            super(message);
        }
    }
}
