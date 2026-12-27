package com.flawtrail.burp.core;

/** A few texts that are remembered. Nothing secret: Burp keeps them in plain files. */
public interface Settings {
    /** "" when there is none. */
    String get(String name);

    /** "" forgets it. */
    void set(String name, String value);
}
