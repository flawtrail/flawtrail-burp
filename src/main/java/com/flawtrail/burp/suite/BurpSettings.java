package com.flawtrail.burp.suite;

import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.Preferences;
import com.flawtrail.burp.core.Settings;

/** What Burp remembers for us: the address for this person, and the engagement for this project. */
final class BurpSettings {
    private BurpSettings() {}

    static Settings person(Persistence burp) {
        Preferences p = burp.preferences();
        return new Settings() {
            @Override
            public String get(String name) {
                return text(p.getString("flawtrail." + name));
            }

            @Override
            public void set(String name, String value) {
                if (value.isEmpty()) p.deleteString("flawtrail." + name);
                else p.setString("flawtrail." + name, value);
            }
        };
    }

    static Settings project(Persistence burp) {
        PersistedObject p = burp.extensionData();
        return new Settings() {
            @Override
            public String get(String name) {
                return text(p.getString(name));
            }

            @Override
            public void set(String name, String value) {
                if (value.isEmpty()) p.deleteString(name);
                else p.setString(name, value);
            }
        };
    }

    private static String text(String s) {
        return s == null ? "" : s;
    }
}
