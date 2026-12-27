package com.flawtrail.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import com.flawtrail.burp.suite.Wiring;

/** Where Burp starts. */
public final class FlawtrailExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi burp) {
        Wiring.start(burp);
    }
}
