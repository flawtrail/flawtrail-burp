package com.flawtrail.burp.suite;

import java.awt.Desktop;
import java.io.IOException;
import java.net.URI;
import java.util.function.Consumer;

/** Opens a page in the browser of the computer. When that fails, the tab has a link to copy. */
final class Browser implements Consumer<URI> {
    @Override
    public void accept(URI page) {
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(page);
                return;
            }
        } catch (IOException | RuntimeException e) {
            // Some Linux desktops say yes and then can't.
        }
        try {
            new ProcessBuilder("xdg-open", page.toString()).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        } catch (IOException e) {
            // Not there. They copy the address.
        }
    }
}
