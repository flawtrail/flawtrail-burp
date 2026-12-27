package com.flawtrail.burp.suite;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import com.flawtrail.burp.core.App;
import com.flawtrail.burp.signin.KeyLock;
import com.flawtrail.burp.signin.KeyStore;
import com.flawtrail.burp.signin.PasswordStores;
import com.flawtrail.burp.ui.Dialogs;
import com.flawtrail.burp.ui.FlawtrailTab;
import com.flawtrail.burp.ui.Host;
import com.flawtrail.burp.ui.Windows;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.function.Consumer;
import javax.swing.SwingUtilities;

/** Puts the parts together, and takes them apart when Burp unloads the extension. */
public final class Wiring {
    /** What isn't Burp's: the computer and its screen. `closeAll` closes our dialogs. */
    record Outside(KeyStore store, KeyLock lock, Consumer<URI> browser, Host host, Runnable closeAll) {}

    /** On the thread of the window only. */
    private FlawtrailTab tab;
    private boolean gone;

    public static void start(MontoyaApi burp) {
        Windows windows = new Windows(() -> burp.userInterface().swingUtils().suiteFrame(), burp.userInterface()::applyThemeToComponent, burp.userInterface()::currentEditorFont);
        new Wiring(burp, new Outside(PasswordStores.ofThisComputer(), new KeyLock(PasswordStores.ownFolder()), new Browser(), windows, windows::closeAll));
    }

    Wiring(MontoyaApi burp, Outside outside) {
        burp.extension().setName("Flawtrail");
        Consumer<Throwable> tell = e -> burp.logging().logToError(trace(e));
        App app = new App(new App.Parts(
            new BurpHttp(burp.http(), version()),
            outside.store,
            outside.lock,
            BurpSettings.person(burp.persistence()),
            BurpSettings.project(burp.persistence()),
            outside.browser,
            url -> burp.scope().isInScope(url),
            Clock.systemUTC(),
            tell));
        Dialogs dialogs = new Dialogs(app, outside.host);
        app.listen(new Traffic(burp.http(), app, tell)::follow);
        Registration menu = burp.userInterface().registerContextMenuItemsProvider(new Menu(dialogs));
        burp.extension().registerUnloadingHandler(() -> {
            menu.deregister();
            // The last lines of the activity log still need Burp.
            app.close();
            SwingUtilities.invokeLater(() -> {
                gone = true;
                outside.closeAll.run();
                if (tab != null) tab.stop();
            });
        });
        SwingUtilities.invokeLater(() -> {
            if (gone) return;
            tab = new FlawtrailTab(app, outside.host);
            outside.host.theme(tab);
            burp.userInterface().registerSuiteTab("Flawtrail", tab);
            app.start();
        });
    }

    private static String version() {
        try (InputStream in = Wiring.class.getResourceAsStream("/flawtrail-version.txt")) {
            return in == null ? "dev" : new String(in.readAllBytes(), StandardCharsets.UTF_8).strip();
        } catch (IOException e) {
            return "dev";
        }
    }

    private static String trace(Throwable e) {
        StringWriter text = new StringWriter();
        e.printStackTrace(new PrintWriter(text));
        return text.toString();
    }
}
