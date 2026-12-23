package com.phishnet.plugin;

import com.phishnet.plugin.api.ScoringPlugin;

/**
 * The parent of every plugin's class loader. It makes the JDK and the plugin API package
 * ({@code com.phishnet.plugin.api}) visible, and nothing else: not PhishNet's own classes,
 * not the libraries it ships with, and not other plugins. So a plugin can only depend on
 * the documented API, can bundle its own versions of any library without clashing with
 * PhishNet's, and can't reach into another plugin.
 *
 * <p>This is isolation of class names, not a security boundary: plugin code still runs
 * with the full permissions of the process.
 */
final class PluginApiClassLoader extends ClassLoader {

    /** The API package, with its trailing dot. */
    static final String API_PACKAGE = ScoringPlugin.class.getPackageName() + ".";

    static {
        registerAsParallelCapable();
    }

    private final ClassLoader host;

    PluginApiClassLoader(ClassLoader host) {
        // The platform class loader's parent chain covers every JDK module.
        super("phishnet-plugin-api", ClassLoader.getPlatformClassLoader());
        this.host = host;
    }

    /** Reached for anything the JDK doesn't have: only the API package is passed on. */
    @Override
    protected Class<?> findClass(String name) throws ClassNotFoundException {
        if (isApiClass(name)) {
            return host.loadClass(name);
        }
        throw new ClassNotFoundException(name + " (plugins can use only the JDK, the classes in their own JAR, and "
                + API_PACKAGE + "*)");
    }

    /** A class directly in the API package (nested classes included), not in a subpackage. */
    static boolean isApiClass(String name) {
        return name.startsWith(API_PACKAGE) && name.indexOf('.', API_PACKAGE.length()) < 0;
    }
}
