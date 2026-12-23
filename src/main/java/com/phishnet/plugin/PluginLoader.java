package com.phishnet.plugin;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.ScoringPlugin;

import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.Set;

/**
 * Finds and loads scoring plugins: every {@code *.jar} in the plugins directory, with
 * {@link ServiceLoader} looking for {@code META-INF/services/com.phishnet.plugin.api.ScoringPlugin}.
 *
 * <p>Loading never throws. A JAR that can't be read, a provider class that is missing or
 * can't be instantiated, a plugin whose {@link ScoringPlugin#metadata()} fails, and a
 * second plugin with a name already taken each become a {@link LoadedPlugin} that failed,
 * with the reason; the other plugins load normally.
 */
public final class PluginLoader {

    /** System property naming the plugins directory (used by the tests). */
    public static final String DIRECTORY_PROPERTY = "phishnet.plugins.dir";

    /** Environment variable naming the plugins directory. */
    public static final String DIRECTORY_ENV = "PHISHNET_PLUGINS_DIR";

    /** Stops a provider configuration that keeps failing from looping forever. */
    private static final int MAX_PROVIDERS = 1_000;

    private PluginLoader() {
    }

    /**
     * Where plugins are loaded from without {@code --plugins-dir}: the
     * {@value #DIRECTORY_PROPERTY} system property, else {@value #DIRECTORY_ENV}, else
     * {@code ~/.phishnet/plugins}.
     */
    public static Path defaultDirectory() {
        return defaultDirectory(System.getenv());
    }

    static Path defaultDirectory(Map<String, String> env) {
        String property = System.getProperty(DIRECTORY_PROPERTY);
        if (property != null && !property.isBlank()) {
            return Path.of(property);
        }
        String fromEnv = env.get(DIRECTORY_ENV);
        if (fromEnv != null && !fromEnv.isBlank()) {
            return Path.of(fromEnv);
        }
        String home = System.getProperty("user.home");
        Path base = home == null || home.isBlank() || home.equals("?") ? Path.of("") : Path.of(home);
        return base.resolve(".phishnet").resolve("plugins");
    }

    /** Loads every plugin in {@code directory}; a directory that doesn't exist has none. */
    public static PluginSet load(Path directory) {
        List<Path> jars = jarsIn(directory);
        if (jars.isEmpty()) {
            return new PluginSet(directory, List.of(), List.of());
        }
        List<LoadedPlugin> plugins = new ArrayList<>();
        List<URL> urls = new ArrayList<>();
        for (Path jar : jars) {
            try {
                urls.add(jar.toUri().toURL());
            } catch (MalformedURLException e) {
                plugins.add(LoadedPlugin.failed(jar, jar.getFileName().toString(), describe(e)));
            }
        }
        URLClassLoader loader = new URLClassLoader("phishnet-plugins", urls.toArray(URL[]::new),
                PluginLoader.class.getClassLoader());
        Set<String> names = new HashSet<>();
        loadProviders(loader, null, names, plugins);
        return new PluginSet(directory, plugins, List.of(loader));
    }

    /**
     * Instantiates every provider {@code loader} can see. {@code jar} is where they come
     * from, or {@code null} to look it up per provider class.
     */
    static void loadProviders(ClassLoader loader, Path jar, Set<String> names, List<LoadedPlugin> plugins) {
        Iterator<ScoringPlugin> providers = ServiceLoader.load(ScoringPlugin.class, loader).iterator();
        for (int i = 0; i < MAX_PROVIDERS; i++) {
            ScoringPlugin plugin;
            try {
                if (!providers.hasNext()) {
                    return;
                }
                plugin = providers.next();
            } catch (ServiceConfigurationError | LinkageError e) {
                plugins.add(LoadedPlugin.failed(jar, jar == null ? "?" : jar.getFileName().toString(), describe(e)));
                continue;
            }
            Path source = jar != null ? jar : sourceOf(plugin.getClass());
            String className = plugin.getClass().getName();
            PluginMetadata metadata;
            try {
                metadata = plugin.metadata();
                if (metadata == null) {
                    plugins.add(LoadedPlugin.failed(source, className, "metadata() returned null"));
                    continue;
                }
            } catch (RuntimeException | LinkageError e) {
                plugins.add(LoadedPlugin.failed(source, className, "metadata() failed: " + describe(e)));
                continue;
            }
            if (!names.add(metadata.name())) {
                plugins.add(LoadedPlugin.failed(source, metadata.name(),
                        "another plugin is already called \"" + metadata.name() + "\""));
                continue;
            }
            plugins.add(LoadedPlugin.loaded(source, metadata, plugin));
        }
    }

    /** The {@code *.jar} files directly in {@code directory}, sorted by name. */
    static List<Path> jarsIn(Path directory) {
        if (directory == null || !Files.isDirectory(directory)) {
            return List.of();
        }
        List<Path> jars = new ArrayList<>();
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(directory, "*.jar")) {
            for (Path entry : entries) {
                if (Files.isRegularFile(entry)) {
                    jars.add(entry);
                }
            }
        } catch (IOException e) {
            return List.of();
        }
        jars.sort((a, b) -> a.getFileName().toString().compareTo(b.getFileName().toString()));
        return jars;
    }

    private static Path sourceOf(Class<?> type) {
        CodeSource source = type.getProtectionDomain().getCodeSource();
        if (source == null || source.getLocation() == null) {
            return null;
        }
        try {
            return Path.of(source.getLocation().toURI());
        } catch (URISyntaxException | IllegalArgumentException e) {
            return null;
        }
    }

    /** An error's message, readable even when the throwable has none. */
    static String describe(Throwable error) {
        Throwable cause = error;
        // ServiceConfigurationError wraps the real problem (e.g. ClassNotFoundException).
        while (cause.getCause() != null && cause.getCause() != cause && cause.getMessage() == null) {
            cause = cause.getCause();
        }
        String message = cause.getMessage();
        return cause.getClass().getSimpleName() + (message == null || message.isBlank() ? "" : ": " + message);
    }
}
