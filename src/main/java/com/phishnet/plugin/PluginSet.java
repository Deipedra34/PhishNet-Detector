package com.phishnet.plugin;

import java.io.IOException;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.util.List;

/**
 * The plugins found in a plugins directory, loaded or not, and the class loaders holding
 * them. Close it when the run is over to release the JAR files.
 */
public final class PluginSet implements AutoCloseable {

    private static final PluginSet NONE = new PluginSet(null, List.of(), List.of());

    private final Path directory;
    private final List<LoadedPlugin> plugins;
    private final List<URLClassLoader> loaders;

    PluginSet(Path directory, List<LoadedPlugin> plugins, List<URLClassLoader> loaders) {
        this.directory = directory;
        this.plugins = List.copyOf(plugins);
        this.loaders = List.copyOf(loaders);
    }

    /** No plugins at all: what {@code --no-plugins} uses. */
    public static PluginSet none() {
        return NONE;
    }

    /** The directory they were loaded from, or {@code null} for {@link #none()}. */
    public Path directory() {
        return directory;
    }

    /** Every plugin found, in load order, including those that failed to load. */
    public List<LoadedPlugin> all() {
        return plugins;
    }

    /** The plugins that loaded, in load order. */
    public List<LoadedPlugin> loaded() {
        return plugins.stream().filter(LoadedPlugin::isLoaded).toList();
    }

    /** The plugins that failed to load. */
    public List<LoadedPlugin> failed() {
        return plugins.stream().filter(plugin -> !plugin.isLoaded()).toList();
    }

    public boolean isEmpty() {
        return plugins.isEmpty();
    }

    @Override
    public void close() {
        for (URLClassLoader loader : loaders) {
            try {
                loader.close();
            } catch (IOException ignored) {
                // nothing more can be done about a JAR that won't close
            }
        }
    }
}
