package com.phishnet.plugin;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.ScoringPlugin;

import java.nio.file.Path;

/**
 * One plugin found in the plugins directory: either loaded and ready, or the reason it
 * couldn't be.
 *
 * @param source   the JAR it came from
 * @param name     the plugin's name, or for a plugin that failed before it could say, the
 *                 provider class or JAR file name
 * @param metadata the plugin's metadata; {@code null} if it failed to load
 * @param plugin   the instance; {@code null} if it failed to load
 * @param error    why it failed to load; {@code null} if it loaded
 */
public record LoadedPlugin(Path source, String name, PluginMetadata metadata, ScoringPlugin plugin, String error) {

    static LoadedPlugin loaded(Path source, PluginMetadata metadata, ScoringPlugin plugin) {
        return new LoadedPlugin(source, metadata.name(), metadata, plugin, null);
    }

    static LoadedPlugin failed(Path source, String name, String error) {
        return new LoadedPlugin(source, name, null, null, error);
    }

    public boolean isLoaded() {
        return plugin != null;
    }
}
