package com.phishnet.plugin.api;

import java.util.Objects;

/**
 * Who a plugin is: shown by {@code phishnet plugins list}, in warnings, and as the label
 * of the plugin's signals.
 *
 * @param name        a short, unique name without spaces, e.g. {@code KeywordRule}. Its
 *                    signals are shown as {@code [Plugin: KeywordRule]} and recorded with
 *                    the id {@code plugin:KeywordRule}.
 * @param version     the plugin's own version, e.g. {@code 1.0.0}
 * @param description one sentence on what the plugin checks
 */
public record PluginMetadata(String name, String version, String description) {

    /**
     * @throws IllegalArgumentException if {@code name} is blank or contains whitespace
     */
    public PluginMetadata {
        Objects.requireNonNull(name, "name");
        if (name.isBlank() || name.chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalArgumentException("plugin name must be non-empty and contain no spaces: \"" + name + "\"");
        }
        version = version == null ? "" : version.strip();
        description = description == null ? "" : description.strip();
    }
}
