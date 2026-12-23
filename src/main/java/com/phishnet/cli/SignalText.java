package com.phishnet.cli;

import com.phishnet.i18n.Messages;
import com.phishnet.model.Signal;
import com.phishnet.plugin.PluginScoring;

/**
 * How a signal is labeled in the reports. A built-in signal is shown by its id
 * ({@code [typosquatting] ...}); a scoring plugin's by the plugin's name, with the points
 * it added ({@code [Plugin: KeywordRule] URL contains "invoice" (+20)}), so it's always
 * clear which findings come from PhishNet itself and which from an installed plugin.
 */
final class SignalText {

    private SignalText() {
    }

    /** What goes between the brackets: the signal's id, or "Plugin: name". */
    static String tag(Signal signal, Messages msg) {
        return PluginScoring.isPluginSignal(signal)
                ? msg.get("plugin.signal.tag", PluginScoring.pluginName(signal))
                : signal.id();
    }

    /** The signal's description, followed for a plugin signal by the points it added, e.g. "(+20)". */
    static String description(Signal signal, Messages msg) {
        String description = signal.description(msg);
        if (PluginScoring.isPluginSignal(signal) && signal.weight().isPresent()) {
            return description + " (" + String.format("%+d", signal.weight().getAsInt()) + ")";
        }
        return description;
    }
}
