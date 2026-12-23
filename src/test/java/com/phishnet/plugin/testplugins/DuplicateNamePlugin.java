package com.phishnet.plugin.testplugins;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

/** Claims the same name as {@link KeywordTestPlugin}. */
public class DuplicateNamePlugin implements ScoringPlugin {

    @Override
    public PluginMetadata metadata() {
        return new PluginMetadata("KeywordTest", "9.9", "Same name as another plugin");
    }

    @Override
    public PluginResult evaluate(ScanContext context) {
        return PluginResult.flag(50, "Should never run");
    }
}
