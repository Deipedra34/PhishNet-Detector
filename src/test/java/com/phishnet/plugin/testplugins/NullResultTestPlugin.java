package com.phishnet.plugin.testplugins;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

/** Returns null instead of a result. */
public class NullResultTestPlugin implements ScoringPlugin {

    @Override
    public PluginMetadata metadata() {
        return new PluginMetadata("NullTest", "1.0", "Returns null");
    }

    @Override
    public PluginResult evaluate(ScanContext context) {
        return null;
    }
}
