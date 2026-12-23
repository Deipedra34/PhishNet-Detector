package com.phishnet.plugin.testplugins;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

/** Can't be instantiated: its constructor throws. */
public class ThrowingConstructorPlugin implements ScoringPlugin {

    public ThrowingConstructorPlugin() {
        throw new IllegalStateException("cannot start");
    }

    @Override
    public PluginMetadata metadata() {
        return new PluginMetadata("NeverBuilt", "1.0", "");
    }

    @Override
    public PluginResult evaluate(ScanContext context) {
        return PluginResult.none();
    }
}
