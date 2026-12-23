package com.phishnet.plugin.testplugins;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

/** Throws from every evaluate() call. */
public class ThrowingTestPlugin implements ScoringPlugin {

    @Override
    public PluginMetadata metadata() {
        return new PluginMetadata("ThrowingTest", "1.0", "Always fails");
    }

    @Override
    public PluginResult evaluate(ScanContext context) {
        throw new IllegalStateException("boom");
    }
}
