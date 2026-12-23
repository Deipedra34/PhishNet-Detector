package com.phishnet.plugin.testplugins;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

/** Throws from metadata(), so it can't be identified. */
public class ThrowingMetadataPlugin implements ScoringPlugin {

    @Override
    public PluginMetadata metadata() {
        throw new UnsupportedOperationException("no metadata");
    }

    @Override
    public PluginResult evaluate(ScanContext context) {
        return PluginResult.none();
    }
}
