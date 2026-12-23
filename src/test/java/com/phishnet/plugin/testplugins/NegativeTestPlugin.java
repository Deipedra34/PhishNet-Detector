package com.phishnet.plugin.testplugins;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

/** Lowers the score of every URL by 15 points. */
public class NegativeTestPlugin implements ScoringPlugin {

    @Override
    public PluginMetadata metadata() {
        return new PluginMetadata("TrustedHost", "1.0", "Lowers the score of known hosts");
    }

    @Override
    public PluginResult evaluate(ScanContext context) {
        return PluginResult.flag(-15, "Host is on the allow list");
    }
}
