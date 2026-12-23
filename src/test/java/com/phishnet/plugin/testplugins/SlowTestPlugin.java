package com.phishnet.plugin.testplugins;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

/** Takes 30 seconds per call (unless interrupted), so it always runs over its time limit. */
public class SlowTestPlugin implements ScoringPlugin {

    @Override
    public PluginMetadata metadata() {
        return new PluginMetadata("SlowTest", "1.0", "Never finishes in time");
    }

    @Override
    public PluginResult evaluate(ScanContext context) throws InterruptedException {
        Thread.sleep(30_000);
        return PluginResult.flag(90, "Should never be counted");
    }
}
