package com.phishnet.plugin.testplugins;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

/** Records in a system property that it was instantiated, so a test can tell whether it was loaded at all. */
public class InstantiationTrackingPlugin implements ScoringPlugin {

    public static final String PROPERTY = "phishnet.test.pluginInstantiated";

    public InstantiationTrackingPlugin() {
        System.setProperty(PROPERTY, "true");
    }

    @Override
    public PluginMetadata metadata() {
        return new PluginMetadata("TrackingTest", "1.0", "Records that it was loaded");
    }

    @Override
    public PluginResult evaluate(ScanContext context) {
        return PluginResult.none();
    }
}
