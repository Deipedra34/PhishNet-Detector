package com.phishnet.plugin.testplugins;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

/** Reports, as its label, which classes its class loader can see. */
public class ProbeTestPlugin implements ScoringPlugin {

    @Override
    public PluginMetadata metadata() {
        return new PluginMetadata("ProbeTest", "1.0", "Checks class visibility");
    }

    @Override
    public PluginResult evaluate(ScanContext context) {
        return PluginResult.flag(0, "main=" + visibility("com.phishnet.cli.Main")
                + " jackson=" + visibility("com.fasterxml.jackson.databind.ObjectMapper")
                + " api=" + visibility("com.phishnet.plugin.api.ScanContext")
                + " jdk=" + visibility("java.net.http.HttpClient"));
    }

    private String visibility(String className) {
        try {
            Class.forName(className, false, getClass().getClassLoader());
            return "visible";
        } catch (ClassNotFoundException e) {
            return "hidden";
        }
    }
}
