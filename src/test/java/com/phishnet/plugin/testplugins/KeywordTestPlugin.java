package com.phishnet.plugin.testplugins;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

/** Flags URLs containing "login" and emails whose subject contains "account", for 25 points. */
public class KeywordTestPlugin implements ScoringPlugin {

    @Override
    public PluginMetadata metadata() {
        return new PluginMetadata("KeywordTest", "2.1.0", "Flags login URLs in tests");
    }

    @Override
    public PluginResult evaluate(ScanContext context) {
        boolean hit = context.type() == ScanContext.TargetType.URL
                ? context.url().contains("login")
                : context.subject().toLowerCase(java.util.Locale.ROOT).contains("account");
        if (!hit) {
            return PluginResult.none();
        }
        return PluginResult.flag(25, "Mentions a watched word",
                "host=" + context.host() + " signals=" + context.signals().size());
    }
}
