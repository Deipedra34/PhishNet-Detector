# Example plugin: KeywordRule

A small, fully commented PhishNet scoring plugin. It flags URLs and emails that
contain words from a watch list, adding 10 points per word found (at most 30).

- For a **URL** scan it checks the host, path, and query string.
- For an **email** scan it checks the subject line and every link.

The watch list is `verify, suspended, unlock, wallet, invoice, password-reset,
account-update`, or your own comma-separated list in the `PHISHNET_KEYWORDS`
environment variable:

```bash
PHISHNET_KEYWORDS="invoice,payroll,acme-sso" phishnet --url https://acme-sso.example.net/login
```

This project is **not** part of the main PhishNet build, and its JAR is not
bundled with PhishNet. Build it yourself if you want to try it or use it as a
starting point for your own plugin.

## Files

```
example-plugin/
├── pom.xml                                   # builds target/keyword-rule-plugin.jar
└── src/main/
    ├── java/com/example/phishnet/
    │   └── KeywordRulePlugin.java            # the plugin
    └── resources/META-INF/services/
        └── com.phishnet.plugin.api.ScoringPlugin   # registers the plugin class
```

## Build

You need JDK 26 and Maven, like PhishNet itself.

1. Install PhishNet into your local Maven repository, so the plugin can be
   compiled against its plugin API. From the **repository root**:

   ```bash
   mvn -q install -DskipTests
   ```

2. Build the plugin. From **this directory**:

   ```bash
   mvn -q package
   ```

   The result is `target/keyword-rule-plugin.jar`. It holds only the plugin's own
   class and the service file: the plugin API is supplied by PhishNet at runtime.

If the PhishNet version you installed isn't the one in `pom.xml`, pass it:
`mvn -q package -Dphishnet.version=3.5.0`.

## Install

Copy the JAR into the plugins directory. That's `~/.phishnet/plugins/` unless
`PHISHNET_PLUGINS_DIR` or `--plugins-dir` says otherwise:

```bash
mkdir -p ~/.phishnet/plugins
cp target/keyword-rule-plugin.jar ~/.phishnet/plugins/
```

On Windows (PowerShell):

```powershell
New-Item -ItemType Directory -Force "$HOME\.phishnet\plugins"
Copy-Item target\keyword-rule-plugin.jar "$HOME\.phishnet\plugins\"
```

Check that PhishNet found it:

```
$ phishnet plugins list
Plugins directory: /home/you/.phishnet/plugins

  NAME         VERSION  STATUS  DESCRIPTION
  KeywordRule  1.0.0    loaded  Flags URLs and emails that contain watched keywords (7 words) (keyword-rule-plugin.jar)

1 loaded, 0 failed. Plugins are not sandboxed: install only plugins you trust.
```

Every scan now runs it, and its findings are listed with the built-in signals:

```
$ phishnet --url "https://secure-wallet.example.com/verify?next=account-update" --verbose
Target: https://secure-wallet.example.com/verify?next=account-update
Risk Score: 30/100 (MEDIUM)
Signals:
  ⚠ [Plugin: KeywordRule] Contains 3 watched keywords (+30) (matched: verify, wallet, account-update)
...
```

To uninstall it, delete the JAR from the plugins directory. To scan without any
plugins for one run, add `--no-plugins`.

## Writing your own

Start from a copy of this project and change:

1. **`pom.xml`**: your own `groupId`, `artifactId`, and `finalName`.
2. **The plugin class**: implement `com.phishnet.plugin.api.ScoringPlugin`.
   - `metadata()` returns a name (no spaces; it labels your findings as
     `[Plugin: <name>]`), a version, and a one-line description.
   - `evaluate(ScanContext)` returns `PluginResult.none()` when there's
     nothing to report, or `PluginResult.flag(points, label[, detail])`.
     Points range from -100 to 100; negative points lower the score.
   - Keep the class's state immutable: `--batch` calls `evaluate` from
     several threads at once.
   - Keep `evaluate` fast. Each call has a time limit (1 second by default,
     `--plugin-timeout` to change it). A call that runs over is skipped, and
     a plugin that times out 3 times in a row is turned off for the rest of
     the run.
3. **The service file**: list your class's fully qualified name in
   `src/main/resources/META-INF/services/com.phishnet.plugin.api.ScoringPlugin`.
   One JAR may register several plugins, one per line.

A plugin can use the JDK, the classes in its own JAR, and the
`com.phishnet.plugin.api` package. PhishNet's other classes and libraries are
hidden from it, so if you need a library, bundle it into your JAR (for example
with the Maven Shade plugin).

The full API reference is in the Javadoc of
[`ScoringPlugin`](../../src/main/java/com/phishnet/plugin/api/ScoringPlugin.java),
[`ScanContext`](../../src/main/java/com/phishnet/plugin/api/ScanContext.java),
[`PluginResult`](../../src/main/java/com/phishnet/plugin/api/PluginResult.java), and
[`PluginMetadata`](../../src/main/java/com/phishnet/plugin/api/PluginMetadata.java).

## Security

Plugins are **not sandboxed**. A plugin runs inside the PhishNet process with
the same permissions as PhishNet: it can read your files, use the network, and
see every URL and email you scan. Install only plugins whose source you have
read or whose author you trust.
