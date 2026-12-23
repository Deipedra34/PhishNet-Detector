package com.phishnet.plugin;

import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;
import com.phishnet.plugin.testplugins.DuplicateNamePlugin;
import com.phishnet.plugin.testplugins.KeywordTestPlugin;
import com.phishnet.plugin.testplugins.NegativeTestPlugin;
import com.phishnet.plugin.testplugins.PluginJars;
import com.phishnet.plugin.testplugins.ProbeTestPlugin;
import com.phishnet.plugin.testplugins.ThrowingConstructorPlugin;
import com.phishnet.plugin.testplugins.ThrowingMetadataPlugin;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PluginLoaderTest {

    @TempDir
    Path dir;

    private static ScanContext urlContext(String url) {
        return ScanContext.builder(ScanContext.TargetType.URL, url)
                .url(url, "example.com", "example.com", "com", "/login", "")
                .build();
    }

    // --- discovery ---------------------------------------------------------------

    @Test
    void loadsAPluginRegisteredInAJar() throws Exception {
        PluginJars.plugin(dir.resolve("keyword.jar"), KeywordTestPlugin.class);

        try (PluginSet plugins = PluginLoader.load(dir)) {
            assertEquals(dir, plugins.directory());
            assertEquals(1, plugins.all().size());
            LoadedPlugin plugin = plugins.loaded().get(0);
            assertTrue(plugin.isLoaded());
            assertNull(plugin.error());
            assertEquals("KeywordTest", plugin.name());
            assertEquals("2.1.0", plugin.metadata().version());
            assertEquals("Flags login URLs in tests", plugin.metadata().description());
            assertEquals(dir.resolve("keyword.jar"), plugin.source());

            PluginResult result = plugin.plugin().evaluate(urlContext("https://example.com/login"));
            assertTrue(result.flagged());
            assertEquals(25, result.score());
        }
    }

    @Test
    void aJarCanRegisterSeveralPlugins() throws IOException {
        PluginJars.plugin(dir.resolve("two.jar"), KeywordTestPlugin.class, NegativeTestPlugin.class);

        try (PluginSet plugins = PluginLoader.load(dir)) {
            assertEquals(List.of("KeywordTest", "TrustedHost"),
                    plugins.loaded().stream().map(LoadedPlugin::name).toList());
        }
    }

    @Test
    void jarsAreLoadedInFileNameOrder() throws IOException {
        PluginJars.plugin(dir.resolve("b.jar"), KeywordTestPlugin.class);
        PluginJars.plugin(dir.resolve("a.jar"), NegativeTestPlugin.class);

        try (PluginSet plugins = PluginLoader.load(dir)) {
            assertEquals(List.of("TrustedHost", "KeywordTest"),
                    plugins.loaded().stream().map(LoadedPlugin::name).toList());
        }
    }

    @Test
    void onlyJarFilesDirectlyInTheDirectoryAreLoaded() throws IOException {
        PluginJars.plugin(dir.resolve("nested").resolve("keyword.jar"), KeywordTestPlugin.class);
        Files.writeString(dir.resolve("notes.txt"), "not a plugin");

        try (PluginSet plugins = PluginLoader.load(dir)) {
            assertTrue(plugins.isEmpty());
        }
    }

    @Test
    void aMissingOrEmptyDirectoryHasNoPlugins() {
        try (PluginSet missing = PluginLoader.load(dir.resolve("does-not-exist"))) {
            assertTrue(missing.isEmpty());
        }
        try (PluginSet empty = PluginLoader.load(dir)) {
            assertTrue(empty.isEmpty());
        }
    }

    @Test
    void theDirectoryComesFromTheSystemPropertyThenTheEnvironmentThenTheHomeDirectory() {
        String saved = System.getProperty(PluginLoader.DIRECTORY_PROPERTY);
        try {
            System.setProperty(PluginLoader.DIRECTORY_PROPERTY, dir.toString());
            assertEquals(dir, PluginLoader.defaultDirectory(Map.of(PluginLoader.DIRECTORY_ENV, "/from/env")));

            System.clearProperty(PluginLoader.DIRECTORY_PROPERTY);
            assertEquals(Path.of("/from/env"),
                    PluginLoader.defaultDirectory(Map.of(PluginLoader.DIRECTORY_ENV, "/from/env")));
            assertEquals(Path.of(System.getProperty("user.home"), ".phishnet", "plugins"),
                    PluginLoader.defaultDirectory(Map.of()));
        } finally {
            if (saved == null) {
                System.clearProperty(PluginLoader.DIRECTORY_PROPERTY);
            } else {
                System.setProperty(PluginLoader.DIRECTORY_PROPERTY, saved);
            }
        }
    }

    // --- broken plugins are reported, never thrown --------------------------------

    @Test
    void aFileThatIsNotAJarIsReportedAndTheOthersStillLoad() throws IOException {
        PluginJars.broken(dir.resolve("a-broken.jar"));
        PluginJars.plugin(dir.resolve("b-keyword.jar"), KeywordTestPlugin.class);

        try (PluginSet plugins = PluginLoader.load(dir)) {
            LoadedPlugin broken = plugins.failed().get(0);
            assertEquals("a-broken.jar", broken.name());
            assertFalse(broken.isLoaded());
            assertNull(broken.plugin());
            assertTrue(broken.error().startsWith("not a readable JAR file"), broken.error());
            assertEquals(List.of("KeywordTest"), plugins.loaded().stream().map(LoadedPlugin::name).toList());
        }
    }

    @Test
    void aJarWithoutAServiceFileIsReported() throws IOException {
        PluginJars.jar(dir.resolve("classes-only.jar"), Map.of(
                PluginJars.classFile(KeywordTestPlugin.class), PluginJars.classBytes(KeywordTestPlugin.class)));

        try (PluginSet plugins = PluginLoader.load(dir)) {
            assertTrue(plugins.loaded().isEmpty());
            assertTrue(plugins.failed().get(0).error().contains("no plugin registered in " + PluginJars.SERVICE_FILE),
                    plugins.failed().get(0).error());
        }
    }

    @Test
    void aServiceFileNamingAMissingClassIsReported() throws IOException {
        PluginJars.jar(dir.resolve("missing.jar"), Map.of(
                PluginJars.SERVICE_FILE, "com.example.DoesNotExist\n".getBytes(StandardCharsets.UTF_8)));

        try (PluginSet plugins = PluginLoader.load(dir)) {
            String error = plugins.failed().get(0).error();
            assertTrue(error.contains("ServiceConfigurationError") && error.contains("com.example.DoesNotExist"), error);
        }
    }

    @Test
    void aPluginWhoseConstructorThrowsIsReported() throws IOException {
        PluginJars.plugin(dir.resolve("ctor.jar"), ThrowingConstructorPlugin.class);

        try (PluginSet plugins = PluginLoader.load(dir)) {
            assertTrue(plugins.loaded().isEmpty());
            assertTrue(plugins.failed().get(0).error().contains("ServiceConfigurationError"),
                    plugins.failed().get(0).error());
        }
    }

    @Test
    void aPluginWhoseMetadataThrowsIsReported() throws IOException {
        PluginJars.plugin(dir.resolve("meta.jar"), ThrowingMetadataPlugin.class);

        try (PluginSet plugins = PluginLoader.load(dir)) {
            LoadedPlugin failed = plugins.failed().get(0);
            assertEquals(ThrowingMetadataPlugin.class.getName(), failed.name());
            assertEquals("metadata() failed: UnsupportedOperationException: no metadata", failed.error());
        }
    }

    @Test
    void aSecondPluginWithTheSameNameIsReported() throws IOException {
        PluginJars.plugin(dir.resolve("a.jar"), KeywordTestPlugin.class);
        PluginJars.plugin(dir.resolve("b.jar"), DuplicateNamePlugin.class);

        try (PluginSet plugins = PluginLoader.load(dir)) {
            assertEquals("2.1.0", plugins.loaded().get(0).metadata().version());
            LoadedPlugin duplicate = plugins.failed().get(0);
            assertEquals(dir.resolve("b.jar"), duplicate.source());
            assertEquals("another plugin is already called \"KeywordTest\"", duplicate.error());
        }
    }

    @Test
    void failuresAreWrittenAsWarnings() throws IOException {
        PluginJars.broken(dir.resolve("broken.jar"));
        PluginJars.plugin(dir.resolve("b.jar"), ThrowingMetadataPlugin.class);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();

        try (PluginSet plugins = PluginLoader.load(dir);
             PrintStream err = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
            plugins.warnAboutFailures(err);
        }
        String warnings = bytes.toString(StandardCharsets.UTF_8);
        assertTrue(warnings.contains("Warning: could not load plugin broken.jar: not a readable JAR file"), warnings);
        assertTrue(warnings.contains("Warning: could not load plugin " + ThrowingMetadataPlugin.class.getName()
                + " (b.jar): metadata() failed"), warnings);
    }

    // --- isolation -----------------------------------------------------------------

    @Test
    void eachJarGetsItsOwnClassLoaderThatSeesOnlyTheApiAndTheJdk() throws Exception {
        PluginJars.plugin(dir.resolve("a-probe.jar"), ProbeTestPlugin.class);
        PluginJars.plugin(dir.resolve("b-keyword.jar"), KeywordTestPlugin.class);

        try (PluginSet plugins = PluginLoader.load(dir)) {
            ScoringPlugin probe = plugins.loaded().get(0).plugin();
            ScoringPlugin keyword = plugins.loaded().get(1).plugin();

            // Loaded from the JAR, not from the test classpath that also has the class.
            assertNotSame(ProbeTestPlugin.class, probe.getClass());
            assertNotSame(ProbeTestPlugin.class.getClassLoader(), probe.getClass().getClassLoader());
            assertNotSame(probe.getClass().getClassLoader(), keyword.getClass().getClassLoader());

            assertEquals("main=hidden jackson=hidden api=visible jdk=visible",
                    probe.evaluate(urlContext("https://example.com/")).label());
        }
    }

    @Test
    void closingThePluginSetReleasesTheJarFiles() throws IOException {
        Path jar = PluginJars.plugin(dir.resolve("keyword.jar"), KeywordTestPlugin.class);
        try (PluginSet plugins = PluginLoader.load(dir)) {
            assertEquals(1, plugins.loaded().size());
        }
        // On Windows a JAR that is still open can't be deleted.
        Files.delete(jar);
        assertFalse(Files.exists(jar));
    }

    @Test
    void noneHasNoPluginsAndNoDirectory() {
        assertTrue(PluginSet.none().isEmpty());
        assertNull(PluginSet.none().directory());
    }
}
