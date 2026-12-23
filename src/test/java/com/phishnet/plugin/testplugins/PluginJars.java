package com.phishnet.plugin.testplugins;

import com.phishnet.plugin.api.ScoringPlugin;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Builds real plugin JAR files for tests, from the compiled fixture classes in this package.
 * PhishNet loads them exactly as it loads an installed plugin: through its own class loader
 * per JAR, which can't see the test classpath, so each fixture class must be self-contained.
 */
public final class PluginJars {

    /** Where a plugin JAR's registration file goes. */
    public static final String SERVICE_FILE = "META-INF/services/" + ScoringPlugin.class.getName();

    private PluginJars() {
    }

    /** Writes {@code jar} holding {@code plugins}' class files, all registered in the service file. */
    @SafeVarargs
    public static Path plugin(Path jar, Class<? extends ScoringPlugin>... plugins) throws IOException {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        for (Class<? extends ScoringPlugin> plugin : plugins) {
            entries.put(classFile(plugin), classBytes(plugin));
        }
        entries.put(SERVICE_FILE, (Stream.of(plugins).map(Class::getName).collect(Collectors.joining("\n")) + "\n")
                .getBytes(StandardCharsets.UTF_8));
        return jar(jar, entries);
    }

    /** Writes {@code jar} with exactly {@code entries} (path inside the JAR to content). */
    public static Path jar(Path jar, Map<String, byte[]> entries) throws IOException {
        Files.createDirectories(jar.getParent());
        try (OutputStream file = Files.newOutputStream(jar); JarOutputStream out = new JarOutputStream(file)) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                out.putNextEntry(new JarEntry(entry.getKey()));
                out.write(entry.getValue());
                out.closeEntry();
            }
        }
        return jar;
    }

    /** Writes a file called {@code jar} that isn't a JAR (or ZIP) at all. */
    public static Path broken(Path jar) throws IOException {
        Files.createDirectories(jar.getParent());
        return Files.writeString(jar, "this is not a jar file");
    }

    /** The path of {@code type}'s class file inside a JAR. */
    public static String classFile(Class<?> type) {
        return type.getName().replace('.', '/') + ".class";
    }

    /** {@code type}'s compiled class file, read from the test classpath. */
    public static byte[] classBytes(Class<?> type) throws IOException {
        try (InputStream in = type.getClassLoader().getResourceAsStream(classFile(type))) {
            if (in == null) {
                throw new IOException("class file not found: " + classFile(type));
            }
            return in.readAllBytes();
        }
    }
}
