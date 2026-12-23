package com.phishnet.cli;

import com.phishnet.i18n.Messages;
import com.phishnet.plugin.LoadedPlugin;
import com.phishnet.plugin.PluginLoader;
import com.phishnet.plugin.PluginSet;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Spec;

import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;

/**
 * {@code phishnet plugins list}: shows the scoring plugins in the plugins directory and
 * whether each one loaded. Like {@code feeds}, {@link Main#run} hands it the arguments
 * after "plugins", so normal scan parsing is untouched.
 */
@Command(
        name = "phishnet " + Main.PLUGINS_COMMAND,
        resourceBundle = Main.MESSAGES_BUNDLE,
        mixinStandardHelpOptions = true,
        versionProvider = Main.VersionProvider.class,
        sortOptions = false,
        descriptionHeading = "%n")
final class PluginsCommand implements Callable<Integer> {

    @Spec
    private CommandSpec spec;

    @Override
    public Integer call() {
        throw new ParameterException(spec.commandLine(), Messages.text("cli.missingCommand.one", "list"));
    }

    /** The {@code plugins} command with its subcommand wired to the given streams. */
    static CommandLine commandLine(PrintStream out) {
        CommandLine cmd = new CommandLine(new PluginsCommand());
        cmd.addSubcommand("list", new ListCommand(out));
        return cmd;
    }

    @Command(
            name = "list",
            mixinStandardHelpOptions = true,
            versionProvider = Main.VersionProvider.class,
            sortOptions = false,
            descriptionHeading = "%n")
    static final class ListCommand implements Callable<Integer> {

        @Option(names = "--plugins-dir", paramLabel = "<path>")
        private String directory;

        private final PrintStream out;

        ListCommand(PrintStream out) {
            this.out = out;
        }

        @Override
        public Integer call() {
            Path dir = directory != null ? Path.of(directory) : PluginLoader.defaultDirectory();
            try (PluginSet plugins = PluginLoader.load(dir)) {
                Path shown = dir.toAbsolutePath().normalize();
                if (plugins.isEmpty()) {
                    out.println(Messages.text(Files.isDirectory(dir) ? "plugins.list.empty" : "plugins.list.noDirectory",
                            shown));
                    return 0;
                }
                out.println(Messages.text("plugins.list.directory", shown));
                out.println();
                printTable(plugins.all());
                out.println();
                out.println(Messages.text("plugins.list.summary", plugins.loaded().size(), plugins.failed().size()));
                return 0;
            }
        }

        /** One row per plugin: name, version, status, and the description (or why it didn't load). */
        private void printTable(List<LoadedPlugin> plugins) {
            Messages msg = Messages.current();
            List<String[]> rows = new ArrayList<>();
            rows.add(new String[] {msg.get("plugins.list.header.name"), msg.get("plugins.list.header.version"),
                    msg.get("plugins.list.header.status"), msg.get("plugins.list.header.description")});
            for (LoadedPlugin plugin : plugins) {
                String file = plugin.source().getFileName().toString();
                if (plugin.isLoaded()) {
                    String version = plugin.metadata().version().isEmpty() ? "-" : plugin.metadata().version();
                    String description = plugin.metadata().description().isEmpty()
                            ? "(" + file + ")"
                            : plugin.metadata().description() + " (" + file + ")";
                    rows.add(new String[] {plugin.name(), version, msg.get("plugins.list.status.loaded"), description});
                } else {
                    String what = plugin.name().equals(file) ? plugin.error() : plugin.error() + " (" + file + ")";
                    rows.add(new String[] {plugin.name(), "-", msg.get("plugins.list.status.failed"), what});
                }
            }
            int[] widths = new int[3];
            for (String[] row : rows) {
                for (int i = 0; i < widths.length; i++) {
                    widths[i] = Math.max(widths[i], row[i].length());
                }
            }
            for (String[] row : rows) {
                out.println(String.format("  %-" + widths[0] + "s  %-" + widths[1] + "s  %-" + widths[2] + "s  %s",
                        row[0], row[1], row[2], row[3]));
            }
        }
    }
}
