package com.phishnet.plugin;

import com.phishnet.i18n.Messages;
import com.phishnet.metrics.PhishNetMetrics;
import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

import java.io.PrintStream;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Runs the loaded plugins on a scan, so that no plugin can fail or stall it:
 *
 * <ul>
 *   <li>Each call runs on a worker thread and gets a time limit. A call that runs over is
 *       abandoned (its thread is interrupted) and contributes nothing, with a warning.</li>
 *   <li>A plugin that times out {@value #MAX_CONSECUTIVE_TIMEOUTS} times in a row is turned
 *       off for the rest of the run, so a plugin that hangs can't pile up stuck threads
 *       over a long batch.</li>
 *   <li>A plugin that throws, or returns {@code null}, contributes nothing to that scan,
 *       with a warning.</li>
 *   <li>Warnings about one plugin stop after {@value #MAX_WARNINGS}, with a note saying so,
 *       so a broken plugin doesn't flood a batch run's output.</li>
 * </ul>
 *
 * <p>Safe to use from several threads at once, as {@code --batch} does.
 */
public final class PluginRunner implements AutoCloseable {

    /** The time limit for one plugin call without {@code --plugin-timeout}. */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(1);

    static final int MAX_CONSECUTIVE_TIMEOUTS = 3;
    static final int MAX_WARNINGS = 3;

    private static final PluginRunner NONE =
            new PluginRunner(List.of(), DEFAULT_TIMEOUT, System.err, PhishNetMetrics.global());
    private static final AtomicInteger THREAD_IDS = new AtomicInteger();

    /** One plugin's signal for one scan. */
    public record Finding(PluginMetadata plugin, PluginResult result) {
    }

    /** A loaded plugin and how it has behaved so far in this run. */
    private static final class Active {
        final PluginMetadata metadata;
        final ScoringPlugin plugin;
        final AtomicInteger consecutiveTimeouts = new AtomicInteger();
        final AtomicInteger warnings = new AtomicInteger();
        volatile boolean disabled;

        Active(LoadedPlugin loaded) {
            this.metadata = loaded.metadata();
            this.plugin = loaded.plugin();
        }
    }

    private final List<Active> plugins;
    private final long timeoutMillis;
    private final PrintStream err;
    private final ExecutorService executor;
    private final PhishNetMetrics metrics;

    /**
     * @param plugins the plugins to run: the loaded ones in {@code plugins}, in load order
     * @param timeout the time limit for one plugin call
     * @param err     where warnings go
     */
    public PluginRunner(PluginSet plugins, Duration timeout, PrintStream err) {
        this(plugins, timeout, err, PhishNetMetrics.global());
    }

    /** Same, counting plugin calls in {@code metrics} instead of {@link PhishNetMetrics#global()}. */
    public PluginRunner(PluginSet plugins, Duration timeout, PrintStream err, PhishNetMetrics metrics) {
        this(plugins.loaded(), timeout, err, metrics);
    }

    private PluginRunner(List<LoadedPlugin> loaded, Duration timeout, PrintStream err, PhishNetMetrics metrics) {
        this.metrics = Objects.requireNonNull(metrics);
        this.plugins = loaded.stream().map(Active::new).toList();
        this.timeoutMillis = Math.max(1, timeout.toMillis());
        this.err = err;
        this.executor = plugins.isEmpty() ? null : Executors.newCachedThreadPool(task -> {
            Thread thread = new Thread(task, "phishnet-plugin-" + THREAD_IDS.incrementAndGet());
            // A plugin that ignores interruption must never keep the JVM from exiting.
            thread.setDaemon(true);
            return thread;
        });
    }

    /** Runs no plugins at all. */
    public static PluginRunner none() {
        return NONE;
    }

    /** Whether there's no plugin to run, so scans can skip building a context. */
    public boolean isEmpty() {
        return plugins.isEmpty();
    }

    public long timeoutMillis() {
        return timeoutMillis;
    }

    /**
     * Runs every active plugin on {@code context}, one after another, and returns the
     * signals they raised, in plugin order. Never throws, and returns within roughly one
     * time limit per plugin.
     */
    public List<Finding> evaluate(ScanContext context) {
        if (plugins.isEmpty()) {
            return List.of();
        }
        List<Finding> findings = new ArrayList<>();
        for (Active active : plugins) {
            if (active.disabled) {
                continue;
            }
            PluginResult result = run(active, context);
            if (result != null && result.flagged()) {
                findings.add(new Finding(active.metadata, result));
            }
        }
        return findings;
    }

    /** One plugin call; {@code null} when it failed or timed out (after warning about it). */
    private PluginResult run(Active active, ScanContext context) {
        metrics.pluginEvaluation(active.metadata.name());
        Future<PluginResult> call = executor.submit(() -> active.plugin.evaluate(context));
        try {
            PluginResult result = call.get(timeoutMillis, TimeUnit.MILLISECONDS);
            active.consecutiveTimeouts.set(0);
            if (result == null) {
                metrics.pluginFailure(active.metadata.name());
                warn(active, Messages.text("plugin.warn.failed", active.metadata.name(), context.target(),
                        "evaluate() returned null"));
            }
            return result;
        } catch (TimeoutException e) {
            call.cancel(true);
            metrics.pluginFailure(active.metadata.name());
            boolean disable;
            synchronized (active) {
                disable = active.consecutiveTimeouts.incrementAndGet() >= MAX_CONSECUTIVE_TIMEOUTS
                        && !active.disabled;
                if (disable) {
                    active.disabled = true;
                }
            }
            warn(active, Messages.text("plugin.warn.timeout", active.metadata.name(), timeoutMillis, context.target()));
            if (disable) {
                err.println(Messages.text("plugin.warn.disabled", active.metadata.name(), MAX_CONSECUTIVE_TIMEOUTS));
            }
            return null;
        } catch (ExecutionException e) {
            active.consecutiveTimeouts.set(0);
            metrics.pluginFailure(active.metadata.name());
            warn(active, Messages.text("plugin.warn.failed", active.metadata.name(), context.target(),
                    PluginLoader.describe(e.getCause() == null ? e : e.getCause())));
            return null;
        } catch (InterruptedException e) {
            // The scan itself is being interrupted: stop waiting, keep the flag for the caller.
            call.cancel(true);
            Thread.currentThread().interrupt();
            return null;
        }
    }

    private void warn(Active active, String message) {
        int count = active.warnings.incrementAndGet();
        if (count <= MAX_WARNINGS) {
            err.println(message);
        }
        // A plugin that has just been turned off gets that message instead.
        if (count == MAX_WARNINGS && !active.disabled) {
            err.println(Messages.text("plugin.warn.muted", active.metadata.name()));
        }
    }

    @Override
    public void close() {
        if (executor != null) {
            executor.shutdownNow();
        }
    }
}
