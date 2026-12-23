package com.phishnet.plugin.api;

/**
 * A custom scoring rule, loaded at runtime from a plugin JAR. This interface, together
 * with {@link ScanContext}, {@link PluginResult}, and {@link PluginMetadata}, is the whole
 * contract between PhishNet Detector and a plugin; nothing else in PhishNet is visible to
 * plugin code.
 *
 * <h2>Writing a plugin</h2>
 *
 * <ol>
 *   <li>Implement this interface in a public class with a public no-argument constructor.</li>
 *   <li>Register the class for {@link java.util.ServiceLoader}: a file
 *       {@code META-INF/services/com.phishnet.plugin.api.ScoringPlugin} in the JAR,
 *       containing the class's fully qualified name (one per line if the JAR has several).</li>
 *   <li>Put the JAR in the plugins directory ({@code ~/.phishnet/plugins/} by default).
 *       {@code phishnet plugins list} shows whether it was loaded.</li>
 * </ol>
 *
 * <p>PhishNet calls {@link #evaluate} once per scanned URL or email, after its own
 * analysis, with the results of that analysis. The {@link PluginResult} adds a score
 * contribution and a labeled signal to the scan, shown as {@code [Plugin: <name>]}, or
 * nothing.
 *
 * <h2>Rules for implementations</h2>
 *
 * <ul>
 *   <li><b>Thread safety.</b> One instance is used for the whole run, and {@code --batch}
 *       scans call {@link #evaluate} from several threads at once. Keep state immutable,
 *       or synchronize it.</li>
 *   <li><b>Time limit.</b> Each call has a time limit (1 second by default,
 *       {@code --plugin-timeout}). A call that takes longer is abandoned and its result
 *       ignored, and its thread is interrupted; a plugin that keeps timing out is turned off
 *       for the rest of the run. Don't block on slow work, and respect interruption.</li>
 *   <li><b>Failures.</b> An exception thrown by {@link #evaluate} (or a {@code null}
 *       result) only skips this plugin's contribution for that scan, with a warning. It
 *       never fails the scan.</li>
 *   <li><b>Dependencies.</b> Plugin code can use the JDK and this package. Any other
 *       library it needs must be packaged inside the plugin JAR.</li>
 * </ul>
 *
 * <p><b>Plugins are not sandboxed:</b> they run as ordinary Java code, with the same
 * permissions as PhishNet itself (files, network, environment). Only install plugins you
 * trust.
 */
public interface ScoringPlugin {

    /**
     * The plugin's name, version, and description, used in {@code phishnet plugins list},
     * in warnings, and as the label of its signals ({@code [Plugin: <name>]}). Called once,
     * when the plugin is loaded.
     */
    PluginMetadata metadata();

    /**
     * Looks at one scan and decides whether, and how much, it adds to the risk score.
     *
     * @param context what is being scanned and what PhishNet found so far; read-only
     * @return {@link PluginResult#none()} to add nothing, or {@link PluginResult#flag} with a
     *         score contribution and a reason
     * @throws Exception if the plugin can't evaluate this scan; the scan goes on without it
     */
    PluginResult evaluate(ScanContext context) throws Exception;
}
