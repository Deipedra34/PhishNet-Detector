package com.phishnet.plugin.api;

import java.util.List;
import java.util.Objects;
import java.util.OptionalLong;

/**
 * What a plugin gets to see about one scan: the target, its parsed parts, the domain's
 * age, and the signals PhishNet's own analyzers raised. It is a read-only snapshot - every
 * value is a copy, so nothing a plugin does can change the scan or the rest of PhishNet.
 *
 * <p>Values that don't apply are empty, never {@code null}: for an email scan the URL parts
 * are empty strings, and for a URL scan the email fields are.
 *
 * <p>New getters may be added in later versions; existing ones keep their meaning. Plugin
 * code only reads a context, but its tests can build one with {@link #builder}.
 */
public final class ScanContext {

    /** What kind of target is being scanned. */
    public enum TargetType {
        URL,
        EMAIL
    }

    /**
     * One signal PhishNet's analyzers raised before the plugins ran.
     *
     * @param id          a stable identifier, e.g. {@code typosquatting} or {@code suspiciousTld}
     * @param category    {@code URL}, {@code SSL}, {@code EMAIL}, or {@code DOMAIN}
     * @param description a human-readable explanation, in English
     * @param evidence    what triggered it, e.g. the matched brand; may be empty
     */
    public record Signal(String id, String category, String description, String evidence) {

        public Signal {
            id = Objects.requireNonNullElse(id, "");
            category = Objects.requireNonNullElse(category, "");
            description = Objects.requireNonNullElse(description, "");
            evidence = Objects.requireNonNullElse(evidence, "");
        }
    }

    private final TargetType type;
    private final String target;
    private final String url;
    private final String host;
    private final String registrableDomain;
    private final String tld;
    private final String path;
    private final String query;
    private final OptionalLong domainAgeDays;
    private final String sender;
    private final String senderDisplayName;
    private final String replyTo;
    private final String subject;
    private final List<String> links;
    private final List<Signal> signals;

    private ScanContext(Builder b) {
        this.type = b.type;
        this.target = b.target;
        this.url = b.url;
        this.host = b.host;
        this.registrableDomain = b.registrableDomain;
        this.tld = b.tld;
        this.path = b.path;
        this.query = b.query;
        this.domainAgeDays = b.domainAgeDays;
        this.sender = b.sender;
        this.senderDisplayName = b.senderDisplayName;
        this.replyTo = b.replyTo;
        this.subject = b.subject;
        this.links = List.copyOf(b.links);
        this.signals = List.copyOf(b.signals);
    }

    /** Starts a context for {@code type} and {@code target} (the URL, or the email's file name or label). */
    public static Builder builder(TargetType type, String target) {
        return new Builder(type, target);
    }

    /** {@link TargetType#URL} or {@link TargetType#EMAIL}. */
    public TargetType type() {
        return type;
    }

    /** The URL as given, or the email's file name (or mailbox label). */
    public String target() {
        return target;
    }

    /** URL scans: the URL as given; empty for email scans. */
    public String url() {
        return url;
    }

    /** URL scans: the host name in lower case, e.g. {@code login.example.com}; empty if the URL didn't parse. */
    public String host() {
        return host;
    }

    /** URL scans: the registrable domain, e.g. {@code example.com} (or the IP address); possibly empty. */
    public String registrableDomain() {
        return registrableDomain;
    }

    /** URL scans: the top-level domain without the dot, e.g. {@code com}; possibly empty. */
    public String tld() {
        return tld;
    }

    /** URL scans: the path, e.g. {@code /account/verify}; possibly empty. */
    public String path() {
        return path;
    }

    /** URL scans: the query string without the {@code ?}; possibly empty. */
    public String query() {
        return query;
    }

    /**
     * URL scans: the domain's age in days from the WHOIS lookup. Empty when the lookup
     * was skipped ({@code --no-whois}), failed, or doesn't apply (email scans, IP addresses).
     */
    public OptionalLong domainAgeDays() {
        return domainAgeDays;
    }

    /** Email scans: the sender's address; empty for URL scans. */
    public String sender() {
        return sender;
    }

    /** Email scans: the sender's display name; possibly empty. */
    public String senderDisplayName() {
        return senderDisplayName;
    }

    /** Email scans: the Reply-To address; possibly empty. */
    public String replyTo() {
        return replyTo;
    }

    /** Email scans: the subject; possibly empty. */
    public String subject() {
        return subject;
    }

    /** Email scans: every link found in the message, in order; empty for URL scans. Unmodifiable. */
    public List<String> links() {
        return links;
    }

    /**
     * The signals PhishNet raised before the plugins ran - its own analyzers, the domain
     * age, and threat feed matches - in report order. Other plugins' results are not
     * included. Unmodifiable.
     */
    public List<Signal> signals() {
        return signals;
    }

    /** Whether one of {@link #signals()} has this id. */
    public boolean hasSignal(String id) {
        return signals.stream().anyMatch(signal -> signal.id().equals(id));
    }

    @Override
    public String toString() {
        return "ScanContext[" + type + " " + target + ", " + signals.size() + " signals]";
    }

    /** Builds a {@link ScanContext}; every value is optional except the type and target. */
    public static final class Builder {
        private final TargetType type;
        private final String target;
        private String url = "";
        private String host = "";
        private String registrableDomain = "";
        private String tld = "";
        private String path = "";
        private String query = "";
        private OptionalLong domainAgeDays = OptionalLong.empty();
        private String sender = "";
        private String senderDisplayName = "";
        private String replyTo = "";
        private String subject = "";
        private List<String> links = List.of();
        private List<Signal> signals = List.of();

        private Builder(TargetType type, String target) {
            this.type = Objects.requireNonNull(type, "type");
            this.target = Objects.requireNonNullElse(target, "");
        }

        public Builder url(String url, String host, String registrableDomain, String tld, String path, String query) {
            this.url = text(url);
            this.host = text(host);
            this.registrableDomain = text(registrableDomain);
            this.tld = text(tld);
            this.path = text(path);
            this.query = text(query);
            return this;
        }

        public Builder domainAgeDays(OptionalLong domainAgeDays) {
            this.domainAgeDays = Objects.requireNonNullElse(domainAgeDays, OptionalLong.empty());
            return this;
        }

        public Builder email(String sender, String senderDisplayName, String replyTo, String subject,
                             List<String> links) {
            this.sender = text(sender);
            this.senderDisplayName = text(senderDisplayName);
            this.replyTo = text(replyTo);
            this.subject = text(subject);
            this.links = links == null ? List.of() : links.stream().map(Builder::text).toList();
            return this;
        }

        public Builder signals(List<Signal> signals) {
            this.signals = signals == null ? List.of() : List.copyOf(signals);
            return this;
        }

        public ScanContext build() {
            return new ScanContext(this);
        }

        private static String text(String value) {
            return value == null ? "" : value;
        }
    }
}
