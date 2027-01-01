package com.phishnet.history;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishnet.cli.HistoryWriter.TargetType;
import com.phishnet.i18n.Messages;
import com.phishnet.model.DomainAgeResult;
import com.phishnet.model.RiskLevel;
import com.phishnet.model.RiskScore;
import com.phishnet.model.Signal;
import com.phishnet.model.UrlComponents;
import com.phishnet.util.SecretFiles;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * SQLite-backed scan history: one row per scan, queryable by target, risk level,
 * type, and date range. Lives alongside the CSV history ({@link com.phishnet.cli.HistoryWriter})
 * rather than replacing it.
 *
 * <p>Writing follows the same rules as the CSV history: it's a side effect of
 * scanning, so a failure (unwritable directory, locked or corrupt file, ...) is
 * reported to stderr once and swallowed - it never aborts a scan. Reads, used by
 * {@code phishnet history}, throw {@link SQLException} so the command can report it.
 *
 * <p>The database file and schema are created on the first write. A connection is
 * opened per operation (like the CSV writer opening the file per row), so an
 * interrupted batch keeps everything recorded so far, and separate processes - a CLI
 * scan and a running {@code serve} - can share one file; SQLite's own locking (with a
 * busy timeout) serializes their writes. Every value reaches SQL through a
 * {@link PreparedStatement} parameter, never by string concatenation.
 */
public final class HistoryDatabase {

    /** Default location: {@code ~/.phishnet/phishnet-history.db}. */
    public static final String DEFAULT_DIRECTORY = ".phishnet";
    public static final String DEFAULT_FILE_NAME = "phishnet-history.db";

    /** Bumped (with a migration) whenever the schema below changes shape. */
    static final int SCHEMA_VERSION = 1;

    private static final String[] SCHEMA = {
            """
            CREATE TABLE IF NOT EXISTS scans (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       TEXT    NOT NULL,
                type            TEXT    NOT NULL CHECK (type IN ('URL', 'EMAIL')),
                target          TEXT    NOT NULL,
                domain          TEXT,
                subject         TEXT,
                risk_score      INTEGER NOT NULL,
                risk_level      TEXT    NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
                signals         TEXT    NOT NULL,
                domain_age_days INTEGER
            )""",
            "CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans (timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_scans_risk_level ON scans (risk_level)",
            "CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans (domain)"
    };

    /** The schema version once the account tables have been added (see {@link #openAccounts}). */
    static final int ACCOUNTS_SCHEMA_VERSION = 2;

    private static final String[] ACCOUNTS_SCHEMA = {
            """
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT    NOT NULL,
                role          TEXT    NOT NULL CHECK (role IN ('admin', 'user')),
                disabled      INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
                created_at    TEXT    NOT NULL,
                last_login_at TEXT
            )""",
            """
            CREATE TABLE IF NOT EXISTS user_sessions (
                id         TEXT    PRIMARY KEY,
                user_id    INTEGER NOT NULL REFERENCES users (id),
                expires_at INTEGER NOT NULL
            )""",
    };

    private static final String COLUMNS =
            "id, timestamp, type, target, domain, subject, risk_score, risk_level, signals, domain_age_days";

    /**
     * Timestamps are stored as UTC ISO-8601 text with fixed millisecond precision, so
     * they read naturally in any SQLite tool and sort (and range-compare) correctly as
     * plain strings. {@link Instant#toString()} drops trailing zero fractions, which
     * would break that ordering.
     */
    private static final DateTimeFormatter TIMESTAMP_FORMAT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.ROOT).withZone(ZoneOffset.UTC);

    /** How long a connection waits for another process's write lock before giving up. */
    private static final int BUSY_TIMEOUT_MILLIS = 5_000;

    private static final String INSERT_SQL = "INSERT INTO scans (timestamp, type, target, domain, subject, "
            + "risk_score, risk_level, signals, domain_age_days) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";

    /** A {@link Batch} commits once this many rows are waiting... */
    static final int BATCH_ROWS = 500;
    /** ...or once the oldest waiting row is this old, so an interrupted run loses little. */
    static final long BATCH_MAX_DELAY_NANOS = 1_000_000_000L;

    /**
     * Created on first use, so a run that never touches the history (--no-history-db)
     * doesn't load Jackson at all.
     */
    private static final class Json {
        static final ObjectMapper MAPPER = new ObjectMapper();
        static final TypeReference<List<HistoryEntry.Reason>> REASONS_TYPE = new TypeReference<>() {
        };
    }

    private final Path file;
    private final boolean writesEnabled;
    private final PrintStream err;
    private final Clock clock;

    /** Guarded by {@code this}: the schema has been ensured on this file. */
    private boolean schemaReady;
    /** Guarded by {@code this}: a write failure has already been reported. */
    private boolean warned;

    /**
     * @param file          the SQLite database file (created, with its parent directories, on first write)
     * @param writesEnabled when false, the {@code record*} methods do nothing ({@code --no-history-db});
     *                      reads are unaffected
     * @param err           stream that write failures are reported to
     */
    public HistoryDatabase(Path file, boolean writesEnabled, PrintStream err) {
        this(file, writesEnabled, err, Clock.systemUTC());
    }

    /** Same, with the clock that stamps new rows swapped out (for tests). */
    public HistoryDatabase(Path file, boolean writesEnabled, PrintStream err, Clock clock) {
        this.file = file;
        this.writesEnabled = writesEnabled;
        this.err = err;
        this.clock = clock;
    }

    /**
     * {@code ~/.phishnet/phishnet-history.db}, so every scan lands in one place no
     * matter which directory it was run from. Falls back to {@code ./.phishnet/} when
     * there is no usable home directory (e.g. a container run under an arbitrary UID,
     * where the JVM reports the home directory as {@code ?}).
     */
    public static Path defaultPath() {
        String home = System.getProperty("user.home");
        Path base = home == null || home.isBlank() || home.equals("?") ? Path.of("") : Path.of(home);
        return base.resolve(DEFAULT_DIRECTORY).resolve(DEFAULT_FILE_NAME);
    }

    public Path file() {
        return file;
    }

    public boolean writesEnabled() {
        return writesEnabled;
    }

    // --- writes -----------------------------------------------------------------

    /** Records a URL scan. The domain column is the registrable domain, or the host for IP URLs. */
    public void recordUrl(String url, UrlComponents components, RiskScore score, DomainAgeResult domainAge) {
        record(TargetType.URL, url, domainOf(components), null, score, domainAge);
    }

    /** Records an email scan. The domain column is the sender's domain (after the {@code @}). */
    public void recordEmail(String label, String senderAddress, String subject, RiskScore score) {
        record(TargetType.EMAIL, label, senderDomainOf(senderAddress), blankToNull(subject), score,
                DomainAgeResult.skipped());
    }

    private synchronized void record(TargetType type, String target, String domain, String subject,
                                     RiskScore score, DomainAgeResult domainAge) {
        if (!writesEnabled) {
            return;
        }
        try {
            insertNow(row(type, target, domain, subject, score, domainAge));
        } catch (SQLException | IOException | RuntimeException e) {
            warnOnce(e);
        }
    }

    /**
     * A writer for many rows in a row, as a {@code --batch} scan produces. Its rows are
     * exactly those {@link #recordUrl} would write, in the same order, but they share one
     * connection and are committed together - every {@value #BATCH_ROWS} rows, or once
     * the oldest waiting row is a second old - instead of paying for a connection and a
     * transaction (with its disk sync) per row. {@link Batch#close()} commits the rest.
     *
     * <p>Writes nothing when writes are disabled. If a commit fails, its rows are written
     * one at a time instead, with the same warning a failed single write gives.
     */
    public Batch openBatch() {
        return new Batch();
    }

    /** See {@link #openBatch()}. Safe to use from several threads. */
    public final class Batch implements AutoCloseable {

        private final List<Row> pending = new ArrayList<>();
        private long oldestPendingNanos;
        private Connection connection;
        private PreparedStatement insert;
        private boolean closed;

        private Batch() {
        }

        /** Same as {@link HistoryDatabase#recordUrl}, committed with the batch. */
        public void recordUrl(String url, UrlComponents components, RiskScore score, DomainAgeResult domainAge) {
            if (!writesEnabled) {
                return;
            }
            Row row;
            try {
                // Built (and timestamped) now, exactly as a single write would be.
                row = row(TargetType.URL, url, domainOf(components), null, score, domainAge);
            } catch (RuntimeException e) {
                warnOnce(e);
                return;
            }
            add(row);
        }

        private synchronized void add(Row row) {
            if (closed) {
                writeNow(row);
                return;
            }
            if (pending.isEmpty()) {
                oldestPendingNanos = System.nanoTime();
            }
            pending.add(row);
            if (pending.size() >= BATCH_ROWS || System.nanoTime() - oldestPendingNanos >= BATCH_MAX_DELAY_NANOS) {
                flush();
            }
        }

        /** Commits the waiting rows now. */
        public synchronized void flush() {
            if (pending.isEmpty()) {
                return;
            }
            try {
                if (connection == null) {
                    createParentDirectories();
                    connection = connect();
                    connection.setAutoCommit(false);
                    insert = connection.prepareStatement(INSERT_SQL);
                }
                for (Row row : pending) {
                    bind(insert, row);
                    insert.addBatch();
                }
                insert.executeBatch();
                connection.commit();
                pending.clear();
            } catch (SQLException | IOException | RuntimeException e) {
                // Nothing of this batch was committed: write its rows one by one instead,
                // which reports a failure exactly as an unbatched write does.
                closeConnection(true);
                List<Row> rows = List.copyOf(pending);
                pending.clear();
                rows.forEach(this::writeNow);
            }
        }

        /** Commits the waiting rows and closes the connection. Later rows are written one at a time. */
        @Override
        public synchronized void close() {
            flush();
            closeConnection(false);
            closed = true;
        }

        private void writeNow(Row row) {
            try {
                insertNow(row);
            } catch (SQLException | IOException | RuntimeException e) {
                warnOnce(e);
            }
        }

        private void closeConnection(boolean rollback) {
            if (connection == null) {
                return;
            }
            try {
                if (rollback) {
                    connection.rollback();
                }
            } catch (SQLException ignored) {
                // closing below discards the transaction anyway
            }
            try {
                insert.close();
            } catch (SQLException ignored) {
                // the connection is closed next regardless
            }
            try {
                connection.close();
            } catch (SQLException ignored) {
                // nothing left to release
            }
            insert = null;
            connection = null;
        }
    }

    /** One row as recorded: everything except the id SQLite assigns. */
    private record Row(String timestamp, TargetType type, String target, String domain, String subject,
                       int riskScore, String riskLevel, String signals, Long domainAgeDays) {
    }

    private Row row(TargetType type, String target, String domain, String subject, RiskScore score,
                    DomainAgeResult domainAge) {
        return new Row(TIMESTAMP_FORMAT.format(clock.instant()), type, target == null ? "" : target, domain,
                subject, score.score(), score.level().name(), reasonsJson(score.signals()),
                domainAge != null && domainAge.isKnown() ? domainAge.ageDays() : null);
    }

    /** One row in its own connection and transaction. */
    private synchronized void insertNow(Row row) throws SQLException, IOException {
        createParentDirectories();
        try (Connection conn = connect();
             PreparedStatement insert = conn.prepareStatement(INSERT_SQL)) {
            bind(insert, row);
            insert.executeUpdate();
        }
    }

    private static void bind(PreparedStatement insert, Row row) throws SQLException {
        insert.setString(1, row.timestamp());
        insert.setString(2, row.type().name());
        insert.setString(3, row.target());
        insert.setString(4, row.domain());
        insert.setString(5, row.subject());
        insert.setInt(6, row.riskScore());
        insert.setString(7, row.riskLevel());
        insert.setString(8, row.signals());
        if (row.domainAgeDays() != null) {
            insert.setLong(9, row.domainAgeDays());
        } else {
            insert.setNull(9, Types.INTEGER);
        }
    }

    private void createParentDirectories() throws IOException {
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
    }

    private synchronized void warnOnce(Exception e) {
        if (!warned) {
            err.println(Messages.text("history.db.writeFailed", file, e.getMessage()));
            warned = true;
        }
    }

    // --- reads ------------------------------------------------------------------

    /**
     * Scans matching {@code filter}, newest first. Returns an empty list - without
     * creating anything - when the database file doesn't exist yet.
     */
    public List<HistoryEntry> search(HistoryFilter filter) throws SQLException {
        if (!Files.exists(file)) {
            return List.of();
        }
        List<Object> params = new ArrayList<>();
        // Only fixed SQL fragments are concatenated here; every value is a bound parameter.
        StringBuilder sql = new StringBuilder("SELECT ").append(COLUMNS).append(" FROM scans")
                .append(whereClause(filter, params));
        sql.append(" ORDER BY timestamp DESC, id DESC");
        if (filter.limit() > 0 || filter.offset() > 0) {
            // SQLite only takes OFFSET after a LIMIT; -1 means no limit.
            sql.append(" LIMIT ?");
            params.add(filter.limit() > 0 ? filter.limit() : -1);
            if (filter.offset() > 0) {
                sql.append(" OFFSET ?");
                params.add(filter.offset());
            }
        }

        try (Connection conn = connect();
             PreparedStatement query = conn.prepareStatement(sql.toString())) {
            bind(query, params);
            List<HistoryEntry> entries = new ArrayList<>();
            try (ResultSet rows = query.executeQuery()) {
                while (rows.next()) {
                    entries.add(toEntry(rows));
                }
            }
            return entries;
        }
    }

    /**
     * How many scans match {@code filter}'s criteria, ignoring its limit and offset -
     * the total a paged {@link #search} is drawn from. 0 when the database file
     * doesn't exist yet.
     */
    public long count(HistoryFilter filter) throws SQLException {
        if (!Files.exists(file)) {
            return 0;
        }
        List<Object> params = new ArrayList<>();
        String sql = "SELECT COUNT(*) FROM scans" + whereClause(filter, params);
        try (Connection conn = connect();
             PreparedStatement query = conn.prepareStatement(sql)) {
            bind(query, params);
            try (ResultSet rows = query.executeQuery()) {
                rows.next();
                return rows.getLong(1);
            }
        }
    }

    /**
     * {@code " WHERE ..."} for {@code filter}'s criteria (or {@code ""} when there are
     * none), adding the values to bind to {@code params} in order.
     */
    private static String whereClause(HistoryFilter filter, List<Object> params) {
        List<String> conditions = new ArrayList<>();
        if (filter.targetContains() != null) {
            conditions.add("(target LIKE ? ESCAPE '\\' OR domain LIKE ? ESCAPE '\\' OR subject LIKE ? ESCAPE '\\')");
            String pattern = "%" + escapeLike(filter.targetContains()) + "%";
            params.add(pattern);
            params.add(pattern);
            params.add(pattern);
        }
        if (filter.riskLevel() != null) {
            conditions.add("risk_level = ?");
            params.add(filter.riskLevel().name());
        }
        if (filter.type() != null) {
            conditions.add("type = ?");
            params.add(filter.type().name());
        }
        if (filter.since() != null) {
            conditions.add("timestamp >= ?");
            params.add(TIMESTAMP_FORMAT.format(filter.since()));
        }
        if (filter.until() != null) {
            conditions.add("timestamp < ?");
            params.add(TIMESTAMP_FORMAT.format(filter.until()));
        }
        return conditions.isEmpty() ? "" : " WHERE " + String.join(" AND ", conditions);
    }

    private static void bind(PreparedStatement statement, List<Object> params) throws SQLException {
        for (int i = 0; i < params.size(); i++) {
            statement.setObject(i + 1, params.get(i));
        }
    }

    /**
     * Totals, per-level and per-type counts, and the {@code topDomains} domains with
     * the most MEDIUM/HIGH scans. {@link HistoryStats#empty()} when the database file
     * doesn't exist yet.
     */
    public HistoryStats stats(int topDomains) throws SQLException {
        if (!Files.exists(file)) {
            return HistoryStats.empty();
        }
        try (Connection conn = connect()) {
            long total;
            Instant first = null;
            Instant last = null;
            try (PreparedStatement query = conn.prepareStatement(
                    "SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM scans");
                 ResultSet rows = query.executeQuery()) {
                rows.next();
                total = rows.getLong(1);
                if (total > 0) {
                    first = Instant.parse(rows.getString(2));
                    last = Instant.parse(rows.getString(3));
                }
            }

            Map<RiskLevel, Long> byLevel = new EnumMap<>(RiskLevel.class);
            try (PreparedStatement query = conn.prepareStatement(
                    "SELECT risk_level, COUNT(*) FROM scans GROUP BY risk_level");
                 ResultSet rows = query.executeQuery()) {
                while (rows.next()) {
                    byLevel.put(RiskLevel.valueOf(rows.getString(1)), rows.getLong(2));
                }
            }

            Map<TargetType, Long> byType = new EnumMap<>(TargetType.class);
            try (PreparedStatement query = conn.prepareStatement(
                    "SELECT type, COUNT(*) FROM scans GROUP BY type");
                 ResultSet rows = query.executeQuery()) {
                while (rows.next()) {
                    byType.put(TargetType.valueOf(rows.getString(1)), rows.getLong(2));
                }
            }

            List<HistoryStats.DomainCount> topFlagged = new ArrayList<>();
            try (PreparedStatement query = conn.prepareStatement(
                    "SELECT domain, COUNT(*) AS flagged FROM scans "
                            + "WHERE risk_level IN (?, ?) AND domain IS NOT NULL "
                            + "GROUP BY domain ORDER BY flagged DESC, domain ASC LIMIT ?")) {
                query.setString(1, RiskLevel.MEDIUM.name());
                query.setString(2, RiskLevel.HIGH.name());
                query.setInt(3, Math.max(0, topDomains));
                try (ResultSet rows = query.executeQuery()) {
                    while (rows.next()) {
                        topFlagged.add(new HistoryStats.DomainCount(rows.getString(1), rows.getLong(2)));
                    }
                }
            }
            return new HistoryStats(total, byLevel, byType, first, last, topFlagged);
        }
    }

    // --- user accounts ------------------------------------------------------------

    /**
     * Opens a connection for the user account tables, which share this database file but are
     * only added to it when {@code create} is set - a database nobody made accounts in is
     * never changed.
     * From then on the file holds password hashes, so only its owner may read it.
     *
     * @return the connection, or {@code null} if there are no account tables and {@code create} is false
     */
    public Connection openAccounts(boolean create) throws SQLException {
        if (!create && !Files.exists(file)) {
            return null;
        }
        if (create) {
            try {
                createParentDirectories();
            } catch (IOException e) {
                throw new SQLException("Could not create the directory for " + file, e);
            }
        }
        Connection conn = connect();
        try {
            if (hasAccountTables(conn)) {
                return conn;
            }
            if (!create) {
                conn.close();
                return null;
            }
            SecretFiles.restrictToOwner(file);
            try (Statement statement = conn.createStatement()) {
                for (String ddl : ACCOUNTS_SCHEMA) {
                    statement.execute(ddl);
                }
                statement.execute("PRAGMA user_version = " + ACCOUNTS_SCHEMA_VERSION);
            }
            return conn;
        } catch (IOException e) {
            conn.close();
            throw new SQLException("Could not restrict access to " + file, e);
        } catch (SQLException | RuntimeException e) {
            conn.close();
            throw e;
        }
    }

    private static boolean hasAccountTables(Connection conn) throws SQLException {
        try (Statement statement = conn.createStatement();
             ResultSet version = statement.executeQuery("PRAGMA user_version")) {
            return version.next() && version.getInt(1) >= ACCOUNTS_SCHEMA_VERSION;
        }
    }

    // --- internals --------------------------------------------------------------

    /** Opens a connection and makes sure the schema exists (once per instance). */
    private Connection connect() throws SQLException {
        Connection conn = DriverManager.getConnection("jdbc:sqlite:" + file.toAbsolutePath());
        try {
            try (Statement statement = conn.createStatement()) {
                statement.execute("PRAGMA busy_timeout = " + BUSY_TIMEOUT_MILLIS);
            }
            ensureSchema(conn);
            return conn;
        } catch (SQLException | RuntimeException e) {
            conn.close();
            throw e;
        }
    }

    private synchronized void ensureSchema(Connection conn) throws SQLException {
        if (schemaReady) {
            return;
        }
        try (Statement statement = conn.createStatement()) {
            for (String ddl : SCHEMA) {
                statement.execute(ddl);
            }
            try (ResultSet version = statement.executeQuery("PRAGMA user_version")) {
                if (version.next() && version.getInt(1) == 0) {
                    statement.execute("PRAGMA user_version = " + SCHEMA_VERSION);
                }
            }
        }
        schemaReady = true;
    }

    private static HistoryEntry toEntry(ResultSet rows) throws SQLException {
        long ageDays = rows.getLong("domain_age_days");
        Long domainAgeDays = rows.wasNull() ? null : ageDays;
        return new HistoryEntry(
                rows.getLong("id"),
                Instant.parse(rows.getString("timestamp")),
                TargetType.valueOf(rows.getString("type")),
                rows.getString("target"),
                rows.getString("domain"),
                rows.getString("subject"),
                rows.getInt("risk_score"),
                RiskLevel.valueOf(rows.getString("risk_level")),
                parseReasons(rows.getString("signals")),
                domainAgeDays);
    }

    private static String reasonsJson(List<Signal> signals) {
        List<HistoryEntry.Reason> reasons = new ArrayList<>();
        for (Signal signal : signals) {
            reasons.add(new HistoryEntry.Reason(signal.id(), signal.description()));
        }
        try {
            return Json.MAPPER.writeValueAsString(reasons);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize signals to JSON", e);
        }
    }

    /** Tolerates hand-edited or damaged rows: unreadable JSON just means no reasons shown. */
    private static List<HistoryEntry.Reason> parseReasons(String json) {
        if (json == null || json.isBlank()) {
            return List.of();
        }
        try {
            return Json.MAPPER.readValue(json, Json.REASONS_TYPE);
        } catch (JsonProcessingException e) {
            return List.of();
        }
    }

    /** Escapes LIKE wildcards so a search for {@code "50%_off"} matches that text literally. */
    static String escapeLike(String text) {
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    static String domainOf(UrlComponents components) {
        if (components == null) {
            return null;
        }
        String domain = components.isIpHost() ? components.host() : components.registrableDomain();
        return blankToNull(domain == null ? null : domain.toLowerCase(Locale.ROOT));
    }

    static String senderDomainOf(String senderAddress) {
        if (senderAddress == null) {
            return null;
        }
        int at = senderAddress.lastIndexOf('@');
        return at < 0 ? null : blankToNull(senderAddress.substring(at + 1).trim().toLowerCase(Locale.ROOT));
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }
}
