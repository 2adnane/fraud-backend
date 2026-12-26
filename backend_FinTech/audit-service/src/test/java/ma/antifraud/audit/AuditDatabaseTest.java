package ma.antifraud.audit;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.UUID;
import ma.antifraud.consumers.EventDelivery;
import ma.antifraud.consumers.EventEnvelope;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Runs the real migration on a real PostgreSQL (Docker) and proves that the journal is append-only,
 * even for the table owner, and that the application role can only read and insert.
 * Skipped automatically when Docker is not available.
 */
@Testcontainers(disabledWithoutDocker = true)
class AuditDatabaseTest {
    private static final String APP_PASSWORD = "audit-app-test-only";

    @Container
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @BeforeAll
    static void migrate() throws SQLException {
        try (var c = owner(); Statement s = c.createStatement()) {
            s.execute("CREATE ROLE audit_app LOGIN PASSWORD '" + APP_PASSWORD + "'");
            s.execute("GRANT CONNECT ON DATABASE " + postgres.getDatabaseName() + " TO audit_app");
        }
        Flyway.configure().dataSource(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())
            .load().migrate();
    }

    private static Connection owner() throws SQLException {
        return DriverManager.getConnection(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
    }

    private static Connection app() throws SQLException {
        return DriverManager.getConnection(postgres.getJdbcUrl(), "audit_app", APP_PASSWORD);
    }

    private static void insertRow(Connection c, UUID id) throws SQLException {
        try (var s = c.prepareStatement("""
            INSERT INTO audit_log(event_id,occurred_at,actor_type,actor,action,transaction_id,details_json)
            VALUES (?, now(), 'SERVICE', 'test', 'RULES_CHANGED', NULL, '{}'::jsonb)""")) {
            s.setObject(1, id);
            s.executeUpdate();
        }
    }

    @Test
    void ownerCannotUpdateDeleteOrTruncate() throws SQLException {
        try (var c = owner()) {
            insertRow(c, UUID.randomUUID());
            for (String sql : new String[]{"UPDATE audit_log SET actor = 'hacker'", "DELETE FROM audit_log",
                    "TRUNCATE audit_log"}) {
                try (Statement s = c.createStatement()) {
                    var ex = assertThrows(SQLException.class, () -> s.execute(sql), sql);
                    assertTrue(ex.getMessage().contains("append-only"), ex.getMessage());
                }
            }
        }
    }

    @Test
    void applicationRoleCanInsertAndReadButNotModify() throws SQLException {
        try (var c = app()) {
            insertRow(c, UUID.randomUUID());
            try (Statement s = c.createStatement()) {
                assertTrue(s.executeQuery("SELECT count(*) FROM audit_log").next());
                assertThrows(SQLException.class, () -> s.execute("UPDATE audit_log SET actor = 'x'"));
                assertThrows(SQLException.class, () -> s.execute("DELETE FROM audit_log"));
                assertThrows(SQLException.class, () -> s.execute("TRUNCATE audit_log"));
            }
        }
    }

    @Test
    void actionColumnRejectsUnknownValues() throws SQLException {
        try (var c = owner(); Statement s = c.createStatement()) {
            assertThrows(SQLException.class, () -> s.execute("""
                INSERT INTO audit_log(event_id,occurred_at,actor_type,actor,action,details_json)
                VALUES (gen_random_uuid(), now(), 'USER', 'a', 'NOT_AN_ACTION', '{}')"""));
        }
    }

    @Test
    void sameEventDeliveredTwiceIsStoredOnceAndWithoutCardNumber() {
        var source = new DriverManagerDataSource(postgres.getJdbcUrl(), "audit_app", APP_PASSWORD);
        var db = new JdbcTemplate(source);
        var audit = new AuditEvents(new EventDelivery(JSON), db, JSON);
        var id = UUID.randomUUID();
        var event = new EventEnvelope(id, "transaction.evaluated", Instant.parse("2026-12-01T10:00:00Z"), "trace-db",
            JSON.readTree("""
                {"transaction_id":"T-DB-1","decision":"APPROVE","reason":"LOW_RISK","probability":0.01,
                 "uncertainty":0.02,"model_version":"m-1","rules_version":1,"card_number":"4111111111111111"}"""));
        audit.append(event);
        audit.append(event);
        assertEquals(1, db.queryForObject("SELECT count(*) FROM audit_log WHERE event_id = ?", Integer.class, id));
        String details = db.queryForObject("SELECT details_json::text FROM audit_log WHERE event_id = ?", String.class, id);
        assertFalse(details.contains("card_number"));
        assertFalse(details.contains("4111"));
    }
}
