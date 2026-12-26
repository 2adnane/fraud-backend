package ma.antifraud.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.json.JsonMapper;

/**
 * The outbox against a real PostgreSQL (Testcontainers): the writer only works inside the producer's own
 * transaction, the relay publishes in order and never loses an event, and retention never deletes a pending row.
 * Skipped automatically when Docker is not available.
 */
@Testcontainers(disabledWithoutDocker = true)
class OutboxDatabaseTest {
    @Container
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static DriverManagerDataSource source;
    private static JdbcTemplate jdbc;
    private static DataSourceTransactionManager transactions;
    private static TransactionTemplate business;
    private static OutboxWriter writer;
    private SimpleMeterRegistry metrics;

    @BeforeAll
    static void createSchema() {
        source = new DriverManagerDataSource(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
        jdbc = new JdbcTemplate(source);
        new ResourceDatabasePopulator(new ClassPathResource("outbox/schema.sql")).execute(source);
        jdbc.execute("CREATE TABLE business_data (id INTEGER PRIMARY KEY)");
        jdbc.execute("""
            CREATE TABLE outbox_relay_events (
                id BIGSERIAL PRIMARY KEY, event_id UUID NOT NULL UNIQUE, routing_key VARCHAR(100) NOT NULL,
                payload JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), published_at TIMESTAMPTZ,
                attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT)""");
        transactions = new DataSourceTransactionManager(source);
        business = new TransactionTemplate(transactions);
        writer = new OutboxWriter(jdbc, JSON);
    }

    @BeforeEach
    void clean() {
        jdbc.execute("TRUNCATE outbox_events, outbox_relay_events, business_data RESTART IDENTITY");
        metrics = new SimpleMeterRegistry();
    }

    // ---------- helpers ----------

    private static OutboxEvent event(String routingKey) {
        return new OutboxEvent(UUID.randomUUID(), routingKey, routingKey, 1, Instant.parse("2026-12-01T10:00:00Z"),
            "trace-1", Map.of("transaction_id", "T-1"));
    }

    private static void store(OutboxEvent... events) {
        business.executeWithoutResult(status -> { for (var event : events) writer.write(event); });
    }

    private static long count(String where) {
        return jdbc.queryForObject("SELECT count(*) FROM outbox_events WHERE " + where, Long.class);
    }

    private OutboxRelay relay(ConfirmedPublisher publisher, int batch, List<String> keys) {
        return new OutboxRelay(jdbc, transactions, publisher, metrics, batch, 30, keys);
    }

    private OutboxRelay relay(ConfirmedPublisher publisher) { return relay(publisher, 10, List.of()); }

    // ---------- writer ----------

    @Test
    void theWriterRefusesToWriteOutsideAWritableProducerTransaction() {
        var event = event("a.created");
        assertThrows(IllegalTransactionStateException.class, () -> writer.write(event));

        var readOnly = new TransactionTemplate(transactions);
        readOnly.setReadOnly(true);
        assertThrows(IllegalTransactionStateException.class, () -> readOnly.executeWithoutResult(status -> writer.write(event)));

        assertEquals(0, count("true"));
    }

    @Test
    void aRolledBackBusinessTransactionLeavesNeitherDataNorEvent() {
        var event = event("a.created");
        assertThrows(IllegalStateException.class, () -> business.executeWithoutResult(status -> {
            jdbc.update("INSERT INTO business_data VALUES (1)");
            writer.write(event);
            throw new IllegalStateException("business rollback");
        }));

        assertEquals(0, jdbc.queryForObject("SELECT count(*) FROM business_data", Long.class));
        assertEquals(0, count("true"));
    }

    @Test
    void aCommittedEventKeepsItsFullEnvelopeAndWaitsForPublication() throws Exception {
        var event = event("transaction.review");
        business.executeWithoutResult(status -> {
            jdbc.update("INSERT INTO business_data VALUES (1)");
            writer.write(event);
        });

        assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM business_data", Long.class));
        assertEquals(1, count("published_at IS NULL AND routing_key = 'transaction.review'"));
        var envelope = JSON.readTree(jdbc.queryForObject("SELECT payload::text FROM outbox_events", String.class));
        assertEquals(event.eventId().toString(), envelope.path("event_id").asString());
        assertEquals("transaction.review", envelope.path("type").asString());
        assertEquals(1, envelope.path("schema_version").asInt());
        assertEquals("2026-12-01T10:00:00Z", envelope.path("occurred_at").asString());
        assertEquals("trace-1", envelope.path("trace_id").asString());
        assertEquals("T-1", envelope.path("payload").path("transaction_id").asString());
    }

    // ---------- relay ----------

    @Test
    void theRelayPublishesInOrderMarksEventsPublishedAndKeepsTheJsonUnchanged() {
        var first = event("a.one");
        var second = event("a.two");
        var third = event("a.three");
        store(first, second, third);
        var delivered = new ArrayList<PendingEvent>();

        var relay = relay(delivered::add);
        assertEquals(3, relay.relayBatch());

        assertThat(delivered).extracting(PendingEvent::eventId)
            .containsExactly(first.eventId(), second.eventId(), third.eventId());
        assertThat(delivered).extracting(PendingEvent::routingKey).containsExactly("a.one", "a.two", "a.three");
        assertEquals("a.one", JSON.readTree(delivered.get(0).envelopeJson()).path("type").asString());
        assertEquals(0, count("published_at IS NULL"));
        assertEquals(0.0, metrics.get("outbox_pending_events").gauge().value());
        assertEquals(0.0, metrics.get("outbox_publish_failures").counter().count());
        assertEquals(0, relay.relayBatch(), "nothing is published twice");
        assertThat(delivered).hasSize(3);
    }

    @Test
    void theBatchSizeLimitsEachPoll() {
        store(event("a.one"), event("a.two"), event("a.three"));
        var relay = relay(row -> { }, 2, List.of());

        assertEquals(2, relay.relayBatch());
        assertEquals(1, relay.relayBatch());
        assertEquals(0, relay.relayBatch());
    }

    @Test
    void aBrokerOutageStopsTheBatchKeepsTheRestAndNothingIsLost() {
        var first = event("a.one");
        var second = event("a.two");
        var third = event("a.three");
        store(first, second, third);
        var delivered = new ArrayList<PendingEvent>();
        var calls = new AtomicInteger();
        ConfirmedPublisher flaky = row -> {
            if (calls.incrementAndGet() == 2) throw new OutboxPublishException("Test broker outage");
            delivered.add(row);
        };

        var flakyRelay = relay(flaky);
        assertEquals(1, flakyRelay.relayBatch(), "the confirmed row is committed, the failing one stops the batch");
        assertEquals(2, count("published_at IS NULL"));
        assertEquals(1.0, metrics.get("outbox_publish_failures").counter().count());
        assertEquals(2.0, metrics.get("outbox_pending_events").gauge().value());
        assertThat(flakyRelay).isNotNull(); // the gauge only keeps a weak reference to its relay

        assertEquals(2, relay(delivered::add).relayBatch());
        assertThat(delivered).extracting(PendingEvent::eventId)
            .containsExactly(first.eventId(), second.eventId(), third.eventId());
    }

    @Test
    void aRelayWithRoutingKeysOnlyForwardsThoseEvents() {
        store(event("a.one"), event("b.two"), event("a.one"));
        var delivered = new ArrayList<PendingEvent>();

        assertEquals(2, relay(delivered::add, 10, List.of("a.one")).relayBatch());

        assertThat(delivered).extracting(PendingEvent::routingKey).containsOnly("a.one");
        assertEquals(1, count("published_at IS NULL AND routing_key = 'b.two'"));
    }

    @Test
    void anInterruptedPublicationIsRethrownAndTheEventStaysPending() {
        store(event("a.one"));
        ConfirmedPublisher interrupted = row -> {
            Thread.currentThread().interrupt();
            throw new OutboxPublishException("Publication interrupted");
        };
        try {
            assertThrows(OutboxPublishException.class, () -> relay(interrupted).relayBatch());
        } finally {
            Thread.interrupted();
        }
        assertEquals(1, count("published_at IS NULL"));
    }

    @Test
    void theRelayRefusesInvalidSettings() {
        ConfirmedPublisher publisher = row -> { };
        assertThatThrownBy(() -> relay(publisher, 0, List.of())).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> relay(publisher, 1001, List.of())).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new OutboxRelay(jdbc, transactions, publisher, metrics, 10, 0))
            .isInstanceOf(IllegalArgumentException.class);
        for (String key : new String[] {"", " ", "a.*", "a.#", " a.b"}) {
            assertThatThrownBy(() -> relay(publisher, 10, List.of(key))).as("key [%s]", key)
                .isInstanceOf(IllegalArgumentException.class);
        }
        assertThat(new OutboxRelay(jdbc, transactions, publisher, metrics, 10, 30)).isNotNull();
    }

    @Test
    void theBacklogGaugeIsNotANumberWhenTheDatabaseCannotBeReached() {
        var unreachable = new DriverManagerDataSource("jdbc:postgresql://127.0.0.1:1/none", "nobody", "nothing");
        var registry = new SimpleMeterRegistry();
        var relay = new OutboxRelay(new JdbcTemplate(unreachable), new DataSourceTransactionManager(unreachable),
            row -> { }, registry, 10, 30);

        assertTrue(Double.isNaN(registry.get("outbox_pending_events").gauge().value()),
            "an unknown backlog must never be reported as zero");
        assertThat(relay).isNotNull();
    }

    // ---------- retention ----------

    @Test
    void retentionDeletesOnlyOldPublishedEventsAndNeverPendingOnes() {
        store(event("a.one"), event("a.two"), event("a.three"));
        assertEquals(2, relay(row -> { }, 2, List.of()).relayBatch());
        store(event("a.four"));
        jdbc.update("UPDATE outbox_events SET published_at = now() - interval '10 days' WHERE routing_key = 'a.one'");

        var cleaner = relay(row -> { }, 10, List.of());
        assertEquals(1, cleaner.purgePublishedBefore(Instant.now().minus(7, ChronoUnit.DAYS)));
        assertEquals(3, count("true"));

        assertEquals(1, cleaner.purgePublishedBefore(Instant.now().plus(1, ChronoUnit.DAYS)));
        assertEquals(2, count("true"));
        assertEquals(2, count("published_at IS NULL"), "pending rows are never deleted");
        assertEquals(0, cleaner.purgePublishedBefore(Instant.now().plus(1, ChronoUnit.DAYS)));
    }

    @Test
    void retentionDeletesAtMostOneBatchPerCall() {
        store(event("a.one"), event("a.two"), event("a.three"));
        var relay = relay(row -> { }, 2, List.of());
        relay.relayBatch();
        relay.relayBatch();
        jdbc.update("UPDATE outbox_events SET published_at = now() - interval '10 days'");

        var cutoff = Instant.now().minus(7, ChronoUnit.DAYS);
        assertEquals(2, relay.purgePublishedBefore(cutoff));
        assertEquals(1, relay.purgePublishedBefore(cutoff));
    }

    // ---------- producer view ----------

    @Test
    void theProducerViewRecordsEveryFailedAttemptBeforeItFinallyPublishes() {
        jdbc.update("INSERT INTO outbox_relay_events (event_id, routing_key, payload) VALUES (?, ?, ?::jsonb)",
            UUID.randomUUID(), "audit.created", "{\"type\":\"audit.created\"}");
        var failing = OutboxRelay.forProducerView(jdbc, transactions,
            row -> { throw new OutboxPublishException("Broker down"); }, metrics, 10);

        assertEquals(0, failing.relayBatch());
        assertEquals(0, failing.relayBatch());
        assertEquals(2, jdbc.queryForObject("SELECT attempts FROM outbox_relay_events", Integer.class));
        assertEquals("Broker down", jdbc.queryForObject("SELECT last_error FROM outbox_relay_events", String.class));

        var delivered = new ArrayList<PendingEvent>();
        var working = OutboxRelay.forProducerView(jdbc, transactions, delivered::add, new SimpleMeterRegistry(), 10);
        assertEquals(1, working.relayBatch());
        assertThat(delivered).hasSize(1);
        assertEquals(0, jdbc.queryForObject("SELECT count(*) FROM outbox_relay_events WHERE published_at IS NULL", Long.class));

        jdbc.update("UPDATE outbox_relay_events SET published_at = now() - interval '10 days'");
        assertEquals(1, working.purgePublishedBefore(Instant.now().minus(7, ChronoUnit.DAYS)));
    }
}
