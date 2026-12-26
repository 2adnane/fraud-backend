package ma.antifraud.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** The envelope is validated when it is built, so a bad event can never reach the outbox table. */
class OutboxEventTest {
    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");

    private static OutboxEvent event(String routingKey, String type, int version, String trace) {
        return new OutboxEvent(UUID.randomUUID(), routingKey, type, version, NOW, trace, Map.of("k", "v"));
    }

    @Test
    void acceptsAValidEnvelope() {
        var event = event("transaction.evaluated", "transaction.evaluated", 1, "trace_1-A");
        assertThat(event.routingKey()).isEqualTo("transaction.evaluated");
        assertThat(event.schemaVersion()).isEqualTo(1);
        assertThat(event.payload().get("k")).isEqualTo("v");
    }

    @Test
    void refusesUnsafeRoutingKeys() {
        for (String key : new String[] {null, "", "has space", "wild*card", "hash#", "x".repeat(101), "a/b", "é"}) {
            assertThatThrownBy(() -> event(key, "t", 1, "trace-1")).as("routing key [%s]", key)
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("routing key");
        }
        assertThat(event("x".repeat(100), "t", 1, "trace-1").routingKey()).hasSize(100);
    }

    @Test
    void refusesAMissingTypeOrANonPositiveSchemaVersion() {
        for (String type : new String[] {null, "", "  "}) {
            assertThatThrownBy(() -> event("a.b", type, 1, "trace-1")).isInstanceOf(IllegalArgumentException.class);
        }
        for (int version : new int[] {0, -1}) {
            assertThatThrownBy(() -> event("a.b", "t", version, "trace-1")).isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    void refusesAMissingOrUnsafeTraceId() {
        for (String trace : new String[] {null, "", "bad id", "x".repeat(65), "a;b", "<script>"}) {
            assertThatThrownBy(() -> event("a.b", "t", 1, trace)).as("trace [%s]", trace)
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("trace");
        }
    }

    @Test
    void refusesMissingIdentityTimeOrPayload() {
        assertThatThrownBy(() -> new OutboxEvent(null, "a.b", "t", 1, NOW, "trace-1", Map.of()))
            .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> new OutboxEvent(UUID.randomUUID(), "a.b", "t", 1, null, "trace-1", Map.of()))
            .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> new OutboxEvent(UUID.randomUUID(), "a.b", "t", 1, NOW, "trace-1", null))
            .isInstanceOf(NullPointerException.class);
    }

    @Test
    void thePayloadIsACopyThatCannotBeChangedAfterwards() {
        var source = new HashMap<String, Object>();
        source.put("k", "v");
        var event = new OutboxEvent(UUID.randomUUID(), "a.b", "t", 1, NOW, "trace-1", source);
        source.put("late", "change");

        assertThat(event.payload()).containsOnlyKeys("k");
        assertThatThrownBy(() -> ((Map<String, Object>) event.payload()).put("x", "y"))
            .isInstanceOf(UnsupportedOperationException.class);
    }
}
