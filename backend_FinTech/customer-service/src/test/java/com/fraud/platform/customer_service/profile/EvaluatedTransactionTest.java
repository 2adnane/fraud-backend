package com.fraud.platform.customer_service.profile;

import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.amqp.AmqpRejectAndDontRequeueException;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;

/** Unit tests of the strict reading of the transaction.evaluated v1 event. No database, no Docker. */
class EvaluatedTransactionTest {
    private final JsonMapper json = JsonMapper.builder().build();
    private static final String ID = "3f2b8c1e-9d4a-4c1b-8a55-0d1e2f3a4b5c";

    private static String event(String type, String version, String eventId, String trace, String payload) {
        return """
            {"schema_version":%s,"type":"%s","event_id":"%s","trace_id":"%s","occurred_at":"2026-12-01T10:00:00Z","payload":%s}"""
            .formatted(version, type, eventId, trace, payload);
    }

    private static String payload(String customer, String transaction, String decision) {
        return "{\"customer_id\":\"%s\",\"transaction_id\":\"%s\",\"decision\":\"%s\"}".formatted(customer, transaction, decision);
    }

    private EvaluatedTransaction read(String body) {
        return EvaluatedTransaction.read(body.getBytes(StandardCharsets.UTF_8), json);
    }

    private void assertRejected(String body) {
        assertThrows(AmqpRejectAndDontRequeueException.class, () -> read(body), body);
    }

    @Test
    void aValidEventIsRead() {
        var e = read(event("transaction.evaluated", "1", ID, "trace-1", payload("C-12", "T-1", "REVIEW")));
        assertEquals(UUID.fromString(ID), e.eventId());
        assertEquals("C-12", e.customerId());
        assertEquals("T-1", e.transactionId());
        assertEquals(EvaluatedTransaction.Decision.REVIEW, e.decision());
        assertEquals("trace-1", e.traceId());
    }

    @Test
    void everyDecisionIsAccepted() {
        for (var decision : EvaluatedTransaction.Decision.values()) {
            assertEquals(decision, read(event("transaction.evaluated", "1", ID, "t", payload("C-1", "T-1", decision.name()))).decision());
        }
    }

    @Test
    void wrongTypeOrSchemaVersionIsRefused() {
        assertRejected(event("transaction.blocked", "1", ID, "t", payload("C-1", "T-1", "BLOCK")));
        assertRejected(event("transaction.evaluated", "2", ID, "t", payload("C-1", "T-1", "BLOCK")));
        assertRejected(event("transaction.evaluated", "\"1\"", ID, "t", payload("C-1", "T-1", "BLOCK")));
    }

    @Test
    void badIdentifiersAreRefused() {
        assertRejected(event("transaction.evaluated", "1", "not-a-uuid", "t", payload("C-1", "T-1", "BLOCK")));
        assertRejected(event("transaction.evaluated", "1", "1-1-1-1-1", "t", payload("C-1", "T-1", "BLOCK")));
        assertRejected(event("transaction.evaluated", "1", ID, "bad trace!", payload("C-1", "T-1", "BLOCK")));
        assertRejected(event("transaction.evaluated", "1", ID, "t".repeat(65), payload("C-1", "T-1", "BLOCK")));
    }

    @Test
    void badCustomerTransactionOrDecisionIsRefused() {
        assertRejected(event("transaction.evaluated", "1", ID, "t", payload("customer-1", "T-1", "BLOCK")));
        assertRejected(event("transaction.evaluated", "1", ID, "t", payload("C-12345678901", "T-1", "BLOCK")));
        assertRejected(event("transaction.evaluated", "1", ID, "t", payload("C-1", "T 1", "BLOCK")));
        assertRejected(event("transaction.evaluated", "1", ID, "t", payload("C-1", "T".repeat(101), "BLOCK")));
        assertRejected(event("transaction.evaluated", "1", ID, "t", payload("C-1", "T-1", "MAYBE")));
    }

    @Test
    void missingFieldsAndInvalidJsonAreRefused() {
        assertRejected("{}");
        assertRejected("not json at all");
        assertRejected(event("transaction.evaluated", "1", ID, "t", "{}"));
        assertRejected(event("transaction.evaluated", "1", ID, "t", "{\"customer_id\":\"C-1\",\"decision\":\"BLOCK\"}"));
    }
}
