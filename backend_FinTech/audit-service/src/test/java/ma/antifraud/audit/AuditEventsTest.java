package ma.antifraud.audit;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import ma.antifraud.consumers.EventDelivery;
import ma.antifraud.consumers.EventEnvelope;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.amqp.AmqpRejectAndDontRequeueException;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/**
 * Unit tests of the audit parser: what is accepted, what is stored, what is refused.
 * No database and no Docker: the JdbcTemplate is a mock and we inspect the INSERT arguments.
 */
class AuditEventsTest {
    private static final Instant WHEN = Instant.parse("2026-12-01T10:00:00Z");

    private final JsonMapper json = JsonMapper.builder().build();
    private JdbcTemplate db;
    private AuditEvents audit;

    @BeforeEach
    void setUp() {
        db = mock(JdbcTemplate.class);
        audit = new AuditEvents(new EventDelivery(json), db, json);
    }

    private EventEnvelope event(String type, String payload) {
        return new EventEnvelope(UUID.randomUUID(), type, WHEN, "trace-1", json.readTree(payload));
    }

    /** Arguments of the INSERT: id, occurred_at, actor_type, actor, action, transaction_id, details_json. */
    private List<Object> insertedArguments() {
        ArgumentCaptor<Object[]> captor = ArgumentCaptor.forClass(Object[].class);
        verify(db).update(anyString(), captor.capture());
        return Arrays.asList(captor.getValue());
    }

    private void assertRejected(String type, String payload) {
        assertThrows(AmqpRejectAndDontRequeueException.class, () -> audit.append(event(type, payload)));
        verifyNoInteractions(db);
    }

    private static final String EVALUATED = """
        {"transaction_id":"T-1","decision":"BLOCK","reason":"HIGH_PROBABILITY","probability":0.93,
         "uncertainty":0.1,"model_version":"xgb-2026-11","rules_version":3 %s}""";

    @Test
    void transactionEvaluatedIsStoredWithOnlyAllowedDetails() {
        audit.append(event("transaction.evaluated", EVALUATED.formatted(
            ",\"card_number\":\"4111111111111111\",\"email\":\"client@example.com\",\"extra\":\"x\"")));
        var args = insertedArguments();
        assertEquals("SERVICE", args.get(2));
        assertEquals("risk-management-service", args.get(3));
        assertEquals("TRANSACTION_EVALUATED", args.get(4));
        assertEquals("T-1", args.get(5));
        assertEquals(Timestamp.from(WHEN), args.get(1));
        String details = (String) args.get(6);
        assertTrue(details.contains("\"decision\":\"BLOCK\""));
        assertTrue(details.contains("fraud_probability"));
        assertFalse(details.contains("card_number"), "card number must never reach the journal");
        assertFalse(details.contains("4111"));
        assertFalse(details.contains("client@example.com"));
        assertFalse(details.contains("extra"), "unknown fields are dropped");
    }

    @Test
    void insertIsIdempotentOnEventId() {
        audit.append(event("transaction.evaluated", EVALUATED.formatted("")));
        var sql = ArgumentCaptor.forClass(String.class);
        verify(db).update(sql.capture(), any(Object[].class));
        assertTrue(sql.getValue().contains("ON CONFLICT (event_id) DO NOTHING"));
    }

    @Test
    void fallbackDecisionMayHaveNullScores() {
        audit.append(event("transaction.evaluated", """
            {"transaction_id":"T-2","decision":"REVIEW","reason":"FALLBACK","probability":null,
             "uncertainty":null,"model_version":null,"rules_version":1}"""));
        assertEquals("T-2", insertedArguments().get(5));
    }

    @Test
    void nullScoresAreRefusedWhenReasonIsNotFallback() {
        assertRejected("transaction.evaluated", """
            {"transaction_id":"T-3","decision":"REVIEW","reason":"LOW_RISK","probability":null,
             "uncertainty":0.1,"model_version":"m","rules_version":1}""");
    }

    @Test
    void unknownEventTypeIsRefused() {
        assertRejected("something.else", "{\"transaction_id\":\"T-1\"}");
    }

    @Test
    void invalidDecisionIsRefused() {
        assertRejected("transaction.evaluated", EVALUATED.formatted("").replace("BLOCK", "MAYBE"));
    }

    @Test
    void scoreOutsideZeroOneIsRefused() {
        assertRejected("transaction.evaluated", EVALUATED.formatted("").replace("0.93", "1.5"));
        assertRejected("transaction.evaluated", EVALUATED.formatted("").replace("0.93", "-0.1"));
    }

    @Test
    void modelVersionContainingAnEmailIsRefused() {
        assertRejected("transaction.evaluated", EVALUATED.formatted("").replace("xgb-2026-11", "model@corp.com"));
    }

    @Test
    void transactionIdWithWhitespaceOrTooLongIsRefused() {
        assertRejected("transaction.evaluated", EVALUATED.formatted("").replace("T-1", "T 1"));
        assertRejected("transaction.evaluated", EVALUATED.formatted("").replace("T-1", "T".repeat(101)));
    }

    @Test
    void reviewCompletedKeepsOnlyApprovedCommentCodes() {
        audit.append(event("review.completed", """
            {"transaction_id":"T-1","analyst_id":"42","case_id":7,"final_decision":"APPROVED",
             "comment":"call me at a@b.com"}"""));
        var args = insertedArguments();
        assertEquals("USER", args.get(2));
        assertEquals("42", args.get(3));
        assertEquals("REVIEW_COMPLETED", args.get(4));
        String details = (String) args.get(6);
        assertFalse(details.contains("a@b.com"), "free-text comments are never stored");
        assertFalse(details.contains("comment"));
    }

    @Test
    void reviewCompletedStoresAnApprovedCommentCode() {
        audit.append(event("review.completed", """
            {"transaction_id":"T-1","analyst_id":"42","case_id":7,"final_decision":"REJECTED",
             "comment":"FRAUD_CONFIRMED"}"""));
        assertTrue(((String) insertedArguments().get(6)).contains("FRAUD_CONFIRMED"));
    }

    @Test
    void reviewCompletedWithInvalidActorOrDecisionIsRefused() {
        assertRejected("review.completed", """
            {"transaction_id":"T-1","analyst_id":"bob","case_id":7,"final_decision":"APPROVED","comment":"X"}""");
        assertRejected("review.completed", """
            {"transaction_id":"T-1","analyst_id":"42","case_id":0,"final_decision":"APPROVED","comment":"X"}""");
        assertRejected("review.completed", """
            {"transaction_id":"T-1","analyst_id":"42","case_id":7,"final_decision":"PENDING","comment":"X"}""");
    }

    @Test
    void userCreatedIsRecordedAndActorSystemIsAService() {
        audit.append(event("user.created", "{\"created_by\":\"system\",\"user_id\":5,\"role\":\"ANALYST\"}"));
        var args = insertedArguments();
        assertEquals("SERVICE", args.get(2));
        assertEquals("USER_CREATED", args.get(4));
        assertNull(args.get(5));
        assertEquals("{\"user_id\":5,\"role\":\"ANALYST\"}", args.get(6));
    }

    @Test
    void userCreatedWithUnknownRoleIsRefused() {
        assertRejected("user.created", "{\"created_by\":\"1\",\"user_id\":5,\"role\":\"ROOT\"}");
    }

    @Test
    void userLockedIsAttributedToTheAuthService() {
        audit.append(event("user.locked", "{\"user_id\":5,\"failed_attempts\":5}"));
        var args = insertedArguments();
        assertEquals("USER_LOCKED", args.get(4));
        assertEquals("auth-service", args.get(3));
        assertEquals("SERVICE", args.get(2));
    }

    @Test
    void userStatusChangedNeedsBooleans() {
        audit.append(event("user.status_changed",
            "{\"changed_by\":\"3\",\"user_id\":5,\"old_active\":true,\"new_active\":false}"));
        verify(db).update(anyString(), any(Object[].class));
        var other = mock(JdbcTemplate.class);
        var strict = new AuditEvents(new EventDelivery(json), other, json);
        assertThrows(AmqpRejectAndDontRequeueException.class, () -> strict.append(event("user.status_changed",
            "{\"changed_by\":\"3\",\"user_id\":5,\"old_active\":\"yes\",\"new_active\":false}")));
        verifyNoInteractions(other);
    }

    @Test
    void customerUpdatedAcceptsOnlyKnownFields() {
        audit.append(event("customer.updated",
            "{\"updated_by\":\"3\",\"customer_id\":\"C-12\",\"changed_fields\":[\"country\",\"status\"]}"));
        assertTrue(((String) insertedArguments().get(6)).contains("\"changed_fields\":[\"country\",\"status\"]"));
    }

    @Test
    void customerEventsWithBadDataAreRefused() {
        assertRejected("customer.updated",
            "{\"updated_by\":\"3\",\"customer_id\":\"C-12\",\"changed_fields\":[\"email\"]}");
        assertRejected("customer.updated",
            "{\"updated_by\":\"3\",\"customer_id\":\"C-12\",\"changed_fields\":[]}");
        assertRejected("customer.created", "{\"created_by\":\"3\",\"customer_id\":\"12; DROP TABLE x\"}");
    }

    @Test
    void rulesChangedStoresBothThresholdSets() {
        audit.append(event("rules.changed", """
            {"author":"9","version":4,
             "old_thresholds":{"probability_threshold":0.8,"uncertainty_threshold":0.2},
             "new_thresholds":{"probability_threshold":0.7,"uncertainty_threshold":0.3}}"""));
        String details = (String) insertedArguments().get(6);
        assertTrue(details.contains("old_thresholds"));
        assertTrue(details.contains("new_thresholds"));
    }

    @Test
    void rulesChangedWithOutOfRangeThresholdIsRefused() {
        assertRejected("rules.changed", """
            {"author":"9","version":4,"old_thresholds":null,
             "new_thresholds":{"probability_threshold":2,"uncertainty_threshold":0.3}}""");
    }
}