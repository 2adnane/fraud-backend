package com.fraud.platform.customer_service.profile;

import com.fraud.platform.customer_service.TestcontainersConfig;
import com.fraud.platform.customer_service.domain.Customer;
import com.fraud.platform.customer_service.domain.RiskProfile;
import com.fraud.platform.customer_service.domain.Segment;
import com.fraud.platform.customer_service.repository.CustomerRepository;
import com.fraud.platform.customer_service.repository.RiskProfileRepository;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.amqp.AmqpRejectAndDontRequeueException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

/**
 * Risk-profile update on a real PostgreSQL (Docker): counters, thresholds (medium=2, high=4 here),
 * idempotence, conflicting event id, unknown customer. Every test uses its own customer id.
 */
@SpringBootTest(properties = {"DB_PASSWORD=unused", "outbox.relay.enabled=false",
    "customer.profile.medium-threshold=2", "customer.profile.high-threshold=4"})
@Import(TestcontainersConfig.class)
class ProfileUpdatesTest {
    @MockitoBean JwtDecoder jwtDecoder;
    @Autowired ProfileUpdates updates;
    @Autowired CustomerRepository customers;
    @Autowired RiskProfileRepository riskProfiles;
    @Autowired JdbcTemplate jdbc;

    private void customer(String id) {
        customers.saveAndFlush(new Customer(id, "Seed " + id, "MA", Segment.RETAIL));
        riskProfiles.save(new RiskProfile(id));
    }

    private EvaluatedTransaction event(UUID id, String customer, String transaction, EvaluatedTransaction.Decision decision) {
        return new EvaluatedTransaction(id, transaction, customer, decision, "trace-u");
    }

    private void apply(String customer, EvaluatedTransaction.Decision decision) {
        updates.apply(event(UUID.randomUUID(), customer, "T-" + UUID.randomUUID(), decision));
    }

    private Map<String, Object> profile(String customer) {
        return jdbc.queryForMap("SELECT risk_level, transaction_count, alert_count FROM risk_profiles WHERE customer_id = ?", customer);
    }

    @Test
    void anApprovedTransactionCountsButRaisesNoAlert() {
        customer("C-501");
        apply("C-501", EvaluatedTransaction.Decision.APPROVE);
        var p = profile("C-501");
        assertEquals(1, ((Number) p.get("transaction_count")).intValue());
        assertEquals(0, ((Number) p.get("alert_count")).intValue());
        assertEquals("LOW", p.get("risk_level"));
    }

    @Test
    void alertsRaiseTheRiskLevelAtTheConfiguredThresholds() {
        customer("C-502");
        apply("C-502", EvaluatedTransaction.Decision.REVIEW);
        assertEquals("LOW", profile("C-502").get("risk_level"));
        apply("C-502", EvaluatedTransaction.Decision.BLOCK);
        assertEquals("MEDIUM", profile("C-502").get("risk_level"));
        apply("C-502", EvaluatedTransaction.Decision.BLOCK);
        assertEquals("MEDIUM", profile("C-502").get("risk_level"));
        apply("C-502", EvaluatedTransaction.Decision.REVIEW);
        var p = profile("C-502");
        assertEquals("HIGH", p.get("risk_level"));
        assertEquals(4, ((Number) p.get("alert_count")).intValue());
        assertEquals(4, ((Number) p.get("transaction_count")).intValue());
    }

    @Test
    void theRiskLevelNeverGoesDownEvenWithApprovedTransactions() {
        customer("C-503");
        for (int i = 0; i < 4; i++) apply("C-503", EvaluatedTransaction.Decision.BLOCK);
        for (int i = 0; i < 5; i++) apply("C-503", EvaluatedTransaction.Decision.APPROVE);
        var p = profile("C-503");
        assertEquals("HIGH", p.get("risk_level"));
        assertEquals(9, ((Number) p.get("transaction_count")).intValue());
        assertEquals(4, ((Number) p.get("alert_count")).intValue());
    }

    @Test
    void theSameEventDeliveredTwiceIsCountedOnce() {
        customer("C-504");
        var event = event(UUID.randomUUID(), "C-504", "T-dup", EvaluatedTransaction.Decision.BLOCK);
        updates.apply(event);
        updates.apply(event);
        var p = profile("C-504");
        assertEquals(1, ((Number) p.get("transaction_count")).intValue());
        assertEquals(1, ((Number) p.get("alert_count")).intValue());
    }

    @Test
    void theSameEventIdWithDifferentContentIsRejected() {
        customer("C-505");
        var id = UUID.randomUUID();
        updates.apply(event(id, "C-505", "T-a", EvaluatedTransaction.Decision.BLOCK));
        assertThrows(AmqpRejectAndDontRequeueException.class,
            () -> updates.apply(event(id, "C-505", "T-a", EvaluatedTransaction.Decision.APPROVE)));
        assertEquals(1, ((Number) profile("C-505").get("transaction_count")).intValue());
    }

    @Test
    void anUnknownCustomerIsRejectedAndTheEventIsNotMarkedAsProcessed() {
        var id = UUID.randomUUID();
        assertThrows(AmqpRejectAndDontRequeueException.class,
            () -> updates.apply(event(id, "C-999999", "T-x", EvaluatedTransaction.Decision.BLOCK)));
        assertEquals(0, jdbc.queryForObject("SELECT count(*) FROM processed_evaluations WHERE event_id = ?", Integer.class, id));
    }

    @Test
    void thresholdsMustBeCoherent() {
        var db = mock(JdbcTemplate.class);
        assertThrows(IllegalArgumentException.class, () -> new ProfileUpdates(db, 0, 5));
        assertThrows(IllegalArgumentException.class, () -> new ProfileUpdates(db, 5, 5));
        assertThrows(IllegalArgumentException.class, () -> new ProfileUpdates(db, 6, 5));
        assertNotNull(new ProfileUpdates(db, 1, 2));
    }
}
